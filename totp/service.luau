--!nonstrict

local state = require("./lib/state.luau")
local otpauth = require("./lib/otpauth.luau")
local codegen = require("./lib/codegen.luau")
local vault = require("./lib/vault.luau")
local keyring = require("./lib/keyring.luau")
local store = require("./lib/store.luau")
local import = require("./lib/import.luau")

local TICK_MS = 1000
local ID_HEX_LEN = 32

local vaultDeps = vault.noctaliaDeps()
local keyringDeps = keyring.noctaliaDeps()
local storeDeps = store.noctaliaDeps()
local codegenDeps = codegen.noctaliaDeps()

local storageMode = if noctalia.getConfig("storage_mode") == "keyring" then "keyring" else "vault"
local lockOnIdle = noctalia.getConfig("lock_on_idle")
local clipboardClearSeconds = noctalia.getConfig("clipboard_clear_seconds")

local index = store.empty()
local rowsById = {}
local unlocked = false
local vaultKeys = nil
local seeds = {}
local keyringCache = {}
local visible = {}
local lastSteps = {}
local clipboardJob = nil
local importState = nil
local importRunning = false
local exportFile = nil
local exportUri = nil
local cleanupExport = nil

local function rebuildRowsById()
  rowsById = {}
  for _, row in index.accounts do
    rowsById[row.id] = row
  end
end

local function publishLock(errorCode: string?)
  state.publish(state.LOCK, { unlocked = unlocked, mode = storageMode, error = errorCode })
end

local function publishIndex()
  state.publish(state.INDEX, { accounts = store.sortedForDisplay(index, noctalia.getConfig("sort")) })
end

local function publishCodes()
  local codes = {}
  local now = noctalia.nowMs()
  for id in visible do
    local row = rowsById[id]
    if row ~= nil then
      local code = codegen.cached(id, row, now)
      if code ~= nil then
        codes[id] = code
      end
    end
  end
  state.publish(state.CODES, { codes = codes })
end

local function lock()
  unlocked = false
  vaultKeys = nil
  seeds = {}
  keyringCache = {}
  visible = {}
  lastSteps = {}
  if clipboardJob ~= nil then
    if noctalia.clipboardText() == clipboardJob.code then
      noctalia.copyToClipboard("", "text/plain")
    end
    clipboardJob = nil
  end
  importState = nil
  codegen.invalidate()
  publishLock(nil)
  state.publish(state.CODES, { codes = {} })
  state.publish(state.IMPORT, { cancelled = true })
  cleanupExport()
  state.publish(state.EXPORT, { cleared = true })
end

local function generateOne(id: string)
  local row = rowsById[id]
  if row == nil then
    return
  end
  local seed = seeds[id] or keyringCache[id]
  if seed == nil then
    if storageMode == "keyring" then
      keyring.lookup(keyringDeps, id, function(looked)
        if looked ~= nil then
          keyringCache[id] = looked
          codegen.generate(id, row, looked, codegenDeps, function(code)
            if code ~= nil then
              publishCodes()
            end
          end)
        end
      end)
    end
    return
  end
  codegen.generate(id, row, seed, codegenDeps, function(code)
    if code ~= nil then
      publishCodes()
    end
  end)
end

local function generateVisible()
  for id in visible do
    generateOne(id)
  end
end

local function persistVault()
  vault.saveWithKeys(vaultDeps, vaultKeys, noctalia.json.encode(seeds), function(e)
    if e ~= nil then
      noctalia.log(`totp: vault save failed: {e.message}`)
    end
  end)
end

local function unlock(pin: string?)
  if storageMode == "keyring" then
    unlocked = true
    publishLock(nil)
    generateVisible()
    return
  end
  vault.load(vaultDeps, pin, function(payload, e, keys)
    if e ~= nil then
      publishLock(e.code)
      return
    end
    local decoded = noctalia.json.decode(payload)
    if type(decoded) ~= "table" then
      publishLock("corrupt_payload")
      return
    end
    seeds = decoded
    vaultKeys = keys
    unlocked = true
    publishLock(nil)
    generateVisible()
  end)
end

local function addAccount(command)
  if not unlocked then
    noctalia.log("totp: add ignored while locked")
    return
  end
  local seed = command.seed
  if seed == nil or seed == "" then
    noctalia.log("totp: add ignored, no seed")
    return
  end
  noctalia.runAsync({ "openssl", "rand", "-hex", "16" }, function(result)
    local id = string.match(result.stdout or "", "(%x+)%s*$")
    if id == nil or #id ~= ID_HEX_LEN then
      noctalia.log("totp: id generation failed")
      return
    end
    local storage = if storageMode == "keyring" then "keyring" else "vault"
    local row, rowErr = store.makeRow({
      id = id,
      type = command.type,
      issuer = command.issuer,
      label = command.label,
      algorithm = command.algorithm,
      digits = command.digits,
      period = command.period,
      counter = command.counter,
      createdAt = noctalia.nowMs(),
    }, storage)
    if row == nil then
      noctalia.log(`totp: invalid account: {rowErr.message}`)
      return
    end
    local next, addErr = store.add(index, row)
    if addErr ~= nil then
      noctalia.log(`totp: add rejected: {addErr.message}`)
      return
    end
    index = next
    rebuildRowsById()
    if storage == "keyring" then
      keyringCache[id] = seed
      keyring.store(keyringDeps, id, seed, `authenticator {row.issuer or ""} {row.label or ""}`, function(e)
        if e ~= nil then
          noctalia.log(`totp: keyring store failed: {e.message}`)
        end
      end)
    else
      seeds[id] = seed
      persistVault()
    end
    store.save(storeDeps, index, function(e)
      if e ~= nil then
        noctalia.log(`totp: index save failed: {e.message}`)
      end
    end)
    publishIndex()
    visible[id] = true
    lastSteps[id] = nil
    generateOne(id)
  end, 2000)
end

local function removeAccount(id: string?)
  if id == nil then
    return
  end
  local row = rowsById[id]
  local next, found = store.remove(index, id)
  if not found then
    return
  end
  index = next
  rebuildRowsById()
  visible[id] = nil
  lastSteps[id] = nil
  codegen.invalidate(id)
  if row ~= nil and row.storage == "keyring" then
    keyringCache[id] = nil
    keyring.clear(keyringDeps, id, function() end)
  else
    seeds[id] = nil
    persistVault()
  end
  store.save(storeDeps, index, function(e)
    if e ~= nil then
      noctalia.log(`totp: index save failed: {e.message}`)
    end
  end)
  publishIndex()
  publishCodes()
end

local function moveAccount(id: string?, delta: any)
  if id == nil or type(delta) ~= "number" then
    return
  end
  local next, found = store.move(index, id, delta)
  if not found then
    return
  end
  index = next
  rebuildRowsById()
  store.save(storeDeps, index, function(e)
    if e ~= nil then
      noctalia.log(`totp: index save failed: {e.message}`)
    end
  end)
  publishIndex()
end

local function scheduleClipboardWipe(value: string)
  if (clipboardClearSeconds or 0) > 0 then
    clipboardJob = { code = value, at = noctalia.nowMs() + clipboardClearSeconds * 1000 }
  end
end

local function touchAndSchedule(id: string?)
  if id == nil or not unlocked then
    return
  end
  local row = rowsById[id]
  if row == nil then
    return
  end
  local code = codegen.cached(id, row, noctalia.nowMs())
  if code == nil then
    return
  end
  row.lastUsedAt = noctalia.nowMs()
  store.save(storeDeps, index, function() end)
  scheduleClipboardWipe(code)
end

local function fieldsOf(rows: { any })
  local out = {}
  for _, row in rows do
    table.insert(out, {
      issuer = row.issuer,
      label = row.label,
      type = row.type,
      algorithm = row.algorithm,
      digits = row.digits,
      period = row.period,
      counter = row.counter,
    })
  end
  return out
end

local function processImport(text: string)
  local result, dispatchErr = import.dispatch(text, noctalia.json.decode)
  if dispatchErr ~= nil then
    state.publish(state.IMPORT, { error = dispatchErr.code })
    return
  end
  local normalized = import.normalize(result.candidates)
  local merged = import.mergeCandidates(normalized.accounts, index.accounts)
  local rejected = {}
  for _, item in result.rejected do
    table.insert(rejected, { reason = item.error.code })
  end
  for _, item in normalized.rejected do
    table.insert(rejected, { reason = item.error.code })
  end
  local batch = noctalia.nowMs()
  local items = {}
  for _, account in merged.fresh do
    table.insert(items, {
      seed = account.secret,
      fields = {
        type = account.type,
        issuer = account.issuer,
        label = account.label,
        algorithm = account.algorithm,
        digits = account.digits,
        period = account.period,
        counter = account.counter,
      },
    })
  end
  importState = { batch = batch, items = items }
  state.publish(state.IMPORT, {
    batch = batch,
    source = result.source,
    accounts = fieldsOf(merged.fresh),
    duplicates = fieldsOf(merged.duplicates),
    rejected = rejected,
  })
end

local function startImport(file: any)
  if not unlocked then
    noctalia.log("totp: import ignored while locked")
    return
  end
  if type(file) ~= "string" then
    return
  end
  local dir = noctalia.pluginDataDir()
  if type(dir) ~= "string" or string.sub(file, 1, #dir + 1) ~= dir .. "/" then
    noctalia.log("totp: import file outside the data dir rejected")
    return
  end
  local base = string.match(file, "[^/]+$")
  if base == nil or string.match(base, "^import%-%d+%.tmp$") == nil then
    noctalia.log("totp: import file name rejected")
    return
  end
  noctalia.runAsync({ "chmod", "600", file }, function(result)
    local text = noctalia.readFile(file)
    noctalia.removeFile(file)
    if result ~= nil and not result.timedOut and result.exitCode == 0 and text ~= nil then
      processImport(text)
    else
      noctalia.log("totp: import file could not be read")
    end
  end, 2000)
end

local function finalizeImport(batch: number, newIds: { string })
  importState = nil
  importRunning = false
  rebuildRowsById()
  for _, id in newIds do
    visible[id] = true
    lastSteps[id] = nil
  end
  store.save(storeDeps, index, function(e)
    if e ~= nil then
      noctalia.log(`totp: index save failed: {e.message}`)
    end
  end)
  persistVault()
  publishIndex()
  generateVisible()
  publishCodes()
  state.publish(state.IMPORT, { batch = batch, done = true })
end

local function applyImport(items: { any }, ids: { string }, batch: number)
  local newIds = {}
  for pos, item in items do
    local id = ids[pos]
    local storage = if storageMode == "keyring" then "keyring" else "vault"
    local row, rowErr = store.makeRow({
      id = id,
      type = item.fields.type,
      issuer = item.fields.issuer,
      label = item.fields.label,
      algorithm = item.fields.algorithm,
      digits = item.fields.digits,
      period = item.fields.period,
      counter = item.fields.counter,
      createdAt = noctalia.nowMs(),
    }, storage)
    if row == nil then
      noctalia.log(`totp: import rejected a row: {rowErr.message}`)
    else
      local next, addErr = store.add(index, row)
      if addErr ~= nil then
        noctalia.log(`totp: import skipped a duplicate: {addErr.message}`)
      else
        index = next
        table.insert(newIds, id)
        if storage == "keyring" then
          keyringCache[id] = item.seed
          keyring.store(keyringDeps, id, item.seed, `authenticator {row.issuer or ""} {row.label or ""}`, function(e)
            if e ~= nil then
              noctalia.log(`totp: keyring store failed: {e.message}`)
            end
          end)
        else
          seeds[id] = item.seed
        end
      end
    end
  end
  finalizeImport(batch, newIds)
end

cleanupExport = function()
  if exportFile ~= nil then
    noctalia.removeFile(exportFile)
    exportFile = nil
  end
  exportUri = nil
end

local function buildExportUri(row, seed)
  return otpauth.serialize({
    type = row.type,
    issuer = row.issuer,
    label = row.label,
    secret = seed,
    algorithm = row.algorithm,
    digits = row.digits,
    period = row.period,
    counter = row.counter,
  })
end

local function exportCopy()
  if exportUri == nil then
    return
  end
  noctalia.copyToClipboard(exportUri, "text/plain")
  noctalia.osd.show("clipboard", "otpauth://…")
  scheduleClipboardWipe(exportUri)
end

local function exportClose()
  cleanupExport()
  state.publish(state.EXPORT, { cleared = true })
end

local function startExport(id: string?)
  if not unlocked then
    noctalia.log("totp: export ignored while locked")
    return
  end
  if id == nil or rowsById[id] == nil then
    return
  end
  local row = rowsById[id]
  local seed = seeds[id] or keyringCache[id]
  if seed == nil then
    if storageMode == "keyring" then
      keyring.lookup(keyringDeps, id, function(looked)
        if looked ~= nil then
          keyringCache[id] = looked
          startExport(id)
        else
          noctalia.log("totp: export could not read the keyring")
        end
      end)
    end
    return
  end
  cleanupExport()
  local uri, uriErr = buildExportUri(row, seed)
  if uri == nil then
    noctalia.log(`totp: export serialization failed: {uriErr.message}`)
    return
  end
  local dir = noctalia.pluginDataDir()
  if type(dir) ~= "string" then
    return
  end
  local dataPath = `{dir}/export-data-{id}.tmp`
  local pngPath = `{dir}/export-{id}.png`
  noctalia.runAsync({
    "sh",
    "-c",
    'umask 077; for p in "$@"; do : > "$p"; done',
    "sh",
    dataPath,
    pngPath,
  }, function(stageResult)
    if stageResult == nil or stageResult.timedOut or stageResult.exitCode ~= 0 then
      noctalia.log("totp: export could not stage the files")
      return
    end
    if not noctalia.writeFile(dataPath, uri) then
      noctalia.removeFile(dataPath)
      noctalia.log("totp: export could not stage the URI file")
      return
    end
    exportUri = uri
    local launched = noctalia.runAsync({
      "sh",
      "-c",
      'chmod 600 "$1" && qrencode -o "$2" -s 8 -m 2 < "$1" && chmod 600 "$2"',
      "sh",
      dataPath,
      pngPath,
    }, function(result)
      noctalia.removeFile(dataPath)
      if result == nil or result.timedOut or result.exitCode ~= 0 then
        cleanupExport()
        noctalia.log("totp: qrencode failed")
        return
      end
      exportFile = pngPath
      state.publish(state.EXPORT, { id = id, file = pngPath })
    end, 5000)
    if launched == false then
      noctalia.removeFile(dataPath)
      cleanupExport()
      noctalia.log("totp: could not launch qrencode")
    end
  end, 2000)
end

local function onCommand(command)
  if type(command) ~= "table" then
    return
  end
  local action = command.action
  if action == "unlock" then
    unlock(command.pin)
  elseif action == "lock" then
    lock()
  elseif action == "import" then
    startImport(command.file)
  elseif action == "export" then
    startExport(command.id)
  elseif action == "export_copy" then
    exportCopy()
  elseif action == "export_close" then
    exportClose()
  elseif action == "import_confirm" then
    if importState ~= nil and not importRunning and command.batch == importState.batch then
      importRunning = true
      local count = #importState.items
      if count == 0 then
        finalizeImport(importState.batch, {})
        return
      end
      noctalia.runAsync({ "openssl", "rand", "-hex", tostring(16 * count) }, function(result)
        local hex = string.match(result.stdout or "", "(%x+)%s*$")
        if hex == nil or #hex ~= 32 * count then
          importRunning = false
          noctalia.log("totp: import id generation failed")
          return
        end
        local ids = {}
        for i = 0, count - 1 do
          table.insert(ids, string.sub(hex, i * 32 + 1, i * 32 + 32))
        end
        applyImport(importState.items, ids, importState.batch)
      end, 2000)
    end
  elseif action == "import_cancel" then
    importState = nil
    state.publish(state.IMPORT, { batch = command.batch, cancelled = true })
  elseif action == "panel" then
    if command.open then
      publishIndex()
      publishLock(nil)
      publishCodes()
    end
  elseif action == "generate" then
    visible = {}
    for _, id in command.ids or {} do
      visible[id] = true
    end
    generateVisible()
    publishCodes()
  elseif action == "add" then
    addAccount(command)
  elseif action == "remove" then
    removeAccount(command.id)
  elseif action == "move" then
    moveAccount(command.id, command.delta)
  elseif action == "copied" then
    touchAndSchedule(command.id)
  end
end



local TEMP_PREFIXES = { "totp-seed-", "keyring-seed-", "vault-", "export-" }

local function sweepTempFiles()
  local dir = noctalia.pluginDataDir()
  local entries = noctalia.listDir(dir)
  if entries == nil then
    return
  end
  for _, name in entries do
    if string.match(name, "%.tmp$") or string.match(name, "%.png$") then
      for _, prefix in TEMP_PREFIXES do
        if string.sub(name, 1, #prefix) == prefix then
          pcall(noctalia.removeFile, `{dir}/{name}`)
        end
      end
    end
  end
end

function onIpc(event, payload)
  local command = {}
  if type(payload) == "string" and payload ~= "" then
    local decoded = noctalia.json.decode(payload)
    if type(decoded) == "table" then
      for k, v in decoded do
        command[k] = v
      end
    end
  end
  command.action = event
  onCommand(command)
end

function onExit(_signal, _reason)
  lock()
  sweepTempFiles()
end

function update()
  local now = noctalia.nowMs()
  if clipboardJob ~= nil and now >= clipboardJob.at then
    if noctalia.clipboardText() == clipboardJob.code then
      noctalia.copyToClipboard("", "text/plain")
    end
    clipboardJob = nil
  end
  if not unlocked then
    return
  end
  local slotChanged = false
  for id in visible do
    local row = rowsById[id]
    if row ~= nil and row.type == "TOTP" then
      local step = codegen.timeStep(now, row.period)
      if step ~= lastSteps[id] then
        lastSteps[id] = step
        slotChanged = true
      end
    end
  end
  if slotChanged then
    generateVisible()
    publishCodes()
  end
end

sweepTempFiles()

store.load(storeDeps, function(loaded, e, dropped)
  if e ~= nil then
    noctalia.log(`totp: index load failed: {e.message}`)
  else
    index = loaded
  end
  rebuildRowsById()
  if type(dropped) == "number" and dropped > 0 then
    noctalia.log(`totp: dropped {dropped} invalid index row(s) from accounts.json`)
  end
  if storageMode == "keyring" then
    unlocked = true
  end
  publishIndex()
  publishLock(nil)
  state.publish(state.CODES, { codes = {} })
end)

if type(lockOnIdle) == "number" and lockOnIdle > 0 then
  noctalia.idle.watch(lockOnIdle, function(idle)
    if idle and unlocked then
      lock()
    end
  end)
end

noctalia.state.watch(state.COMMAND, onCommand)
noctalia.setUpdateInterval(TICK_MS)
