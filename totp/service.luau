--!nonstrict

local state = require("./lib/state.luau")
local codegen = require("./lib/codegen.luau")
local vault = require("./lib/vault.luau")
local keyring = require("./lib/keyring.luau")
local store = require("./lib/store.luau")
local otpauth = require("./lib/otpauth.luau")
local importSessionMod = require("./lib/import_session.luau")
local exportSessionMod = require("./lib/export_session.luau")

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
local vaultMissing = false
local vaultKeys = nil
local seeds = {}
local keyringCache = {}
local visible = {}
local lastSteps = {}
local codeErrors = {}
local clipboardJob = nil
local importSession = nil
local exportSession = nil
local indexLoaded = false
local savingVault = false
local vaultSavePending = false
local savingIndex = false
local indexSavePending = false
local pinFailures = 0
local pinBlockedUntil = 0
local storageMismatch = false
local lastBurnedCode = {}

local function rebuildRowsById()
  rowsById = {}
  storageMismatch = false
  for _, row in index.accounts do
    rowsById[row.id] = row
    if row.storage ~= storageMode then
      storageMismatch = true
    end
  end
end

local function publishLock(errorCode: string?, extra)
  local snapshot = {
    unlocked = unlocked,
    mode = storageMode,
    error = errorCode,
    vaultMissing = vaultMissing,
    storageMismatch = storageMismatch,
    indexError = not indexLoaded,
  }
  if extra ~= nil then
    for k, v in extra do
      snapshot[k] = v
    end
  end
  state.publish(state.LOCK, snapshot)
end

local function requireIndexLoaded(action: string): boolean
  if indexLoaded then
    return true
  end
  noctalia.log(`totp: {action} refused, the account index is unreadable`)
  return false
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
  state.publish(state.CODES, { codes = codes, errors = codeErrors })
end

local function lock()
  unlocked = false
  vaultKeys = nil
  seeds = {}
  keyringCache = {}
  visible = {}
  lastSteps = {}
  codeErrors = {}
  lastBurnedCode = {}
  if clipboardJob ~= nil then
    if noctalia.clipboardText() == clipboardJob.code then
      noctalia.copyToClipboard("", "text/plain")
    end
    clipboardJob = nil
  end
  if importSession ~= nil then
    importSession.reset()
  end
  codegen.invalidate()
  publishLock(nil)
  state.publish(state.CODES, { codes = {} })
  state.publish(state.IMPORT, { cancelled = true })
  if exportSession ~= nil then
    exportSession.cleanup()
  end
  state.publish(state.EXPORT, { cleared = true })
end

local function generateOne(id: string)
  local row = rowsById[id]
  if row == nil then
    return
  end
  local seed
  if row.storage == "keyring" then
    seed = keyringCache[id]
  else
    seed = seeds[id]
  end
  if seed ~= nil then
    codeErrors[id] = nil
    codegen.generate(id, row, seed, codegenDeps, function(code)
      if code ~= nil then
        publishCodes()
      end
    end)
    return
  end
  if row.storage == "keyring" then
    keyring.lookup(keyringDeps, id, function(looked)
      if looked ~= nil then
        keyringCache[id] = looked
        codeErrors[id] = nil
        codegen.generate(id, row, looked, codegenDeps, function(code)
          if code ~= nil then
            publishCodes()
          end
        end)
      else
        codeErrors[id] = "keyring_missing"
        publishCodes()
      end
    end)
    return
  end
  codeErrors[id] = "seed_missing"
  publishCodes()
end

local function generateVisible()
  for id in visible do
    generateOne(id)
  end
end

local function persistVault()
  if not unlocked or vaultKeys == nil then
    vaultSavePending = false
    return
  end
  if savingVault then
    vaultSavePending = true
    return
  end
  savingVault = true
  vault.saveWithKeys(vaultDeps, vaultKeys, noctalia.json.encode(seeds), function(e)
    savingVault = false
    if e ~= nil then
      noctalia.log(`totp: vault save failed: {e.message}`)
    end
    if vaultSavePending then
      vaultSavePending = false
      persistVault()
    end
  end)
end

local function persistIndex()
  if not indexLoaded then
    return
  end
  if savingIndex then
    indexSavePending = true
    return
  end
  savingIndex = true
  store.save(storeDeps, index, function(e)
    savingIndex = false
    if e ~= nil then
      noctalia.log(`totp: index save failed: {e.message}`)
    end
    if indexSavePending then
      indexSavePending = false
      persistIndex()
    end
  end)
end

local function changePin(current: string?, next: string?)
  if storageMode ~= "vault" or not unlocked then
    noctalia.log("totp: change pin ignored")
    return
  end
  if savingVault then
    noctalia.log("totp: change pin refused, a vault save is in flight")
    publishLock("vault_busy")
    return
  end
  if type(current) ~= "string" or type(next) ~= "string" or current == "" or next == "" then
    publishLock("missing_pin")
    return
  end
  savingVault = true
  vault.load(vaultDeps, current, function(payload, loadErr)
    if loadErr ~= nil then
      savingVault = false
      publishLock(loadErr.code)
      return
    end
    vault.save(vaultDeps, next, payload, function(saveErr, savedKeys)
      savingVault = false
      if saveErr ~= nil then
        publishLock(saveErr.code)
        return
      end
      vaultKeys = savedKeys
      publishLock(nil, { pinChanged = true })
      if vaultSavePending then
        vaultSavePending = false
        persistVault()
      end
    end)
  end)
end

local function unlock(pin: string?)
  if storageMode == "keyring" then
    unlocked = true
    publishLock(nil)
    generateVisible()
    return
  end
  local now = noctalia.nowMs()
  if pinBlockedUntil > now then
    publishLock("pin_throttled", { retryAfter = math.ceil((pinBlockedUntil - now) / 1000) })
    return
  end
  vault.load(vaultDeps, pin, function(payload, e, keys, recovered)
    if e == nil and recovered then
      noctalia.log("totp: vault.enc was unreadable, recovered from vault.enc.bak")
    end
    if e ~= nil then
      if e.code == "auth_failed" then
        pinFailures += 1
        pinBlockedUntil = now + math.floor(math.min(2 ^ pinFailures, 900)) * 1000
      end
      if e.code == "vault_missing" then
        vault.save(vaultDeps, pin, "{}", function(saveErr, savedKeys)
          if saveErr ~= nil then
            publishLock(saveErr.code)
            return
          end
          pinFailures = 0
          pinBlockedUntil = 0
          vaultMissing = false
          seeds = {}
          vaultKeys = savedKeys
          unlocked = true
          publishLock(nil, { created = true })
          state.publish(state.CODES, { codes = {} })
        end)
        return
      end
      publishLock(e.code)
      return
    end
    local decoded = noctalia.json.decode(payload)
    if type(decoded) ~= "table" then
      publishLock("corrupt_payload")
      return
    end
    pinFailures = 0
    pinBlockedUntil = 0
    vaultMissing = false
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
  if not requireIndexLoaded("add") then
    return
  end
  local seed = command.seed
  if seed == nil or seed == "" then
    noctalia.log("totp: add ignored, no seed")
    return
  end
  local seedErr = otpauth.validateSeed(seed)
  if seedErr ~= nil then
    noctalia.log(`totp: invalid seed: {seedErr.message}`)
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
    persistIndex()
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
  if not requireIndexLoaded("remove") then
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
    keyring.clear(keyringDeps, id, function(e)
      if e ~= nil then
        noctalia.log(`totp: keyring clear failed for {id}: {e.message}`)
      end
    end)
  else
    seeds[id] = nil
    persistVault()
  end
  persistIndex()
  publishIndex()
  publishCodes()
end

local function moveAccount(id: string?, delta: any)
  if id == nil or type(delta) ~= "number" then
    return
  end
  if not requireIndexLoaded("move") then
    return
  end
  local next, found = store.move(index, id, delta)
  if not found then
    return
  end
  index = next
  rebuildRowsById()
  persistIndex()
  publishIndex()
end

local function scheduleClipboardWipe(value: string)
  if (clipboardClearSeconds or 0) > 0 then
    clipboardJob = { code = value, at = noctalia.nowMs() + clipboardClearSeconds * 1000 }
  end
end

local function touchAndSchedule(id: string?, code: string?)
  if id == nil or code == nil or code == "" then
    return
  end
  if not unlocked then
    return
  end
  local row = rowsById[id]
  if row == nil then
    return
  end
  row.lastUsedAt = noctalia.nowMs()
  local burned = false
  if row.type == "HOTP" and lastBurnedCode[id] ~= code then
    lastBurnedCode[id] = code
    row.counter = (row.counter or 0) + 1
    codegen.invalidate(id)
    burned = true
  end
  persistIndex()
  scheduleClipboardWipe(code)
  if burned then
    generateOne(id)
  end
end

local function applyImportItem(fields, seed, id)
  local storage = if storageMode == "keyring" then "keyring" else "vault"
  local row, rowErr = store.makeRow({
    id = id,
    type = fields.type,
    issuer = fields.issuer,
    label = fields.label,
    algorithm = fields.algorithm,
    digits = fields.digits,
    period = fields.period,
    counter = fields.counter,
    createdAt = noctalia.nowMs(),
  }, storage)
  if row == nil then
    noctalia.log(`totp: import rejected a row: {rowErr.message}`)
    return nil
  end
  local next, addErr = store.add(index, row)
  if addErr ~= nil then
    noctalia.log(`totp: import skipped a duplicate: {addErr.message}`)
    return nil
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
  end
  return id
end

local function finalizeImport(batch: number, newIds: { string })
  importSession.reset()
  rebuildRowsById()
  for _, id in newIds do
    visible[id] = true
    lastSteps[id] = nil
  end
  persistIndex()
  persistVault()
  publishIndex()
  generateVisible()
  publishCodes()
  state.publish(state.IMPORT, { batch = batch, done = true })
end

importSession = importSessionMod.new({
  unlocked = function()
    return unlocked
  end,
  dataDir = function()
    return noctalia.pluginDataDir()
  end,
  readFile = function(path)
    return noctalia.readFile(path)
  end,
  removeFile = function(path)
    pcall(noctalia.removeFile, path)
  end,
  runAsync = function(argv, onResult, timeoutMs)
    noctalia.runAsync(argv, onResult, timeoutMs)
  end,
  nowMs = function()
    return noctalia.nowMs()
  end,
  log = function(message)
    noctalia.log(message)
  end,
  jsonDecode = function(text)
    return noctalia.json.decode(text)
  end,
  indexRows = function()
    return index.accounts
  end,
  fieldsOf = function(rows)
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
  end,
  applyItem = function(fields, seed, id)
    return applyImportItem(fields, seed, id)
  end,
  finalize = function(batch, newIds)
    finalizeImport(batch, newIds)
  end,
  publish = function(snapshot)
    state.publish(state.IMPORT, snapshot)
  end,
})

exportSession = exportSessionMod.new({
  unlocked = function()
    return unlocked
  end,
  getRow = function(id)
    return rowsById[id]
  end,
  getSeed = function(id)
    local row = rowsById[id]
    if row ~= nil and row.storage == "keyring" then
      return keyringCache[id]
    end
    return seeds[id]
  end,
  lookupSeed = function(id, callback)
    keyring.lookup(keyringDeps, id, function(looked)
      if looked ~= nil then
        keyringCache[id] = looked
      end
      callback(looked)
    end)
  end,
  dataDir = function()
    return noctalia.pluginDataDir()
  end,
  stageFiles = function(paths, onDone)
    local argv = { "sh", "-c", 'umask 077; for p in "$@"; do : > "$p"; done', "sh" }
    for _, p in paths do
      table.insert(argv, p)
    end
    noctalia.runAsync(argv, function(result)
      onDone(result ~= nil and not result.timedOut and result.exitCode == 0)
    end, 2000)
  end,
  writeFile = function(path, contents)
    return noctalia.writeFile(path, contents)
  end,
  removeFile = function(path)
    pcall(noctalia.removeFile, path)
  end,
  runAsync = function(argv, onResult, timeoutMs)
    noctalia.runAsync(argv, onResult, timeoutMs)
  end,
  log = function(message)
    noctalia.log(message)
  end,
  copyToClipboard = function(text)
    noctalia.copyToClipboard(text, "text/plain")
  end,
  osd = function(icon, value)
    noctalia.osd.show(icon, value)
  end,
  scheduleWipe = function(value)
    scheduleClipboardWipe(value)
  end,
  publish = function(snapshot)
    state.publish(state.EXPORT, snapshot)
  end,
})
local function onCommand(command)
  if type(command) ~= "table" then
    return
  end
  local action = command.action
  if action == "unlock" then
    unlock(command.pin)
  elseif action == "lock" then
    lock()
  elseif action == "reset_vault" then
    if storageMode == "vault" then
      local resetErr = vault.reset(vaultDeps)
      if resetErr ~= nil then
        noctalia.log(`totp: vault reset failed: {resetErr.message}`)
        return
      end
      vaultMissing = true
      lock()
    end
  elseif action == "import" then
    if requireIndexLoaded("import") then
      importSession.stage(command.file)
    end
  elseif action == "export" then
    exportSession.start(command.id)
  elseif action == "export_copy" then
    exportSession.copy()
  elseif action == "export_close" then
    exportSession.close()
  elseif action == "import_confirm" then
    importSession.confirm(command.batch)
  elseif action == "import_cancel" then
    importSession.cancel(command.batch)
  elseif action == "panel" then
    if command.open then
      publishIndex()
      publishLock(nil)
      publishCodes()
    else
      exportSession.close()
    end
  elseif action == "generate" then
    visible = {}
    codeErrors = {}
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
    touchAndSchedule(command.id, command.code)
  elseif action == "change_pin" then
    changePin(command.current, command.next)
  end
end



local TEMP_PREFIXES = { "totp-seed-", "keyring-seed-", "vault-", "export-", "accounts-new", "import-" }

local IPC_ACTIONS = { panel = true, generate = true, lock = true, export_close = true }
local IPC_IDS_MAX = 64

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
  if not IPC_ACTIONS[event] then
    noctalia.log(`totp: IPC action refused: {event}`)
    return
  end
  local command = {}
  if type(payload) == "string" and payload ~= "" then
    local decoded = noctalia.json.decode(payload)
    if type(decoded) == "table" then
      for k, v in decoded do
        command[k] = v
      end
    end
  end
  if event == "generate" then
    local ids = {}
    for _, id in command.ids or {} do
      if #ids >= IPC_IDS_MAX then
        break
      end
      if rowsById[id] ~= nil then
        table.insert(ids, id)
      end
    end
    command.ids = ids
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
    indexLoaded = true
  end
  rebuildRowsById()
  if type(dropped) == "number" and dropped > 0 then
    noctalia.log(`totp: dropped {dropped} invalid index row(s) from accounts.json`)
  end
  if storageMode == "keyring" then
    unlocked = true
  else
    vaultMissing = not vault.exists(vaultDeps)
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
