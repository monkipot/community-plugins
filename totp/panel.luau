--!nonstrict

local state = require("./lib/state.luau")
local codegen = require("./lib/codegen.luau")
local parts = require("./ui/parts.luau")
local accountRowMod = require("./ui/account_row.luau")
local importScreenMod = require("./ui/import_screen.luau")
local exportScreenMod = require("./ui/export_screen.luau")

local FEEDBACK_MS = 2000

local ctx = {
  query = "",
  draft = "",
  confirmDraft = "",
  pinVisible = false,
  resetConfirm = nil,
  pinChange = { current = "", next = "", confirm = "" },
  pinSeed = 0,
  copiedId = nil,
  copiedUntil = 0,
  screen = nil,
  importDraft = "",
  importSeed = 0,
  importPreview = nil,
  exportId = nil,
  exportSnapshot = nil,
}
local lock = nil
local index = nil
local codes = nil
local exports = nil
local isOpen = false

local revealCodes = noctalia.getConfig("reveal_codes") == true

local function tr(key: string, subst)
  return noctalia.tr(key, subst)
end

local function codeFor(id: string): string?
  if codes ~= nil and type(codes.codes) == "table" then
    return codes.codes[id]
  end
  return nil
end

local function codeErrorFor(id: string): string?
  if codes ~= nil and type(codes.errors) == "table" then
    return codes.errors[id]
  end
  return nil
end

local function filteredRows(): { any }
  local rows = if index ~= nil and type(index.accounts) == "table" then index.accounts else {}
  local query = string.lower(noctalia.string.trim(ctx.query))
  local out = {}
  for _, row in rows do
    if query == "" then
      table.insert(out, row)
    else
      local hay = string.lower(`{(row.issuer or "")} {(row.label or "")}`)
      if string.find(hay, query, 1, true) then
        table.insert(out, row)
      end
    end
  end
  return out
end

local function requestGenerate()
  local ids = {}
  for _, row in filteredRows() do
    table.insert(ids, row.id)
  end
  state.send("generate", { ids = ids })
end

local function copyCode(row)
  local code = codeFor(row.id)
  if code == nil then
    return
  end
  noctalia.copyToClipboard(code, "text/plain")
  state.send("copied", { id = row.id, code = code })
  noctalia.osd.show("clipboard", if revealCodes then parts.formatCode(code) else "••• •••")
  ctx.copiedId = row.id
  ctx.copiedUntil = noctalia.nowMs() + FEEDBACK_MS
end

local function submitPin()
  if ctx.draft == "" then
    return
  end
  if lock ~= nil and lock.vaultMissing == true and ctx.confirmDraft ~= ctx.draft then
    return
  end
  state.send("unlock", { pin = ctx.draft })
end

local function headerRow(count: number, importEnabled: boolean)
  return ui.row({ gap = 8, align = "center" }, parts.nodes(
    ui.glyph({ name = "key", size = 18, color = "primary" }),
    parts.title(tr("panel.title"), { flexGrow = 1 }),
    ui.label({ text = tr("panel.accounts_count", { n = count }), fontSize = 11, color = "on_surface_variant" }),
    ui.button({
      key = "open-import",
      glyph = "download",
      variant = "ghost",
      enabled = importEnabled,
      tooltip = tr("panel.import_title"),
      onClick = function()
        ctx.screen = "import"
        render()
      end,
    }),
    ui.button({
      glyph = "lock",
      variant = "ghost",
      tooltip = tr("panel.lock"),
      onClick = function()
        state.send("lock")
      end,
    })
  ))
end

local function searchRow()
  return ui.input({
    key = "search",
    placeholder = tr("panel.search_placeholder"),
    onChange = function(value)
      ctx.query = value
      render()
      requestGenerate()
    end,
    onSubmit = function(value)
      ctx.query = value
    end,
  })
end

local function emptyCard(total: number)
  if total == 0 then
    return parts.card(parts.nodes(
      ui.glyph({ name = "key", size = 24, color = "on_surface_variant" }),
      parts.title(tr("panel.empty_title")),
      parts.caption(tr("panel.empty_body"))
    ), { key = "empty", align = "center", gap = 8 })
  end
  return parts.card({ parts.caption(tr("panel.no_match")) }, { key = "no-match", align = "center" })
end

local function changePinScreen()
  local form = ctx.pinChange
  local children = {}
  if lock ~= nil and lock.error ~= nil then
    if lock.error == "auth_failed" then
      table.insert(children, parts.banner("error", "alert-circle", tr("panel.current_wrong"), nil, "pin-change-error"))
    elseif lock.error == "weak_pin" then
      table.insert(children, parts.banner("error", "shield", tr("panel.weak_pin"), nil, "pin-change-error"))
    elseif lock.error == "vault_busy" then
      table.insert(children, parts.banner("error", "timer", tr("panel.vault_busy"), nil, "pin-change-error"))
    else
      table.insert(children, parts.banner("error", "alert-circle", tr("panel.error_generic"), lock.error, "pin-change-error"))
    end
  end
  table.insert(children, ui.input({
    key = "pin-change-current",
    password = true,
    focus = true,
    placeholder = tr("panel.current_pin_placeholder"),
    onChange = function(value)
      ctx.pinChange.current = value
      render()
    end,
  }))
  table.insert(children, ui.input({
    key = "pin-change-next",
    password = true,
    placeholder = tr("panel.new_pin_placeholder"),
    onChange = function(value)
      ctx.pinChange.next = value
      render()
    end,
  }))
  table.insert(children, ui.input({
    key = "pin-change-confirm",
    password = true,
    placeholder = tr("panel.confirm_pin_placeholder"),
    onChange = function(value)
      ctx.pinChange.confirm = value
      render()
    end,
  }))
  table.insert(children, ui.button({
    key = "pin-change-submit",
    text = tr("panel.change_pin"),
    variant = "primary",
    enabled = form.current ~= "" and form.next ~= "" and form.next == form.confirm,
    onClick = function()
      state.send("change_pin", { current = form.current, next = form.next })
    end,
  }))
  table.insert(children, ui.button({
    text = tr("panel.cancel"),
    variant = "ghost",
    onClick = function()
      ctx.screen = nil
      ctx.pinChange = { current = "", next = "", confirm = "" }
      render()
    end,
  }))
  return parts.card(children, { key = "pin-change", gap = 10 })
end

local function footerRow(count: number)
  local storageKey = if lock ~= nil and lock.mode == "keyring"
    then "settings.storage_mode.options.keyring"
    else "settings.storage_mode.options.vault"
  local children = { parts.caption(`{count} · {tr(storageKey)}`, nil, { flexGrow = 1 }) }
  if lock ~= nil and lock.mode == "vault" and lock.unlocked == true then
    table.insert(children, ui.button({
      key = "open-change-pin",
      glyph = "key-round",
      variant = "ghost",
      tooltip = tr("panel.change_pin"),
      onClick = function()
        ctx.pinChange = { current = "", next = "", confirm = "" }
        ctx.screen = "pin-change"
        render()
      end,
    }))
  end
  table.insert(children, ui.button({
    glyph = "settings",
    variant = "ghost",
    tooltip = tr("panel.settings"),
    onClick = function()
      panel.close()
      noctalia.openSettings()
    end,
  }))
  return ui.row({ gap = 8, align = "center" }, children)
end

local function pinScreen()
  local creating = lock ~= nil and lock.vaultMissing == true
  local children = {}
  if lock ~= nil and lock.error ~= nil and lock.error ~= "vault_missing" then
    if lock.error == "auth_failed" then
      table.insert(children, parts.banner("error", "alert-circle", tr("panel.wrong_pin"), nil, "pin-error"))
    elseif lock.error == "weak_pin" then
      table.insert(children, parts.banner("error", "shield", tr("panel.weak_pin"), nil, "pin-error"))
    elseif lock.error == "pin_throttled" then
      table.insert(children, parts.banner("error", "timer", tr("panel.pin_throttled", { n = lock.retryAfter }), nil, "pin-error"))
    else
      table.insert(children, parts.banner("error", "alert-circle", tr("panel.error_generic"), lock.error, "pin-error"))
    end
  end
  table.insert(children, ui.input({
    key = `pin-{ctx.pinSeed}`,
    password = not ctx.pinVisible,
    focus = true,
    placeholder = tr(if creating then "panel.create_pin_placeholder" else "panel.pin_placeholder"),
    onChange = function(value)
      ctx.draft = value
      render()
    end,
    onSubmit = function(value)
      ctx.draft = value
      submitPin()
    end,
  }))
  local ready = ctx.draft ~= ""
  if creating then
    table.insert(children, ui.input({
      key = `pin-confirm-{ctx.pinSeed}`,
      password = not ctx.pinVisible,
      placeholder = tr("panel.create_confirm_placeholder"),
      onChange = function(value)
        ctx.confirmDraft = value
        render()
      end,
      onSubmit = function(value)
        ctx.confirmDraft = value
        submitPin()
      end,
    }))
    ready = ctx.draft ~= "" and ctx.confirmDraft == ctx.draft
  end
  table.insert(children, ui.row({ gap = 8, align = "center" }, parts.nodes(
    ui.button({
      text = tr(if creating then "panel.create" else "panel.unlock"),
      variant = "primary",
      flexGrow = 1,
      enabled = ready,
      onClick = function()
        submitPin()
      end,
    }),
    if creating then
      ui.button({
        key = `pin-reveal-{ctx.pinSeed}`,
        glyph = if ctx.pinVisible then "eye-off" else "eye",
        variant = "ghost",
        tooltip = tr("panel.pin_reveal"),
        onClick = function()
          ctx.pinVisible = not ctx.pinVisible
          render()
        end,
      })
    else nil
  )))
  if creating then
    table.insert(children, parts.caption(tr("panel.create_hint")))
    if string.match(ctx.draft, "^%d+$") ~= nil and #ctx.draft < 12 then
      table.insert(children, parts.caption(tr("panel.short_numeric_pin"), "error"))
    end
  else
    if ctx.resetConfirm == true then
      table.insert(children, parts.caption(tr("panel.reset_warning"), "error"))
      table.insert(children, ui.row({ gap = 8, align = "center" }, parts.nodes(
        ui.button({
          key = "pin-reset-confirm",
          text = tr("panel.reset_confirm"),
          variant = "primary",
          onClick = function()
            ctx.resetConfirm = nil
            state.send("reset_vault")
            render()
          end,
        }),
        ui.button({
          key = "pin-reset-cancel",
          text = tr("panel.cancel"),
          variant = "ghost",
          onClick = function()
            ctx.resetConfirm = nil
            render()
          end,
        })
      )))
    else
      table.insert(children, ui.button({
        key = "pin-reset",
        text = tr("panel.forgot_pin"),
        variant = "ghost",
        onClick = function()
          ctx.resetConfirm = true
          render()
        end,
      }))
    end
  end
  return parts.card(children, { key = "pin", gap = 10 })
end

local function analyzeImport()
  local dir = noctalia.pluginDataDir()
  if type(dir) ~= "string" then
    return
  end
  local path = `{dir}/import-{noctalia.nowMs()}.tmp`
  noctalia.runAsync({
    "sh",
    "-c",
    'umask 077; for p in "$@"; do : > "$p"; done',
    "sh",
    path,
  }, function(stageResult)
    if stageResult == nil or stageResult.timedOut or stageResult.exitCode ~= 0 then
      noctalia.log("totp: import could not stage the file")
      return
    end
    if not noctalia.writeFile(path, ctx.importDraft or "") then
      noctalia.removeFile(path)
      noctalia.log("totp: import could not write the staged file")
      return
    end
    state.send("import", { file = path })
  end, 2000)
end

local function closeImport()
  if ctx.importPreview ~= nil and ctx.importPreview.batch ~= nil then
    state.send("import_cancel", { batch = ctx.importPreview.batch })
  end
  ctx.screen = nil
  ctx.importDraft = ""
  ctx.importPreview = nil
  ctx.importSeed += 1
  render()
end

local function versionMismatch(): boolean
  for _, snapshot in { lock, index, codes } do
    if snapshot ~= nil and snapshot.version ~= nil and snapshot.version > state.VERSION then
      return true
    end
  end
  return false
end

function render()
  if not isOpen then
    return
  end
  local body = {}
  local lockedScreen = lock ~= nil and lock.mode == "vault" and lock.unlocked ~= true
  if versionMismatch() then
    table.insert(body, parts.banner("error", "alert-circle", tr("panel.reload_needed"), nil, "version"))
  elseif lockedScreen then
    table.insert(body, pinScreen())
  elseif ctx.screen == "import" then
    table.insert(body, importScreenMod.render(ctx, {
      tr = tr,
      onBack = closeImport,
      onDraft = function(value)
        ctx.importDraft = value
        render()
      end,
      onAnalyze = analyzeImport,
      onConfirm = function()
        if ctx.importPreview ~= nil then
          state.send("import_confirm", { batch = ctx.importPreview.batch })
        end
      end,
      onCancel = closeImport,
    }))
  elseif ctx.screen == "export" then
    local row = nil
    for _, account in if index ~= nil and type(index.accounts) == "table" then index.accounts else {} do
      if account.id == ctx.exportId then
        row = account
      end
    end
    table.insert(body, exportScreenMod.render(ctx, {
      tr = tr,
      row = row,
      onBack = function()
        state.send("export_close")
        ctx.screen = nil
        ctx.exportId = nil
        ctx.exportSnapshot = nil
        ctx.exportConfirm = nil
        render()
      end,
      onCopy = function()
        state.send("export_copy", { id = ctx.exportId })
      end,
      onConfirm = function()
        ctx.exportConfirm = true
        render()
      end,
      onRender = render,
    }))
  elseif ctx.screen == "pin-change" then
    table.insert(body, changePinScreen())
  elseif index == nil then
    table.insert(body, parts.card({ parts.caption(tr("panel.starting")) }, { key = "starting" }))
  else
    local rows = filteredRows()
    if lock ~= nil and lock.pinChanged == true then
      table.insert(body, parts.banner("success", "shield-check", tr("panel.pin_changed"), nil, "pin-changed"))
    end
    if lock ~= nil and lock.indexError == true then
      table.insert(body, parts.banner("error", "alert-circle", tr("panel.index_error"), nil, "index-error"))
    end
    if lock ~= nil and lock.created == true then
      table.insert(body, parts.banner("success", "shield-check", tr("panel.vault_created"), nil, "vault-created"))
    end
    if lock ~= nil and lock.storageMismatch == true then
      table.insert(body, parts.banner("warning", "warning", tr("panel.storage_mismatch"), nil, "storage-mismatch"))
    end
    table.insert(body, headerRow(#rows, lock == nil or lock.indexError ~= true))
    table.insert(body, searchRow())
    local content = {}
    if #rows == 0 then
      table.insert(content, emptyCard(#index.accounts))
    else
      local now = noctalia.nowMs()
      for _, row in rows do
        table.insert(content, accountRowMod.render(row, {
          now = now,
          code = codeFor(row.id),
          error = codeErrorFor(row.id),
          revealCodes = revealCodes,
          highlight = ctx.copiedId == row.id and now < ctx.copiedUntil,
          tr = tr,
          onCopy = copyCode,
          onRender = render,
          onExport = function(account)
            ctx.exportId = account.id
            ctx.exportSnapshot = nil
            ctx.screen = "export"
            state.send("export", { id = account.id })
            render()
          end,
        }))
      end
    end
    table.insert(body, ui.scroll({ flexGrow = 1, gap = 8 }, content))
    table.insert(body, footerRow(#rows))
  end
  panel.render(ui.column({ flexGrow = 1, gap = 10 }, body))
end

noctalia.state.watch(state.LOCK, function(value)
  lock = value
  if value ~= nil and value.unlocked ~= true then
    ctx.draft = ""
    ctx.confirmDraft = ""
    ctx.pinVisible = false
    ctx.resetConfirm = nil
    ctx.pinSeed += 1
  else
    ctx.copiedId = nil
  end
  if value ~= nil and value.pinChanged == true then
    ctx.screen = nil
    ctx.pinChange = { current = "", next = "", confirm = "" }
  end
  render()
end)

noctalia.state.watch(state.INDEX, function(value)
  index = value
  render()
  requestGenerate()
end)

noctalia.state.watch(state.CODES, function(value)
  codes = value
  render()
end)

noctalia.state.watch(state.IMPORT, function(value)
  ctx.importPreview = value
  if value ~= nil and (value.done == true or value.cancelled == true) then
    ctx.screen = nil
    ctx.importDraft = ""
    ctx.importPreview = nil
    ctx.importSeed += 1
  end
  render()
end)

noctalia.state.watch(state.EXPORT, function(value)
  ctx.exportSnapshot = value
  if value ~= nil and value.cleared == true then
    if ctx.screen == "export" then
      ctx.screen = nil
      ctx.exportId = nil
      ctx.exportSnapshot = nil
      ctx.exportConfirm = nil
    end
  end
  render()
end)

function onOpen(_context)
  isOpen = true
  lock = noctalia.state.get(state.LOCK)
  index = noctalia.state.get(state.INDEX)
  codes = noctalia.state.get(state.CODES)
  exports = noctalia.state.get(state.EXPORT)
  ctx.query = ""
  ctx.draft = ""
  ctx.copiedId = nil
  ctx.screen = nil
  ctx.importDraft = ""
  ctx.importPreview = nil
  ctx.exportId = nil
  ctx.exportSnapshot = exports
  ctx.exportConfirm = nil
  panel.setWantsSecondTicks(true)
  state.send("panel", { open = true })
  requestGenerate()
  render()
end

function onClose()
  isOpen = false
  panel.setWantsSecondTicks(false)
  state.send("panel", { open = false })
end

function update()
  if not isOpen then
    return
  end
  render()
end
