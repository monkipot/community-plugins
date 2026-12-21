--!nonstrict

local state = require("./lib/state.luau")
local codegen = require("./lib/codegen.luau")
local parts = require("./ui/parts.luau")

local FEEDBACK_MS = 2000
local URGENT_MS = 5000

local ctx = { query = "", draft = "", pinSeed = 0, copiedId = nil, copiedUntil = 0 }
local lock = nil
local index = nil
local codes = nil
local isOpen = false

local revealCodes = noctalia.getConfig("reveal_codes") == true

local function tr(key: string, subst)
  return noctalia.tr(key, subst)
end

local function trim(s: string): string
  return (string.gsub(s, "^%s*(.-)%s*$", "%1"))
end

local function codeFor(id: string): string?
  if codes ~= nil and type(codes.codes) == "table" then
    return codes.codes[id]
  end
  return nil
end

local function filteredRows(): { any }
  local rows = if index ~= nil and type(index.accounts) == "table" then index.accounts else {}
  local query = string.lower(trim(ctx.query))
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
  state.send("copied", { id = row.id })
  noctalia.osd.show("clipboard", parts.formatCode(code))
  ctx.copiedId = row.id
  ctx.copiedUntil = noctalia.nowMs() + FEEDBACK_MS
end

local function submitPin()
  if ctx.draft ~= "" then
    state.send("unlock", { pin = ctx.draft })
  end
end

local function displayName(row): string
  local issuer = row.issuer or ""
  local label = row.label or ""
  if issuer ~= "" and label ~= "" then
    return `{issuer} · {label}`
  elseif issuer ~= "" then
    return issuer
  end
  return if label ~= "" then label else "?"
end

local function accountRow(row)
  local now = noctalia.nowMs()
  local code = codeFor(row.id)
  local display = if code ~= nil and revealCodes then parts.formatCode(code) else "••• •••"
  local periodMs = (row.period or 30) * 1000
  local remaining = codegen.remainingMs(now, periodMs)
  local fraction = math.clamp(remaining / periodMs, 0, 1)
  local urgent = remaining <= URGENT_MS
  local highlight = ctx.copiedId == row.id and now < ctx.copiedUntil
  return ui.row({
    key = `row-{row.id}`,
    gap = 10,
    align = "center",
    padding = 10,
    radius = 10,
    fill = if highlight then "primary/0.15" else "surface_container/0.45",
    onClick = function()
      copyCode(row)
      render()
    end,
    tooltip = tr("panel.copy_hint"),
  }, parts.nodes(
    ui.column({ gap = 2, flexGrow = 1 }, parts.nodes(
      ui.label({ text = displayName(row), fontSize = 12, fontWeight = "semibold", color = "on_surface", maxLines = 1 }),
      ui.label({ text = display, fontSize = 18, fontWeight = "semibold", color = if urgent then "error" else "primary" })
    )),
    ui.column({ gap = 4, align = "end" }, parts.nodes(
      ui.label({ text = `{math.ceil(remaining / 1000)}s`, fontSize = 11, color = if urgent then "error" else "on_surface_variant" }),
      ui.progress({
        width = 56,
        height = 4,
        progress = fraction,
        fill = if urgent then "error" else "primary",
        track = parts.TRACK,
        radius = 3,
      })
    ))
  ))
end

local function headerRow(count: number)
  return ui.row({ gap = 8, align = "center" }, parts.nodes(
    ui.glyph({ name = "key", size = 18, color = "primary" }),
    parts.title(tr("panel.title"), { flexGrow = 1 }),
    ui.label({ text = tr("panel.accounts_count", { n = count }), fontSize = 11, color = "on_surface_variant" }),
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

local function footerRow(count: number)
  local storageKey = if lock ~= nil and lock.mode == "keyring"
    then "settings.storage_mode.options.keyring"
    else "settings.storage_mode.options.vault"
  return ui.row({ gap = 8, align = "center" }, parts.nodes(
    parts.caption(`{count} · {tr(storageKey)}`, nil, { flexGrow = 1 }),
    ui.button({
      glyph = "settings",
      variant = "ghost",
      tooltip = tr("panel.settings"),
      onClick = function()
        panel.close()
        noctalia.openSettings()
      end,
    })
  ))
end

local function pinScreen()
  local children = {}
  if lock ~= nil and lock.error ~= nil then
    if lock.error == "auth_failed" then
      table.insert(children, parts.banner("error", "alert-circle", tr("panel.wrong_pin"), nil, "pin-error"))
    elseif lock.error ~= "vault_missing" then
      table.insert(children, parts.banner("error", "alert-circle", tr("panel.error_generic"), lock.error, "pin-error"))
    end
  end
  table.insert(children, ui.input({
    key = `pin-{ctx.pinSeed}`,
    password = true,
    focus = true,
    placeholder = tr("panel.pin_placeholder"),
    onChange = function(value)
      ctx.draft = value
      render()
    end,
    onSubmit = function(value)
      ctx.draft = value
      submitPin()
    end,
  }))
  table.insert(children, ui.button({
    text = tr("panel.unlock"),
    variant = "primary",
    enabled = ctx.draft ~= "",
    onClick = function()
      submitPin()
    end,
  }))
  return parts.card(children, { key = "pin", gap = 10 })
end

function render()
  if not isOpen then
    return
  end
  local body = {}
  local lockedScreen = lock ~= nil and lock.mode == "vault" and lock.unlocked ~= true
  if lockedScreen then
    table.insert(body, pinScreen())
  elseif index == nil then
    table.insert(body, parts.card({ parts.caption(tr("panel.starting")) }, { key = "starting" }))
  else
    local rows = filteredRows()
    table.insert(body, headerRow(#rows))
    table.insert(body, searchRow())
    local content = {}
    if #rows == 0 then
      table.insert(content, emptyCard(#index.accounts))
    else
      for _, row in rows do
        table.insert(content, accountRow(row))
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
    ctx.pinSeed += 1
  else
    ctx.copiedId = nil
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

function onOpen(_context)
  isOpen = true
  lock = noctalia.state.get(state.LOCK)
  index = noctalia.state.get(state.INDEX)
  codes = noctalia.state.get(state.CODES)
  ctx.query = ""
  ctx.draft = ""
  ctx.copiedId = nil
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
