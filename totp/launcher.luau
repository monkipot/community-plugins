--!nonstrict

local state = require("./lib/state.luau")

local lock = noctalia.state.get(state.LOCK)
local index = noctalia.state.get(state.INDEX)
local codes = noctalia.state.get(state.CODES)
local revealCodes = noctalia.getConfig("reveal_codes") == true
local rawQuery = ""
local query = ""

local function tr(key: string, subst)
  return noctalia.tr(key, subst)
end

local function codeFor(id: string): string?
  if codes ~= nil and type(codes.codes) == "table" then
    return codes.codes[id]
  end
  return nil
end

local function accountResult(row)
  local code = codeFor(row.id)
  local issuer = row.issuer or ""
  local label = row.label or ""
  local name = if issuer ~= "" and label ~= "" then `{issuer} · {label}` elseif issuer ~= "" then issuer else label
  return {
    id = `copy:{row.id}`,
    title = name,
    subtitle = if code ~= nil and revealCodes then tr("launcher.code_hint", { code = code }) else tr("launcher.copy_hint"),
    glyph = "key",
    score = 1000,
  }
end

local function results(text: string): { any }
  local rows = if index ~= nil and type(index.accounts) == "table" then index.accounts else {}
  local out = {}
  if lock ~= nil and lock.mode == "vault" and lock.unlocked ~= true then
    table.insert(out, {
      id = "panel",
      title = tr("launcher.locked_title"),
      subtitle = tr("launcher.locked_hint"),
      glyph = "lock",
    })
    return out
  end
  for _, row in rows do
    if text == "" then
      table.insert(out, accountResult(row))
    else
      local score = noctalia.fuzzyScore(text, `{row.issuer or ""} {row.label or ""}`)
      if score ~= nil then
        local result = accountResult(row)
        result.score = score
        table.insert(out, result)
      end
    end
  end
  if #out == 0 then
    table.insert(out, { id = "panel", title = tr("launcher.no_match"), glyph = "key" })
  end
  return out
end

function onQuery(text)
  rawQuery = text
  query = noctalia.string.trim(text)
  local list = results(query)
  launcher.setResults(rawQuery, list)
  local ids = {}
  for _, result in list do
    if string.sub(result.id, 1, 5) == "copy:" then
      table.insert(ids, string.sub(result.id, 6))
    end
  end
  state.send("generate", { ids = ids })
end

function onActivate(id)
  if id == "panel" then
    noctalia.togglePanel(state.PANEL_ID)
    return
  end
  if string.sub(id, 1, 5) == "copy:" then
    local rowId = string.sub(id, 6)
    local code = codeFor(rowId)
    if code ~= nil then
      noctalia.copyToClipboard(code, "text/plain")
      noctalia.osd.show("clipboard", if revealCodes then code else "••• •••")
      state.send("copied", { id = rowId })
    end
  end
end

noctalia.state.watch(state.CODES, function(value)
  codes = value
  launcher.setResults(rawQuery, results(query))
end)

noctalia.state.watch(state.INDEX, function(value)
  index = value
  launcher.setResults(rawQuery, results(query))
end)

noctalia.state.watch(state.LOCK, function(value)
  lock = value
  launcher.setResults(rawQuery, results(query))
end)
