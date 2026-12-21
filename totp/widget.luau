--!nonstrict

local state = require("./lib/state.luau")

local glyph = noctalia.getConfig("glyph") or "key"
local lock = noctalia.state.get(state.LOCK)
local index = noctalia.state.get(state.INDEX)

local function render()
  local locked = if lock ~= nil then lock.unlocked ~= true else true
  local count = if index ~= nil and type(index.accounts) == "table" then #index.accounts else 0
  local storageKey = if lock ~= nil and lock.mode == "keyring"
    then "settings.storage_mode.options.keyring"
    else "settings.storage_mode.options.vault"
  local stateKey = if locked then "widget.locked" else "widget.unlocked"
  barWidget.render(ui.row({ gap = 6, align = "center" }, {
    ui.glyph({ name = glyph, size = 15, color = if locked then "on_surface_variant" else "primary" }),
  }))
  barWidget.setTooltip(`{count} · {noctalia.tr(storageKey)} · {noctalia.tr(stateKey)}`)
end

noctalia.state.watch(state.LOCK, function(value)
  lock = value
  render()
end)

noctalia.state.watch(state.INDEX, function(value)
  index = value
  render()
end)

function update()
  render()
end

function onClick()
  noctalia.togglePanel(state.PANEL_ID)
end

render()
