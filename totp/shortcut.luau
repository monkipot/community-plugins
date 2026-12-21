--!nonstrict

local state = require("./lib/state.luau")

function onClick()
  noctalia.togglePanel(state.PANEL_ID)
end
