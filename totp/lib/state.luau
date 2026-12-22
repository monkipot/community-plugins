--!nonstrict

local M = {}

M.VERSION = 1

M.PANEL_ID = "monkipot/totp:panel"

M.INDEX = "index"
M.LOCK = "lock"
M.CODES = "codes"
M.IMPORT = "import_preview"
M.EXPORT = "export"
M.COMMAND = "command"

function M.publish(key: string, value: any)
  value.version = M.VERSION
  value.at = noctalia.nowMs()
  noctalia.state.set(key, value)
end

function M.send(action: string, params: any?)
  local command = if params ~= nil then params else {}
  command.action = action
  command.at = noctalia.nowMs()
  noctalia.state.set(M.COMMAND, command)
end

return M
