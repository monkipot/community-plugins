--!nonstrict

local storageMode = noctalia.getConfig("storage_mode")
local lockOnIdle = noctalia.getConfig("lock_on_idle")
local clipboardClearSeconds = noctalia.getConfig("clipboard_clear_seconds")
local revealCodes = noctalia.getConfig("reveal_codes")
local sortMode = noctalia.getConfig("sort")

function onIpc(event, payload)
  noctalia.log("totp service: unhandled IPC event " .. tostring(event))
end
