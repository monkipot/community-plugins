--!nonstrict

local t = require("./support/t")
local hostLib = require("./support/host")
local loader = require("./support/loader")
local sources = require("../_generated/sources")

t.test("the shortcut tile toggles the panel", function()
  local host = hostLib.new()
  local runtime = loader.entry(sources, host, "shortcut.luau").start()
  runtime.call("onClick")
  t.eq(host.panelsToggled, 1)
  t.eq(host.lastPanel, "monkipot/totp:panel")
  runtime.call("onClick")
  t.eq(host.panelsToggled, 2)
end)

return {}
