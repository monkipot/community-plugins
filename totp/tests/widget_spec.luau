--!nonstrict

local t = require("./support/t")
local hostLib = require("./support/host")
local loader = require("./support/loader")
local sources = require("../_generated/sources")
local fixtures = require("./support/fixtures")

local INDEX_ROWS = {
  fixtures.account({ id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }),
  fixtures.account({ id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", issuer = "GitLab", label = "work", algorithm = "SHA256", digits = 8, period = 60 }),
}

local function startWidget(initialState, config)
  local host = hostLib.new()
  if config then
    for k, v in config do
      host.config[k] = v
    end
  end
  if initialState then
    for key, value in initialState do
      host.state[key] = value
    end
  end
  local runtime = loader.entry(sources, host, "widget.luau").start()
  return host, runtime
end

t.test("the widget renders its glyph and a tooltip with count, mode and lock state", function()
  local host = startWidget({
    lock = { version = 1, at = 0, unlocked = false, mode = "vault" },
    index = { version = 1, at = 0, accounts = INDEX_ROWS },
  })
  local glyphs = host.findAll(host.barTree, "glyph")
  t.eq(#glyphs, 1)
  t.eq(glyphs[1].props.name, "key")
  t.eq(glyphs[1].props.color, "on_surface_variant")
  t.eq(host.tooltip, "2 · settings.storage_mode.options.vault · widget.locked")
end)

t.test("an unlocked vault colors the glyph and flips the tooltip", function()
  local host = startWidget({
    lock = { version = 1, at = 0, unlocked = true, mode = "vault" },
    index = { version = 1, at = 0, accounts = INDEX_ROWS },
  })
  local glyphs = host.findAll(host.barTree, "glyph")
  t.eq(glyphs[1].props.color, "primary")
  t.eq(host.tooltip, "2 · settings.storage_mode.options.vault · widget.unlocked")
end)

t.test("a published lock state re-renders the widget", function()
  local host = startWidget({
    lock = { version = 1, at = 0, unlocked = true, mode = "vault" },
    index = { version = 1, at = 0, accounts = INDEX_ROWS },
  })
  host.globals.noctalia.state.set("lock", { version = 1, at = 0, unlocked = false, mode = "vault" })
  local glyphs = host.findAll(host.barTree, "glyph")
  t.eq(glyphs[1].props.color, "on_surface_variant")
end)

t.test("the glyph setting is honored and clicking opens the panel", function()
  local host, runtime = startWidget({}, { glyph = "shield" })
  local glyphs = host.findAll(host.barTree, "glyph")
  t.eq(glyphs[1].props.name, "shield")
  runtime.call("onClick")
  t.eq(host.panelsToggled, 1)
  t.eq(host.lastPanel, "monkipot/totp:panel")
end)

return {}
