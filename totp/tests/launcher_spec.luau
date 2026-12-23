--!nonstrict

local t = require("./support/t")
local hostLib = require("./support/host")
local loader = require("./support/loader")
local sources = require("../_generated/sources")
local fixtures = require("./support/fixtures")

local A1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
local A2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

local INDEX_ROWS = {
  fixtures.account({ id = A1 }),
  fixtures.account({ id = A2, issuer = "GitLab", label = "work", algorithm = "SHA256", digits = 8, period = 60 }),
}

local function startLauncher(initialState, config)
  local host = hostLib.new()
  if config then
    for key, value in config do
      host.config[key] = value
    end
  end
  if initialState then
    for key, value in initialState do
      host.state[key] = value
    end
  end
  local runtime = loader.entry(sources, host, "launcher.luau").start()
  return host, runtime
end

t.test("a locked vault shows a single unlock hint that opens the panel", function()
  local host, runtime = startLauncher({
    lock = { version = 1, at = 0, unlocked = false, mode = "vault" },
  })
  runtime.call("onQuery", "")
  t.eq(#host.results, 1)
  t.eq(host.results[1].id, "panel")
  t.eq(host.results[1].glyph, "lock")
  runtime.call("onActivate", "panel")
  t.eq(host.panelsToggled, 1)
  t.eq(host.lastPanel, "monkipot/totp:panel")
end)

t.test("an empty query lists every account and asks the service for all codes", function()
  local host, runtime = startLauncher({
    lock = { version = 1, at = 0, unlocked = true, mode = "vault" },
    index = { version = 1, at = 0, accounts = INDEX_ROWS },
    codes = { version = 1, at = 0, codes = {} },
  })
  runtime.call("onQuery", "")
  t.eq(#host.results, 2)
  t.eq(host.results[1].id, "copy:" .. A1)
  t.eq(host.results[1].title, "GitHub · perso")
  local command = host.state.command
  t.eq(command.action, "generate")
  t.eq(command.ids, { A1, A2 })
end)

t.test("a query filters accounts fuzzily and only requests the matches", function()
  local host, runtime = startLauncher({
    lock = { version = 1, at = 0, unlocked = true, mode = "vault" },
    index = { version = 1, at = 0, accounts = INDEX_ROWS },
    codes = { version = 1, at = 0, codes = {} },
  })
  runtime.call("onQuery", "hub")
  t.eq(#host.results, 1)
  t.eq(host.results[1].id, "copy:" .. A1)
  local command = host.state.command
  t.eq(command.ids, { A1 })
  runtime.call("onQuery", "  git  ")
  t.eq(#host.results, 2)
  t.eq(host.resultsText, "  git  ")
end)

t.test("published codes stay hidden from subtitles and OSD unless reveal is on", function()
  local host, runtime = startLauncher({
    lock = { version = 1, at = 0, unlocked = true, mode = "vault" },
    index = { version = 1, at = 0, accounts = INDEX_ROWS },
    codes = { version = 1, at = 0, codes = { [A1] = "123456" } },
  })
  runtime.call("onQuery", "")
  t.eq(host.results[1].subtitle, "launcher.copy_hint")
  t.eq(host.results[2].subtitle, "launcher.copy_hint")

  runtime.call("onActivate", "copy:" .. A1)
  t.eq(host.clipboard, "123456")
  t.eq(#host.osdShown, 1)
  t.eq(host.osdShown[1].value, "••• •••")
  local command = host.state.command
  t.eq(command.action, "copied")
  t.eq(command.id, A1)
end)

t.test("with reveal on, subtitles and OSD show the code", function()
  local host, runtime = startLauncher({
    lock = { version = 1, at = 0, unlocked = true, mode = "vault" },
    index = { version = 1, at = 0, accounts = INDEX_ROWS },
    codes = { version = 1, at = 0, codes = { [A1] = "123456" } },
  }, { reveal_codes = true })
  runtime.call("onQuery", "")
  t.eq(host.results[1].subtitle, 'launcher.code_hint {"code":"123456"}')

  runtime.call("onActivate", "copy:" .. A1)
  t.eq(host.osdShown[1].value, "123456")
end)

t.test("no match shows a fallback result", function()
  local host, runtime = startLauncher({
    lock = { version = 1, at = 0, unlocked = true, mode = "vault" },
    index = { version = 1, at = 0, accounts = INDEX_ROWS },
  })
  runtime.call("onQuery", "zzz")
  t.eq(#host.results, 1)
  t.eq(host.results[1].id, "panel")
  t.eq(host.results[1].title, "launcher.no_match")
end)

return {}
