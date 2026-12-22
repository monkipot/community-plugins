--!nonstrict

local t = require("./support/t")
local codegen = require("../lib/codegen")

local function makeTotp(overrides)
  local account = {
    type = "TOTP",
    issuer = "Example",
    label = "alice",
    secret = "JBSWY3DPEHPK3PXP",
    algorithm = "SHA1",
    digits = 6,
    period = 30,
  }
  for k, v in overrides or {} do
    account[k] = v
  end
  return account
end

local function makeHotp(overrides)
  local account = {
    type = "HOTP",
    issuer = "Example",
    label = "counter",
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
    algorithm = "SHA1",
    digits = 6,
    counter = 4,
  }
  for k, v in overrides or {} do
    account[k] = v
  end
  return account
end

local function fakeDeps(opts)
  opts = opts or {}
  local d
  d = {
    calls = { writes = {}, removed = {}, argvs = {} },
    commandExists = function()
      return opts.commandExists ~= false
    end,
    nowMs = function()
      return 59_000
    end,
    dataDir = function()
      if opts.noDataDir then
        return nil
      end
      return "/data"
    end,
    writeFile = function(path, contents)
      table.insert(d.calls.writes, { path = path, contents = contents })
      return opts.writeOk ~= false
    end,
    removeFile = function(path)
      table.insert(d.calls.removed, path)
    end,
    stageFiles = function(paths, onDone)
      table.insert(d.calls.argvs, { "umask", table.concat(paths, " ") })
      onDone(opts.stageOk ~= false)
    end,
    runAsync = function(argv, onResult, _timeoutMs)
      table.insert(d.calls.argvs, argv)
      if argv[1] == "chmod" then
        onResult({ exitCode = opts.chmodExit or 0, stdout = "", stderr = "", timedOut = false })
      else
        onResult({
          exitCode = opts.exit or 0,
          stdout = if opts.stdout ~= nil then opts.stdout else "123456\n",
          stderr = "",
          timedOut = opts.timedOut == true,
        })
      end
      return true
    end,
  }
  return d
end

codegen.invalidate()

-- ── timeStep / remainingMs ──

t.test("timeStep floors to the RFC 6238 slot boundaries", function()
  t.eq(codegen.timeStep(59_000, 30), 1)
  t.eq(codegen.timeStep(59_999, 30), 1)
  t.eq(codegen.timeStep(60_000, 30), 2)
  t.eq(codegen.timeStep(0, 30), 0)
  t.eq(codegen.timeStep(1_234_567, 60), 20)
end)

t.test("remainingMs counts down and wraps on the boundary", function()
  t.eq(codegen.remainingMs(59_000, 30), 1_000)
  t.eq(codegen.remainingMs(59_999, 30), 1)
  t.eq(codegen.remainingMs(60_000, 30), 30_000)
  t.eq(codegen.remainingMs(45_500, 15), 14_500)
end)

-- ── buildArgv ──

t.test("TOTP argv uses lowercase digest, digits, base32 and the secret file", function()
  t.eq(codegen.buildArgv(makeTotp(), "/data/seed.tmp"), {
    "oathtool",
    "--totp=sha1",
    "--digits=6",
    "-b",
    "@/data/seed.tmp",
  })
end)

t.test("TOTP argv carries the SHA256 digest and 8 digits", function()
  t.eq(codegen.buildArgv(makeTotp({ algorithm = "SHA256", digits = 8 }), "/p"), {
    "oathtool",
    "--totp=sha256",
    "--digits=8",
    "-b",
    "@/p",
  })
end)

t.test("HOTP argv uses counter mode with the current counter", function()
  t.eq(codegen.buildArgv(makeHotp(), "/p"), {
    "oathtool",
    "--hotp",
    "--counter=4",
    "--digits=6",
    "-b",
    "@/p",
  })
end)

-- ── parseResult ──

t.test("parseResult accepts exactly digits digits, with surrounding whitespace", function()
  t.eq(codegen.parseResult("123456\n", 6), "123456")
  t.eq(codegen.parseResult(" 123456 \n", 6), "123456")
  t.eq(codegen.parseResult("12345678\n", 8), "12345678")
end)

t.test("parseResult rejects wrong length and non-numeric output", function()
  t.eq(codegen.parseResult("12345\n", 6), nil)
  t.eq(codegen.parseResult("1234567\n", 6), nil)
  t.eq(codegen.parseResult("12345678\n", 6), nil)
  t.eq(codegen.parseResult("abcdef\n", 6), nil)
  t.eq(codegen.parseResult("", 6), nil)
  t.eq(codegen.parseResult(nil, 6), nil)
end)

-- ── generate: happy path and caching ──

t.test("generate writes a seed file, runs oathtool, cleans up and caches", function()
  local deps = fakeDeps()
  local result
  codegen.generate("acct-1", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function(code, e)
    result = { code = code, err = e }
  end)
  t.eq(result.err, nil)
  t.eq(result.code, "123456")
  t.eq(#deps.calls.writes, 1)
  t.eq(deps.calls.writes[1].contents, "JBSWY3DPEHPK3PXP")
  t.eq(deps.calls.writes[1].path, "/data/totp-seed-acct-1-1.tmp")
  t.eq(deps.calls.argvs[1][1], "umask")
  t.eq(deps.calls.argvs[2], { "chmod", "600", "/data/totp-seed-acct-1-1.tmp" })
  t.eq(deps.calls.argvs[3][1], "oathtool")
  t.eq(deps.calls.argvs[3][#deps.calls.argvs[3]], "@/data/totp-seed-acct-1-1.tmp")
  t.eq(deps.calls.removed, { "/data/totp-seed-acct-1-1.tmp" })
  t.eq(codegen.cached("acct-1", makeTotp(), 59_000), "123456")
  t.eq(codegen.cached("acct-1", makeTotp(), 90_000), nil)
end)

t.test("generate serves the same slot from cache without touching the disk", function()
  local deps = fakeDeps()
  codegen.generate("acct-2", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function() end)
  local writesAfterFirst = #deps.calls.writes
  local result
  codegen.generate("acct-2", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function(code, e)
    result = { code = code, err = e }
  end)
  t.eq(result.err, nil)
  t.eq(result.code, "123456")
  t.eq(#deps.calls.writes, writesAfterFirst)
  t.eq(#deps.calls.argvs, 3)
end)

t.test("generate caches HOTP by counter, not by time", function()
  local deps = fakeDeps()
  codegen.generate("acct-3", makeHotp(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", deps, function() end)
  t.eq(codegen.cached("acct-3", makeHotp(), 59_000), "123456")
  t.eq(codegen.cached("acct-3", makeHotp({ counter = 5 }), 59_000), nil)
end)

t.test("invalidate clears one account or the whole cache", function()
  local deps = fakeDeps()
  codegen.generate("acct-4", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function() end)
  codegen.generate("acct-5", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function() end)
  codegen.invalidate("acct-4")
  t.eq(codegen.cached("acct-4", makeTotp(), 59_000), nil)
  t.eq(codegen.cached("acct-5", makeTotp(), 59_000), "123456")
  codegen.invalidate()
  t.eq(codegen.cached("acct-5", makeTotp(), 59_000), nil)
end)

t.test("generate keeps only the newest slot per account", function()
  local deps = fakeDeps({ nowMs = function()
    return 59_000
  end })
  codegen.generate("acct-16", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function() end)
  t.eq(codegen.cached("acct-16", makeTotp(), 59_000), "123456")

  deps.nowMs = function()
    return 89_000
  end
  codegen.generate("acct-16", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function() end)
  t.eq(codegen.cached("acct-16", makeTotp(), 89_000), "123456")
  t.eq(codegen.cached("acct-16", makeTotp(), 59_000), nil)
end)

-- ── generate: failure paths ──

t.test("generate rejects a missing or empty seed before any side effect", function()
  local deps = fakeDeps()
  local result
  codegen.generate("acct-6", makeTotp(), nil, deps, function(code, e)
    result = { code = code, err = e }
  end)
  t.eq(result.code, nil)
  t.eq(result.err.code, "missing_secret")
  t.eq(#deps.calls.writes, 0)
  t.eq(#deps.calls.argvs, 0)
end)

t.test("generate forwards the normalize error for an invalid account", function()
  local deps = fakeDeps()
  local result
  codegen.generate("acct-7", makeTotp({ digits = 7 }), "JBSWY3DPEHPK3PXP", deps, function(code, e)
    result = { code = code, err = e }
  end)
  t.eq(result.code, nil)
  t.eq(result.err.code, "invalid_param")
  t.eq(#deps.calls.argvs, 0)
end)

t.test("generate reports a missing oathtool as missing_dependency", function()
  local deps = fakeDeps({ commandExists = false })
  local result
  codegen.generate("acct-8", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function(code, e)
    result = { code = code, err = e }
  end)
  t.eq(result.code, nil)
  t.eq(result.err.code, "missing_dependency")
  t.eq(#deps.calls.writes, 0)
end)

t.test("generate fails closed when the seed file cannot be written", function()
  local deps = fakeDeps({ writeOk = false })
  local result
  codegen.generate("acct-9", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function(code, e)
    result = { code = code, err = e }
  end)
  t.eq(result.code, nil)
  t.eq(result.err.code, "write_failed")
  t.eq(#deps.calls.argvs, 1)
end)

t.test("generate fails closed when staging fails", function()
  local deps = fakeDeps({ stageOk = false })
  local result
  codegen.generate("acct-15", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function(code, e)
    result = { code = code, err = e }
  end)
  t.eq(result.code, nil)
  t.eq(result.err.code, "write_failed")
  t.eq(#deps.calls.removed, 1)
end)

t.test("generate removes the seed file when chmod fails", function()
  local deps = fakeDeps({ chmodExit = 1 })
  local result
  codegen.generate("acct-10", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function(code, e)
    result = { code = code, err = e }
  end)
  t.eq(result.code, nil)
  t.eq(result.err.code, "write_failed")
  t.eq(#deps.calls.removed, 1)
end)

t.test("generate removes the seed file and reports timeout", function()
  local deps = fakeDeps({ timedOut = true })
  local result
  codegen.generate("acct-11", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function(code, e)
    result = { code = code, err = e }
  end)
  t.eq(result.code, nil)
  t.eq(result.err.code, "timeout")
  t.eq(#deps.calls.removed, 1)
end)

t.test("generate reports a nonzero oathtool exit as process_error", function()
  local deps = fakeDeps({ exit = 1 })
  local result
  codegen.generate("acct-12", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function(code, e)
    result = { code = code, err = e }
  end)
  t.eq(result.code, nil)
  t.eq(result.err.code, "process_error")
  t.eq(#deps.calls.removed, 1)
  t.eq(codegen.cached("acct-12", makeTotp(), 59_000), nil)
end)

t.test("generate reports malformed oathtool output as invalid_output", function()
  local deps = fakeDeps({ stdout = "not-a-code\n" })
  local result
  codegen.generate("acct-13", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function(code, e)
    result = { code = code, err = e }
  end)
  t.eq(result.code, nil)
  t.eq(result.err.code, "invalid_output")
  t.eq(codegen.cached("acct-13", makeTotp(), 59_000), nil)
end)

t.test("generate fails cleanly when the data dir is unavailable", function()
  local deps = fakeDeps({ noDataDir = true })
  local result
  codegen.generate("acct-14", makeTotp(), "JBSWY3DPEHPK3PXP", deps, function(code, e)
    result = { code = code, err = e }
  end)
  t.eq(result.code, nil)
  t.eq(result.err.code, "data_dir_unavailable")
  t.eq(#deps.calls.writes, 0)
end)

return {}
