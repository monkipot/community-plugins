--!nonstrict

local t = require("./support/t")
local keyring = require("../lib/keyring")

local SEED = "JBSWY3DPEHPK3PXP"

local function fakeDeps(opts)
  opts = opts or {}
  local d
  d = {
    calls = { writes = {}, removed = {}, argvs = {} },
    commandExists = function()
      return opts.commandExists ~= false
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
          stdout = if opts.stdout ~= nil then opts.stdout else "",
          stderr = "",
          timedOut = opts.timedOut == true,
        })
      end
      return true
    end,
  }
  return d
end

t.test("store argv keeps the seed on a redirected file and the label as a positional", function()
  t.eq(keyring.buildStoreArgv("/data/k.tmp", "authenticator:GitHub perso", "a1"), {
    "sh",
    "-c",
    'secret-tool clear service noctalia-totp account "$3"; secret-tool store --label="$2" service noctalia-totp account "$3" < "$1"',
    "sh",
    "/data/k.tmp",
    "authenticator:GitHub perso",
    "a1",
  })
  t.eq(keyring.buildLookupArgv("a1"), {
    "secret-tool", "lookup", "service", "noctalia-totp", "account", "a1",
  })
  t.eq(keyring.buildClearArgv("a1"), {
    "secret-tool", "clear", "service", "noctalia-totp", "account", "a1",
  })
end)

t.test("store stages a 0600 seed file, runs the script and cleans up", function()
  local deps = fakeDeps()
  local result
  keyring.store(deps, "a1", SEED, "authenticator:GitHub perso", function(e)
    result = e
  end)
  t.eq(result, nil)
  t.eq(#deps.calls.writes, 1)
  t.eq(deps.calls.writes[1].contents, SEED)
  t.eq(deps.calls.argvs[1][1], "umask")
  t.eq(deps.calls.argvs[2], { "chmod", "600", "/data/keyring-seed-a1.tmp" })
  t.eq(deps.calls.argvs[3][1], "sh")
  t.eq(deps.calls.removed, { "/data/keyring-seed-a1.tmp" })
end)

t.test("store fails closed when staging fails", function()
  local deps = fakeDeps({ stageOk = false })
  local result
  keyring.store(deps, "a1", SEED, nil, function(e)
    result = e
  end)
  t.eq(result.code, "write_failed")
  t.eq(#deps.calls.argvs, 1)
end)

t.test("store rejects missing dependency, id or seed before side effects", function()
  local deps = fakeDeps({ commandExists = false })
  local result
  keyring.store(deps, "a1", SEED, nil, function(e)
    result = e
  end)
  t.eq(result.code, "missing_dependency")
  local deps2 = fakeDeps()
  local result2
  keyring.store(deps2, "", SEED, nil, function(e)
    result2 = e
  end)
  t.eq(result2.code, "missing_id")
  local deps3 = fakeDeps()
  local result3
  keyring.store(deps3, "a1", "", nil, function(e)
    result3 = e
  end)
  t.eq(result3.code, "missing_secret")
  t.eq(#deps3.calls.writes, 0)
end)

t.test("store fails closed on write, chmod and keyring errors", function()
  local deps = fakeDeps({ writeOk = false })
  local result
  keyring.store(deps, "a1", SEED, nil, function(e)
    result = e
  end)
  t.eq(result.code, "write_failed")
  t.eq(#deps.calls.argvs, 1)

  local deps2 = fakeDeps({ chmodExit = 1 })
  local result2
  keyring.store(deps2, "a1", SEED, nil, function(e)
    result2 = e
  end)
  t.eq(result2.code, "write_failed")
  t.eq(#deps2.calls.removed, 1)

  local deps3 = fakeDeps({ timedOut = true })
  local result3
  keyring.store(deps3, "a1", SEED, nil, function(e)
    result3 = e
  end)
  t.eq(result3.code, "keyring_locked")
  t.eq(#deps3.calls.removed, 1)

  local deps4 = fakeDeps({ exit = 1 })
  local result4
  keyring.store(deps4, "a1", SEED, nil, function(e)
    result4 = e
  end)
  t.eq(result4.code, "keyring_error")
  t.eq(#deps4.calls.removed, 1)
end)

t.test("lookup returns the trimmed seed, or nil without error when absent", function()
  local deps = fakeDeps({ stdout = "  " .. SEED .. "\n" })
  local result
  keyring.lookup(deps, "a1", function(seed, e)
    result = { seed = seed, err = e }
  end)
  t.eq(result.err, nil)
  t.eq(result.seed, SEED)

  local deps2 = fakeDeps({ stdout = "" })
  local result2
  keyring.lookup(deps2, "a1", function(seed, e)
    result2 = { seed = seed, err = e }
  end)
  t.eq(result2.err, nil)
  t.eq(result2.seed, nil)
end)

t.test("lookup maps timeouts and failures to typed errors", function()
  local deps = fakeDeps({ timedOut = true })
  local result
  keyring.lookup(deps, "a1", function(seed, e)
    result = { seed = seed, err = e }
  end)
  t.eq(result.seed, nil)
  t.eq(result.err.code, "keyring_locked")

  local deps2 = fakeDeps({ exit = 1 })
  local result2
  keyring.lookup(deps2, "a1", function(seed, e)
    result2 = { seed = seed, err = e }
  end)
  t.eq(result2.seed, nil)
  t.eq(result2.err.code, "keyring_error")

  local deps3 = fakeDeps({ commandExists = false })
  local result3
  keyring.lookup(deps3, "a1", function(seed, e)
    result3 = { seed = seed, err = e }
  end)
  t.eq(result3.err.code, "missing_dependency")
end)

t.test("clear reports success and typed errors", function()
  local deps = fakeDeps()
  local result
  keyring.clear(deps, "a1", function(e)
    result = e
  end)
  t.eq(result, nil)
  t.eq(deps.calls.argvs[1], keyring.buildClearArgv("a1"))

  local deps2 = fakeDeps({ timedOut = true })
  local result2
  keyring.clear(deps2, "a1", function(e)
    result2 = e
  end)
  t.eq(result2.code, "keyring_locked")
end)

return {}
