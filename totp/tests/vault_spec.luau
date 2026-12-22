--!nonstrict

local t = require("./support/t")
local vault = require("../lib/vault")

local SALT = string.rep("ab", 16)
local IV = string.rep("cd", 16)
local TAG = string.rep("0f", 32)

local function b64encode(bytes: string): string
  local map = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  local out = {}
  local acc, bits = 0, 0
  for i = 1, #bytes do
    acc = acc * 256 + string.byte(bytes, i)
    bits += 8
    while bits >= 6 do
      bits -= 6
      local value = math.floor(acc / 2 ^ bits) % 64
      table.insert(out, string.sub(map, value + 1, value + 1))
      acc = acc % 2 ^ bits
    end
  end
  if bits > 0 then
    local value = math.floor(acc * 2 ^ (6 - bits)) % 64
    table.insert(out, string.sub(map, value + 1, value + 1))
  end
  return table.concat(out)
end

local function hexOf(bytes: string): string
  local out = {}
  for i = 1, #bytes do
    table.insert(out, string.format("%02x", string.byte(bytes, i)))
  end
  return table.concat(out)
end

local DERIVED_OK = hexOf((function()
  local parts = {}
  for i = 0, 63 do
    table.insert(parts, string.char(i))
  end
  return table.concat(parts)
end)())

local DERIVED_WRONG = hexOf(string.rep("\254", 64))

local ARGON2_OK = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$" .. b64encode((function()
  local parts = {}
  for i = 0, 63 do
    table.insert(parts, string.char(i))
  end
  return table.concat(parts)
end)())

local ARGON2_WRONG = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$" .. b64encode(string.rep("\254", 64))

local KEY1_OK = string.sub(DERIVED_OK, 1, 64)
local KEY2_OK = string.sub(DERIVED_OK, 65, 128)

local CIPHERTEXT = "CIPHERTEXT"

local function fakeDeps(opts)
  opts = opts or {}
  local d
  local randCount = 0
  d = {
    files = {},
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
      d.files[path] = contents
      return opts.writeOk ~= false
    end,
    readFile = function(path)
      return d.files[path], nil
    end,
    removeFile = function(path)
      table.insert(d.calls.removed, path)
      d.files[path] = nil
    end,
    stageFiles = function(paths, onDone)
      onDone(opts.stageOk ~= false)
    end,
    runAsync = function(argv, onResult, _timeoutMs)
      table.insert(d.calls.argvs, argv)
      local done = function(exitCode, stdout)
        onResult({ exitCode = exitCode, stdout = stdout, stderr = "", timedOut = opts.timedOut == true })
      end
      if argv[1] == "chmod" then
        done(opts.chmodExit or 0, "")
      elseif argv[1] == "openssl" then
        randCount += 1
        done(opts.randExit or 0, if randCount == 1 then SALT else IV)
      elseif argv[1] == "sh" and string.find(argv[3], "argon2", 1, true) then
        done(opts.argon2Exit or 0, opts.argon2Out or ARGON2_OK)
      elseif argv[1] == "sh" and string.find(argv[3], "enc -d", 1, true) then
        d.files[argv[8]] = opts.decOut or '{"a":"JBSWY3DPEHPK3PXP"}'
        done(opts.decExit or 0, "")
      elseif argv[1] == "sh" and string.find(argv[3], "enc -aes", 1, true) then
        d.files[argv[8]] = CIPHERTEXT
        done(opts.encExit or 0, "")
      elseif argv[1] == "sh" and string.find(argv[3], "dgst", 1, true) then
        if opts.macExit ~= nil then
          done(opts.macExit, "")
        elseif opts.macOut ~= nil then
          done(0, opts.macOut)
        else
          local keyHex = d.files[argv[6]] or ""
          if #keyHex == 64 and string.match(keyHex, "^%x+$") then
            done(0, keyHex .. "\n /data/vault-macin.tmp\n")
          else
            done(0, "0000\n")
          end
        end
      end
      return true
    end,
  }
  return d
end

-- ── pure: header / parse ──

t.test("buildHeader encodes magic, version, params and hex material as ASCII", function()
  local header = vault.buildHeader(SALT, IV, vault.DEFAULT_PARAMS)
  t.eq(#header, vault.HEADER_LEN)
  t.eq(#header, 75)
  t.eq(string.sub(header, 1, 6), "NCTOTP")
  t.eq(string.byte(header, 7), 1)
  t.eq(string.byte(header, 8), vault.DEFAULT_PARAMS.t)
  t.eq(string.byte(header, 9) * 256 + string.byte(header, 10), vault.DEFAULT_PARAMS.m)
  t.eq(string.byte(header, 11), vault.DEFAULT_PARAMS.p)
  t.eq(string.sub(header, 12, 43), SALT)
  t.eq(string.sub(header, 44, 75), IV)
end)

t.test("parse recovers fields from a well-formed blob", function()
  local header = vault.buildHeader(SALT, IV, { t = 2, m = 19456, p = 1 })
  local blob = header .. CIPHERTEXT .. TAG
  local fields, e = vault.parse(blob)
  t.eq(e, nil)
  t.eq(fields.saltHex, SALT)
  t.eq(fields.ivHex, IV)
  t.eq(fields.params, { t = 2, m = 19456, p = 1 })
  t.eq(fields.ciphertext, CIPHERTEXT)
  t.eq(fields.tagHex, TAG)
end)

t.test("parse rejects bad magic, short blobs and unknown versions", function()
  local _, e1 = vault.parse("nope")
  t.eq(e1.code, "invalid_format")
  local header = vault.buildHeader(SALT, IV, vault.DEFAULT_PARAMS)
  local _, e2 = vault.parse(string.sub(header .. CIPHERTEXT .. TAG, 1, 80))
  t.eq(e2.code, "invalid_format")
  local badVersion = "NCTOTP" .. string.char(2, 2, 75, 192, 1) .. string.sub(header, 12)
  local _, e3 = vault.parse(badVersion .. CIPHERTEXT .. TAG)
  t.eq(e3.code, "unsupported_version")
  local _, e4 = vault.parse(nil)
  t.eq(e4.code, "invalid_format")
end)

-- ── pure: key split and output parsing ──

t.test("tagsEqual compares in constant time and rejects length mismatches", function()
  local tag = string.rep("0f", 32)
  t.eq(vault.tagsEqual(tag, tag), true)
  t.eq(vault.tagsEqual(tag, string.rep("0e", 32)), false)
  t.eq(vault.tagsEqual(tag, string.sub(tag, 1, 63)), false)
  t.eq(vault.tagsEqual(tag, nil), false)
  t.eq(vault.tagsEqual(nil, tag), false)
  local wrongPin = false
  local saveDeps = fakeDeps()
  vault.save(saveDeps, "1234", "{}", function() end)
  local blob = saveDeps.files["/data/vault.enc"]
  local deps = fakeDeps({ argon2Out = ARGON2_WRONG })
  deps.files["/data/vault.enc"] = blob
  vault.load(deps, "9999", function(_, e)
    wrongPin = e ~= nil and e.code == "auth_failed"
  end)
  t.eq(wrongPin, true)
end)

t.test("keySplit halves the derived key and rejects wrong lengths", function()
  local k1, k2 = vault.keySplit(DERIVED_OK)
  t.eq(k1, string.sub(DERIVED_OK, 1, 64))
  t.eq(k2, string.sub(DERIVED_OK, 65, 128))
  t.eq(vault.keySplit(string.sub(DERIVED_OK, 1, 127)), nil)
  t.eq(vault.keySplit(nil), nil)
  t.eq(vault.keySplit(42), nil)
end)

t.test("bytesToHex lowercases and handles empty input", function()
  t.eq(vault.bytesToHex("\0\1\255"), "0001ff")
  t.eq(vault.bytesToHex(""), "")
end)

t.test("parseArgon2Line extracts the base64 hash and returns hex", function()
  t.eq(vault.parseArgon2Line(ARGON2_OK), DERIVED_OK)
  t.eq(vault.parseArgon2Line(ARGON2_OK .. "\nVerification ok\n"), DERIVED_OK)
  t.eq(vault.parseArgon2Line("garbage output"), nil)
  t.eq(vault.parseArgon2Line(nil), nil)
end)

t.test("parseMacOutput takes the trailing 64 hex chars", function()
  t.eq(vault.parseMacOutput(TAG .. " /data/vault-macin.tmp\n"), TAG)
  t.eq(vault.parseMacOutput("(stdin)= " .. TAG .. "\n"), TAG)
  t.eq(vault.parseMacOutput("abc\n"), nil)
  t.eq(vault.parseMacOutput(nil), nil)
end)

-- ── pure: argv builders ──

t.test("argon2 argv reads the PIN from a redirected file, never from argv", function()
  t.eq(vault.buildArgon2Argv(SALT, { t = 2, m = 19456, p = 1 }, "/data/vault-pin.tmp"), {
    "sh",
    "-c",
    'argon2 "$1" -id -t 2 -k 19456 -p 1 -l 64 < "$2"',
    "sh",
    SALT,
    "/data/vault-pin.tmp",
  })
end)

t.test("openssl argv pulls key material from files with cat, not from argv", function()
  t.eq(vault.buildEncArgv("/pt", "/k1", IV, "/ct"), {
    "sh",
    "-c",
    'umask 077; openssl enc -aes-256-cbc -K "$(cat "$2")" -iv "$3" -in "$1" -out "$4"',
    "sh",
    "/pt",
    "/k1",
    IV,
    "/ct",
  })
  t.eq(vault.buildDecArgv("/ct", "/k1", IV, "/pt"), {
    "sh",
    "-c",
    'openssl enc -d -aes-256-cbc -K "$(cat "$2")" -iv "$3" -in "$1" -out "$4"',
    "sh",
    "/ct",
    "/k1",
    IV,
    "/pt",
  })
  t.eq(vault.buildMacArgv("/macin", "/k2"), {
    "sh",
    "-c",
    'openssl dgst -sha256 -mac HMAC -macopt hexkey:"$(cat "$2")" "$1"',
    "sh",
    "/macin",
    "/k2",
  })
end)

-- ── save ──

t.test("save assembles header, ciphertext and tag, and cleans up", function()
  local deps = fakeDeps()
  local result
  vault.save(deps, "1234", '{"a":"JBSWY3DPEHPK3PXP"}', function(e)
    result = { err = e }
  end)
  t.eq(result.err, nil)
  local header = vault.buildHeader(SALT, IV, vault.DEFAULT_PARAMS)
  local blob = deps.files["/data/vault.enc"]
  t.eq(blob, header .. CIPHERTEXT .. KEY2_OK)
  t.eq(vault.parse(blob).ciphertext, CIPHERTEXT)
  local removed = {}
  for _, path in deps.calls.removed do
    table.insert(removed, path)
  end
  table.sort(removed)
  t.eq(#removed, 14)
  t.eq(removed[1], "/data/vault-ct.tmp")
end)

t.test("save rejects a missing PIN or dependency before any side effect", function()
  local deps = fakeDeps({ commandExists = false })
  local result
  vault.save(deps, "", "{}", function(e)
    result = e
  end)
  t.eq(result.code, "missing_pin")
  local deps2 = fakeDeps({ commandExists = false })
  local result2
  vault.save(deps2, "1234", "{}", function(e)
    result2 = e
  end)
  t.eq(result2.code, "missing_dependency")
  t.eq(#deps2.calls.writes, 0)
end)

t.test("save fails closed on rand, derive, encrypt or mac failures", function()
  local cases = {
    { opts = { randExit = 1 }, code = "random_failed", removed = 14 },
    { opts = { stageOk = false }, code = "write_failed", removed = 14 },
    { opts = { argon2Exit = 1 }, code = "derive_failed", removed = 14 },
    { opts = { argon2Out = "garbage" }, code = "derive_failed", removed = 14 },
    { opts = { encExit = 1 }, code = "encrypt_failed", removed = 14 },
    { opts = { macOut = "zz\n" }, code = "mac_failed", removed = 14 },
    { opts = { writeOk = false }, code = "write_failed", removed = 14 },
  }
  for _, case in cases do
    local deps = fakeDeps(case.opts)
    local result
    vault.save(deps, "1234", "{}", function(e)
      result = e
    end)
    t.eq(result.code, case.code)
    t.eq(#deps.calls.removed, case.removed)
    t.eq(deps.files["/data/vault.enc"], nil)
  end
end)

-- ── load ──

t.test("load round-trips a vault produced by save", function()
  local saveDeps = fakeDeps()
  vault.save(saveDeps, "1234", '{"a":"JBSWY3DPEHPK3PXP"}', function() end)
  local blob = saveDeps.files["/data/vault.enc"]

  local deps = fakeDeps()
  deps.files["/data/vault.enc"] = blob
  local result
  vault.load(deps, "1234", function(payload, e)
    result = { payload = payload, err = e }
  end)
  t.eq(result.err, nil)
  t.eq(result.payload, '{"a":"JBSWY3DPEHPK3PXP"}')
  t.eq(#deps.calls.removed, 14)
end)

t.test("load rejects a wrong PIN at the MAC step without decrypting", function()
  local saveDeps = fakeDeps()
  vault.save(saveDeps, "1234", "{}", function() end)
  local blob = saveDeps.files["/data/vault.enc"]

  local deps = fakeDeps({ argon2Out = ARGON2_WRONG })
  deps.files["/data/vault.enc"] = blob
  local result
  vault.load(deps, "9999", function(payload, e)
    result = { payload = payload, err = e }
  end)
  t.eq(result.payload, nil)
  t.eq(result.err.code, "auth_failed")
  local sawDecrypt = false
  for _, argv in deps.calls.argvs do
    if argv[1] == "sh" and string.find(argv[3], "enc -d", 1, true) then
      sawDecrypt = true
    end
  end
  t.eq(sawDecrypt, false)
  t.eq(#deps.calls.removed, 14)
end)

t.test("load fails before any process on a corrupt or missing vault", function()
  local deps = fakeDeps()
  deps.files["/data/vault.enc"] = "garbage"
  local result
  vault.load(deps, "1234", function(_, e)
    result = e
  end)
  t.eq(result.code, "invalid_format")
  t.eq(#deps.calls.argvs, 0)

  local deps2 = fakeDeps()
  local result2
  vault.load(deps2, "1234", function(_, e)
    result2 = e
  end)
  t.eq(result2.code, "vault_missing")
end)

t.test("saveWithKeys preserves the params the keys were derived with", function()
  local deps = fakeDeps()
  local custom = { t = 4, m = 8192, p = 2 }
  vault.saveWithKeys(deps, { saltHex = SALT, encHex = KEY1_OK, macHex = KEY2_OK, params = custom }, "{}", function(e)
    t.eq(e, nil)
  end)
  local fields = vault.parse(deps.files["/data/vault.enc"])
  t.eq(fields.params, custom)
end)

t.test("saveWithKeys rejects incomplete key material", function()
  local deps = fakeDeps()
  local result
  vault.saveWithKeys(deps, { saltHex = SALT, encHex = KEY1_OK }, "{}", function(e)
    result = e
  end)
  t.eq(result.code, "vault_locked")
end)

t.test("load fails closed when files cannot be written", function()
  local saveDeps = fakeDeps()
  vault.save(saveDeps, "1234", "{}", function() end)
  local blob = saveDeps.files["/data/vault.enc"]
  local deps = fakeDeps({ writeOk = false })
  deps.files["/data/vault.enc"] = blob
  local result
  vault.load(deps, "1234", function(_, e)
    result = e
  end)
  t.eq(result.code, "write_failed")
end)

return {}
