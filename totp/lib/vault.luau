--!nonstrict

local base64 = require("./base64.luau")
local err = require("./errors.luau")

local M = {}

local MAGIC = "NCTOTP"
local VERSION = 1
local SALT_HEX_LEN = 32
local IV_HEX_LEN = 32
local TAG_HEX_LEN = 64
local HEADER_LEN = #MAGIC + 5 + SALT_HEX_LEN + IV_HEX_LEN

local TIMEOUT_MS = 15000

M.DEFAULT_PARAMS = { t = 3, m = 65535, p = 1 }
M.HEADER_LEN = HEADER_LEN

local STAGE_SCRIPT = 'umask 077; for p in "$@"; do : > "$p"; done'

local function stageFiles(deps: any, files: { string }, callback)
  deps.stageFiles(files, function(ok)
    if ok then
      callback(nil)
    else
      callback(err("write_failed", "failed to stage private files"))
    end
  end)
end

function M.tagsEqual(a: any, b: any): boolean
  if type(a) ~= "string" or type(b) ~= "string" or #a ~= #b then
    return false
  end
  local diff = 0
  for i = 1, #a do
    diff += bit32.bxor(string.byte(a, i), string.byte(b, i))
  end
  return diff == 0
end

local function buildHeader(saltHex: string, ivHex: string, params): string
  local m = params.m
  return MAGIC .. string.char(VERSION, params.t, math.floor(m / 256), m % 256, params.p) .. saltHex .. ivHex
end
M.buildHeader = buildHeader

function M.bytesToHex(s: string): string
  local out = {}
  for i = 1, #s do
    table.insert(out, string.format("%02x", string.byte(s, i)))
  end
  return table.concat(out)
end

function M.parse(blob: any)
  if type(blob) ~= "string" or #blob < HEADER_LEN + TAG_HEX_LEN or string.sub(blob, 1, #MAGIC) ~= MAGIC then
    return nil, err("invalid_format", "not a vault file")
  end
  local version = string.byte(blob, 7)
  if version ~= VERSION then
    return nil, err("unsupported_version", `vault format version {version} is not supported`)
  end
  return {
    saltHex = string.sub(blob, 12, 43),
    ivHex = string.sub(blob, 44, 75),
    params = {
      t = string.byte(blob, 8),
      m = string.byte(blob, 9) * 256 + string.byte(blob, 10),
      p = string.byte(blob, 11),
    },
    ciphertext = string.sub(blob, HEADER_LEN + 1, #blob - TAG_HEX_LEN),
    tagHex = string.sub(blob, #blob - TAG_HEX_LEN + 1),
  }, nil
end

local PARAM_LIMITS = { tMin = 1, tMax = 10, mMin = 8192, mMax = 65535, pMin = 1, pMax = 8 }

function M.clampParams(params: any)
  if type(params) ~= "table"
    or type(params.t) ~= "number"
    or type(params.m) ~= "number"
    or type(params.p) ~= "number" then
    return nil, err("auth_failed", "vault parameters are out of bounds")
  end
  if params.t < PARAM_LIMITS.tMin
    or params.t > PARAM_LIMITS.tMax
    or params.m < PARAM_LIMITS.mMin
    or params.m > PARAM_LIMITS.mMax
    or params.p < PARAM_LIMITS.pMin
    or params.p > PARAM_LIMITS.pMax then
    return nil, err("auth_failed", "vault parameters are out of bounds")
  end
  return params, nil
end

function M.keySplit(derivedHex: any): (string?, string?)
  if type(derivedHex) ~= "string" or #derivedHex ~= 128 then
    return nil, nil
  end
  return string.sub(derivedHex, 1, 64), string.sub(derivedHex, 65, 128)
end

function M.parseArgon2Line(stdout: any): string?
  if type(stdout) ~= "string" then
    return nil
  end
  local encoded = string.match(stdout, "%$argon2id%$[^%s]+")
  if encoded == nil then
    return nil
  end
  local hashB64 = string.match(encoded, "[^%$]+$")
  local raw = base64.decode(hashB64)
  if raw == nil then
    return nil
  end
  return M.bytesToHex(raw)
end

function M.parseMacOutput(stdout: any): string?
  if type(stdout) ~= "string" then
    return nil
  end
  for token in string.gmatch(stdout, "%x+") do
    if #token == TAG_HEX_LEN then
      return token
    end
  end
  return nil
end

function M.buildArgon2Argv(saltHex: string, params, pinPath: string): { string }
  return {
    "sh",
    "-c",
    `argon2 "$1" -id -t {params.t} -k {params.m} -p {params.p} -l 64 < "$2"`,
    "sh",
    saltHex,
    pinPath,
  }
end

function M.buildEncArgv(plainPath: string, keyPath: string, ivHex: string, cipherPath: string): { string }
  return {
    "sh",
    "-c",
    'umask 077; openssl enc -aes-256-cbc -K "$(cat "$2")" -iv "$3" -in "$1" -out "$4"',
    "sh",
    plainPath,
    keyPath,
    ivHex,
    cipherPath,
  }
end

function M.buildDecArgv(cipherPath: string, keyPath: string, ivHex: string, plainPath: string): { string }
  return {
    "sh",
    "-c",
    'openssl enc -d -aes-256-cbc -K "$(cat "$2")" -iv "$3" -in "$1" -out "$4"',
    "sh",
    cipherPath,
    keyPath,
    ivHex,
    plainPath,
  }
end

function M.buildMacArgv(macInputPath: string, keyPath: string): { string }
  return {
    "sh",
    "-c",
    'openssl dgst -sha256 -mac HMAC -macopt hexkey:"$(cat "$2")" "$1"',
    "sh",
    macInputPath,
    keyPath,
  }
end

local function checkDeps(deps)
  if not deps.commandExists("argon2") or not deps.commandExists("openssl") then
    return err("missing_dependency", "argon2 and openssl are required")
  end
  local dir = deps.dataDir()
  if dir == nil or dir == "" then
    return err("data_dir_unavailable", "plugin data dir is unavailable")
  end
  return nil, dir
end

local function checkPrereqs(deps, pin: string?)
  if pin == nil or pin == "" then
    return err("missing_pin", "no PIN provided")
  end
  if #pin > 128 then
    return err("pin_too_long", "the PIN must be at most 128 characters")
  end
  if string.find(pin, "[\0\n]") ~= nil then
    return err("pin_invalid_chars", "the PIN must not contain newlines or null bytes")
  end
  return checkDeps(deps)
end

local function paths(dir: string)
  return {
    pin = dir .. "/vault-pin.tmp",
    plain = dir .. "/vault-plain.tmp",
    key1 = dir .. "/vault-key1.tmp",
    key2 = dir .. "/vault-key2.tmp",
    macin = dir .. "/vault-macin.tmp",
    cipher = dir .. "/vault-ct.tmp",
    out = dir .. "/vault-decrypted.tmp",
    vault = dir .. "/vault.enc",
    backup = dir .. "/vault.enc.bak",
    new = dir .. "/vault-new.tmp",
  }
end

local TEMP_KEYS = { "pin", "plain", "key1", "key2", "macin", "cipher", "out" }

local function cleanup(deps, p)
  for _, key in TEMP_KEYS do
    deps.removeFile(p[key])
  end
end

local function secure(deps, files: { string }, callback)
  local argv = { "chmod", "600" }
  for _, f in files do
    table.insert(argv, f)
  end
  deps.runAsync(argv, function(result)
    if result == nil or result.timedOut or result.exitCode ~= 0 then
      callback(err("write_failed", "failed to restrict file permissions"))
      return
    end
    callback(nil)
  end, TIMEOUT_MS)
end

local function randHex(deps, callback)
  deps.runAsync({ "openssl", "rand", "-hex", "16" }, function(result)
    if result == nil or result.timedOut or result.exitCode ~= 0 then
      callback(nil, err("random_failed", "openssl rand failed"))
      return
    end
    local hex = string.match(result.stdout or "", "(%x+)%s*$")
    if hex == nil or #hex ~= 32 then
      callback(nil, err("random_failed", "unexpected openssl rand output"))
      return
    end
    callback(hex, nil)
  end, TIMEOUT_MS)
end

local function deriveKeys(deps, p, pin: string, saltHex: string, params, callback)
  if not deps.writeFile(p.pin, pin) then
    callback(nil, err("write_failed", "failed to write the PIN file"))
    return
  end
  deps.runAsync(M.buildArgon2Argv(saltHex, params, p.pin), function(result)
    if result == nil or result.timedOut or result.exitCode ~= 0 then
      callback(nil, err("derive_failed", "argon2 failed"))
      return
    end
    local derivedHex = M.parseArgon2Line(result.stdout)
    if derivedHex == nil then
      callback(nil, err("derive_failed", "argon2 output could not be parsed"))
      return
    end
    local key1, key2 = M.keySplit(derivedHex)
    if key1 == nil then
      callback(nil, err("derive_failed", "derived key has an unexpected length"))
      return
    end
    callback({ saltHex = saltHex, encHex = key1, macHex = key2, params = params }, nil)
  end, TIMEOUT_MS)
end

local function seal(deps, p, saltHex: string, ivHex: string, keys: any, payloadText: string, securePin: boolean, callback)
  if not deps.writeFile(p.plain, payloadText) then
    callback(err("write_failed", "failed to write the vault payload"))
    return
  end
  if not deps.writeFile(p.key1, keys.encHex) or not deps.writeFile(p.key2, keys.macHex) then
    cleanup(deps, p)
    callback(err("write_failed", "failed to write key files"))
    return
  end
  local staged = { p.plain, p.key1, p.key2 }
  if securePin then
    table.insert(staged, 1, p.pin)
  end
  secure(deps, staged, function(secureErr)
    if secureErr then
      cleanup(deps, p)
      callback(secureErr)
      return
    end
    deps.runAsync(M.buildEncArgv(p.plain, p.key1, ivHex, p.cipher), function(encResult)
      if encResult == nil or encResult.timedOut or encResult.exitCode ~= 0 then
        cleanup(deps, p)
        callback(err("encrypt_failed", "openssl enc failed"))
        return
      end
      local ciphertext = deps.readFile(p.cipher)
      if ciphertext == nil then
        cleanup(deps, p)
        callback(err("encrypt_failed", "ciphertext file is missing"))
        return
      end
      local header = buildHeader(saltHex, ivHex, keys.params)
      if not deps.writeFile(p.macin, header .. ciphertext) then
        cleanup(deps, p)
        callback(err("write_failed", "failed to write MAC input"))
        return
      end
      secure(deps, { p.macin }, function(secureErr2)
        if secureErr2 then
          cleanup(deps, p)
          callback(secureErr2)
          return
        end
        deps.runAsync(M.buildMacArgv(p.macin, p.key2), function(macResult)
          local tag = if macResult ~= nil and not macResult.timedOut and macResult.exitCode == 0
            then M.parseMacOutput(macResult.stdout)
            else nil
          if tag == nil then
            cleanup(deps, p)
            callback(err("mac_failed", "HMAC computation failed"))
            return
          end
          if not deps.writeFile(p.new, header .. ciphertext .. tag) then
            cleanup(deps, p)
            callback(err("write_failed", "failed to write the vault file"))
            return
          end
          secure(deps, { p.new }, function(secureErr3)
            cleanup(deps, p)
            if secureErr3 then
              callback(secureErr3)
              return
            end
            if not deps.rename(p.vault, p.backup) and deps.readFile(p.vault) ~= nil then
              callback(err("write_failed", "failed to back up the previous vault"))
              return
            end
            if not deps.rename(p.new, p.vault) then
              callback(err("write_failed", "failed to install the vault file"))
              return
            end
            callback(nil)
          end)
        end, TIMEOUT_MS)
      end)
    end, TIMEOUT_MS)
  end)
end

function M.exists(deps: any): boolean
  local dir = deps.dataDir()
  if dir == nil or dir == "" then
    return false
  end
  local p = paths(dir)
  return deps.readFile(p.vault) ~= nil or deps.readFile(p.backup) ~= nil
end

function M.reset(deps: any)
  local dir = deps.dataDir()
  if dir == nil or dir == "" then
    return err("data_dir_unavailable", "plugin data dir is unavailable")
  end
  local p = paths(dir)
  deps.removeFile(p.vault)
  deps.removeFile(p.backup)
  return nil
end

function M.save(
  deps: any,
  pin: string?,
  payloadText: string,
  callback: ({ code: string, message: string }?, any?) -> ()
)
  local preErr, dir = checkPrereqs(deps, pin)
  if preErr then
    callback(preErr)
    return
  end
  if #pin < 8 then
    callback(err("weak_pin", "the vault PIN must be at least 8 characters"))
    return
  end
  local p = paths(dir)
  cleanup(deps, p)
  stageFiles(deps, { p.pin, p.plain, p.key1, p.key2, p.macin, p.cipher, p.new }, function(stageErr)
    if stageErr ~= nil then
      cleanup(deps, p)
      callback(stageErr)
      return
    end
    randHex(deps, function(saltHex, saltErr)
    if saltErr then
      cleanup(deps, p)
      callback(saltErr)
      return
    end
    randHex(deps, function(ivHex, ivErr)
      if ivErr then
        cleanup(deps, p)
        callback(ivErr)
        return
      end
      deriveKeys(deps, p, pin, saltHex, M.DEFAULT_PARAMS, function(keys, deriveErr)
        if deriveErr then
          cleanup(deps, p)
          callback(deriveErr)
          return
        end
        seal(deps, p, saltHex, ivHex, keys, payloadText, true, function(sealErr)
          callback(sealErr, if sealErr == nil then keys else nil)
        end)
      end)
    end)
  end)
  end)
end

function M.saveWithKeys(deps: any, keys: any, payloadText: string, callback: ({ code: string, message: string }?) -> ())
  local preErr, dir = checkDeps(deps)
  if preErr then
    callback(preErr)
    return
  end
  if type(keys) ~= "table" or type(keys.saltHex) ~= "string" or type(keys.encHex) ~= "string" or type(keys.macHex) ~= "string" or type(keys.params) ~= "table" then
    callback(err("vault_locked", "no unlocked vault key material is available"))
    return
  end
  local p = paths(dir)
  cleanup(deps, p)
  stageFiles(deps, { p.plain, p.key1, p.key2, p.macin, p.cipher, p.new }, function(stageErr)
    if stageErr ~= nil then
      cleanup(deps, p)
      callback(stageErr)
      return
    end
    randHex(deps, function(ivHex, ivErr)
      if ivErr then
        cleanup(deps, p)
        callback(ivErr)
        return
      end
      seal(deps, p, keys.saltHex, ivHex, keys, payloadText, false, callback)
    end)
  end)
end

local function loadFromBlob(
  deps: any,
  p: any,
  pin: string,
  blob: string,
  recovered: boolean,
  callback: (string?, { code: string, message: string }?, any?, boolean?) -> ()
)
  local vault, parseErr = M.parse(blob)
  if vault == nil then
    callback(nil, parseErr, nil, recovered)
    return
  end
  local params, paramErr = M.clampParams(vault.params)
  if params == nil then
    callback(nil, paramErr, nil, recovered)
    return
  end
  stageFiles(deps, { p.pin, p.key1, p.key2, p.cipher, p.macin, p.out }, function(stageErr)
    if stageErr ~= nil then
      cleanup(deps, p)
      callback(nil, stageErr, nil, recovered)
      return
    end
  deriveKeys(deps, p, pin, vault.saltHex, params, function(keys, deriveErr)
    if deriveErr then
      cleanup(deps, p)
      callback(nil, deriveErr, nil, recovered)
      return
    end
    if not deps.writeFile(p.key1, keys.encHex) or not deps.writeFile(p.key2, keys.macHex) then
      cleanup(deps, p)
      callback(nil, err("write_failed", "failed to write key files"), nil, recovered)
      return
    end
    if not deps.writeFile(p.cipher, vault.ciphertext) then
      cleanup(deps, p)
      callback(nil, err("write_failed", "failed to write the ciphertext file"), nil, recovered)
      return
    end
    if not deps.writeFile(p.macin, string.sub(blob, 1, HEADER_LEN) .. vault.ciphertext) then
      cleanup(deps, p)
      callback(nil, err("write_failed", "failed to write MAC input"), nil, recovered)
      return
    end
    secure(deps, { p.pin, p.key1, p.key2, p.cipher, p.macin }, function(secureErr)
      if secureErr then
        cleanup(deps, p)
        callback(nil, secureErr, nil, recovered)
        return
      end
      deps.runAsync(M.buildMacArgv(p.macin, p.key2), function(macResult)
        local tag = if macResult ~= nil and not macResult.timedOut and macResult.exitCode == 0
          then M.parseMacOutput(macResult.stdout)
          else nil
        if tag == nil then
          cleanup(deps, p)
          callback(nil, err("mac_failed", "HMAC computation failed"), nil, recovered)
          return
        end
        if not M.tagsEqual(tag, vault.tagHex) then
          cleanup(deps, p)
          callback(nil, err("auth_failed", "wrong PIN or corrupted vault"), nil, recovered)
          return
        end
        deps.runAsync(M.buildDecArgv(p.cipher, p.key1, vault.ivHex, p.out), function(decResult)
          if decResult == nil or decResult.timedOut or decResult.exitCode ~= 0 then
            cleanup(deps, p)
            callback(nil, err("decrypt_failed", "openssl dec failed"), nil, recovered)
            return
          end
          local payload = deps.readFile(p.out)
          cleanup(deps, p)
          if payload == nil then
            callback(nil, err("decrypt_failed", "plaintext file is missing"), nil, recovered)
            return
          end
          callback(payload, nil, keys, recovered)
        end, TIMEOUT_MS)
      end, TIMEOUT_MS)
    end)
  end)
  end)
end

function M.load(
  deps: any,
  pin: string?,
  callback: (string?, { code: string, message: string }?, any?, boolean?) -> ()
)
  local preErr, dir = checkPrereqs(deps, pin)
  if preErr then
    callback(nil, preErr)
    return
  end
  local p = paths(dir)
  cleanup(deps, p)
  local blob = deps.readFile(p.vault)
  if blob ~= nil then
    loadFromBlob(deps, p, pin, blob, false, function(payload, e, keys, recovered)
      if e ~= nil and (e.code == "auth_failed" or e.code == "invalid_format") then
        local backup = deps.readFile(p.backup)
        if backup ~= nil then
          cleanup(deps, p)
          loadFromBlob(deps, p, pin, backup, true, callback)
          return
        end
      end
      callback(payload, e, keys, recovered)
    end)
    return
  end
  local backup = deps.readFile(p.backup)
  if backup == nil then
    callback(nil, err("vault_missing", "no vault file found"))
    return
  end
  loadFromBlob(deps, p, pin, backup, true, callback)
end

function M.noctaliaDeps()
  return {
    commandExists = noctalia.commandExists,
    dataDir = function()
      return noctalia.pluginDataDir()
    end,
    stageFiles = function(paths: { string }, onDone: (boolean) -> ())
      local argv = { "sh", "-c", STAGE_SCRIPT, "sh" }
      for _, p in paths do
        table.insert(argv, p)
      end
      noctalia.runAsync(argv, function(result)
        onDone(result ~= nil and not result.timedOut and result.exitCode == 0)
      end, 2000)
    end,
    writeFile = function(path: string, contents: string)
      return noctalia.writeFile(path, contents)
    end,
    readFile = function(path: string)
      return noctalia.readFile(path)
    end,
    removeFile = function(path: string)
      pcall(noctalia.removeFile, path)
    end,
    rename = function(from: string, to: string)
      return (noctalia.renameFile(from, to))
    end,
    runAsync = function(argv: { string }, onResult: (any) -> (), timeoutMs: number?)
      noctalia.runAsync(argv, onResult, timeoutMs)
    end,
  }
end

return M
