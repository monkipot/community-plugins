--!nonstrict

local otpauth = require("./otpauth.luau")

local M = {}

local TIMEOUT_MS = 2000

local cache: { [string]: { [string]: string } } = {}

local function err(code: string, message: string)
  return { code = code, message = message }
end

local STAGE_SCRIPT = 'umask 077; for p in "$@"; do : > "$p"; done'

local function stageFiles(deps: any, files: { string }, callback: (boolean) -> ())
  deps.stageFiles(files, callback)
end

function M.timeStep(nowMs: number, period: number): number
  return math.floor(nowMs / 1000 / period)
end

function M.remainingMs(nowMs: number, period: number): number
  return period * 1000 - nowMs % (period * 1000)
end

local function slotKey(account: any, nowMs: number): string
  if account.type == "TOTP" then
    return tostring(M.timeStep(nowMs, account.period))
  end
  return `h{account.counter}`
end

function M.buildArgv(account: any, secretPath: string): { string }
  local argv: { string } = { "oathtool" }
  if account.type == "TOTP" then
    table.insert(argv, `--totp={string.lower(account.algorithm)}`)
  else
    table.insert(argv, "--hotp")
    table.insert(argv, `--counter={account.counter}`)
  end
  table.insert(argv, `--digits={account.digits}`)
  table.insert(argv, "-b")
  table.insert(argv, "@" .. secretPath)
  return argv
end

function M.parseResult(stdout: any, digits: number): string?
  if type(stdout) ~= "string" then
    return nil
  end
  local code = string.match(stdout, "^%s*(%d+)%s*$")
  if code == nil or #code ~= digits then
    return nil
  end
  return code
end

function M.cached(accountId: string, account: any, nowMs: number): string?
  local slots = cache[accountId]
  if slots == nil then
    return nil
  end
  return slots[slotKey(account, nowMs)]
end

function M.invalidate(accountId: string?)
  if accountId == nil then
    table.clear(cache)
  else
    cache[accountId] = nil
  end
end

function M.generate(
  accountId: string,
  account: any,
  seed: string?,
  deps: any,
  callback: (string?, { code: string, message: string }?) -> ()
)
  if seed == nil or seed == "" then
    callback(nil, err("missing_secret", "no seed provided"))
    return
  end
  local normalized, normErr = otpauth.normalizeMeta(account)
  if normalized == nil then
    callback(nil, normErr)
    return
  end
  if not deps.commandExists("oathtool") then
    callback(nil, err("missing_dependency", "oathtool is not installed"))
    return
  end

  local nowMs = deps.nowMs()
  local key = slotKey(normalized, nowMs)
  local slots = cache[accountId]
  local hit = if slots then slots[key] else nil
  if hit ~= nil then
    callback(hit, nil)
    return
  end

  local dir = deps.dataDir()
  if dir == nil then
    callback(nil, err("data_dir_unavailable", "plugin data dir is unavailable"))
    return
  end
  local path = `{dir}/totp-seed-{accountId}-{key}.tmp`
  stageFiles(deps, { path }, function(staged)
    if not staged then
      deps.removeFile(path)
      callback(nil, err("write_failed", `failed to stage seed file {path}`))
      return
    end
    local written = deps.writeFile(path, seed)
    if not written then
      callback(nil, err("write_failed", `failed to write seed file {path}`))
      return
    end

    deps.runAsync({ "chmod", "600", path }, function(chmodResult)
    if chmodResult == nil or chmodResult.timedOut or chmodResult.exitCode ~= 0 then
      deps.removeFile(path)
      callback(nil, err("write_failed", "failed to restrict seed file permissions"))
      return
    end
    deps.runAsync(M.buildArgv(normalized, path), function(result)
      deps.removeFile(path)
      if result == nil then
        callback(nil, err("process_error", "oathtool did not return a result"))
      elseif result.timedOut then
        callback(nil, err("timeout", "oathtool timed out"))
      elseif result.exitCode ~= 0 then
        callback(nil, err("process_error", `oathtool exited with code {result.exitCode}`))
      else
        local code = M.parseResult(result.stdout, normalized.digits)
        if code == nil then
          callback(nil, err("invalid_output", "oathtool output is not a valid code"))
        else
          local accountSlots = cache[accountId]
          if accountSlots == nil then
            accountSlots = {}
            cache[accountId] = accountSlots
          end
          accountSlots[key] = code
          callback(code, nil)
        end
      end
    end, TIMEOUT_MS)
  end, TIMEOUT_MS)
  end)
end

function M.noctaliaDeps()
  return {
    commandExists = noctalia.commandExists,
    nowMs = noctalia.nowMs,
    stageFiles = function(paths: { string }, onDone: (boolean) -> ())
      local argv = { "sh", "-c", STAGE_SCRIPT, "sh" }
      for _, p in paths do
        table.insert(argv, p)
      end
      noctalia.runAsync(argv, function(result)
        onDone(result ~= nil and not result.timedOut and result.exitCode == 0)
      end, 2000)
    end,
    dataDir = function()
      return noctalia.pluginDataDir()
    end,
    writeFile = function(path: string, contents: string)
      return noctalia.writeFile(path, contents)
    end,
    removeFile = function(path: string)
      pcall(noctalia.removeFile, path)
    end,
    runAsync = function(argv: { string }, onResult: (any) -> (), timeoutMs: number?)
      noctalia.runAsync(argv, onResult, timeoutMs)
    end,
  }
end

return M
