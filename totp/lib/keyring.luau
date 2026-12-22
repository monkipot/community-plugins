--!nonstrict

local M = {}

local SERVICE = "noctalia-totp"
local TIMEOUT_MS = 30000

M.SERVICE = SERVICE

local function err(code: string, message: string)
  return { code = code, message = message }
end

local STAGE_SCRIPT = 'umask 077; for p in "$@"; do : > "$p"; done'

local function stageFiles(deps: any, files: { string }, callback: (boolean) -> ())
  deps.stageFiles(files, callback)
end

function M.buildStoreArgv(seedPath: string, label: string, id: string): { string }
  return {
    "sh",
    "-c",
    `secret-tool clear service {SERVICE} account "$3"; secret-tool store --label="$2" service {SERVICE} account "$3" < "$1"`,
    "sh",
    seedPath,
    label,
    id,
  }
end

function M.buildLookupArgv(id: string): { string }
  return { "secret-tool", "lookup", "service", SERVICE, "account", id }
end

function M.buildClearArgv(id: string): { string }
  return { "secret-tool", "clear", "service", SERVICE, "account", id }
end

local function checkPrereqs(deps, id: string?, seed: string?)
  if not deps.commandExists("secret-tool") then
    return err("missing_dependency", "secret-tool is not installed")
  end
  if id == nil or id == "" then
    return err("missing_id", "no account id provided")
  end
  if seed ~= nil and seed == "" then
    return err("missing_secret", "no seed provided")
  end
  return nil
end

local function interpret(result: any)
  if result == nil then
    return err("keyring_error", "secret-tool did not return a result")
  end
  if result.timedOut then
    return err("keyring_locked", "the keyring did not answer in time")
  end
  if result.exitCode ~= 0 then
    return err("keyring_error", `secret-tool exited with code {result.exitCode}`)
  end
  return nil
end

function M.store(
  deps: any,
  id: string?,
  seed: string?,
  label: string?,
  callback: ({ code: string, message: string }?) -> ()
)
  local preErr = checkPrereqs(deps, id, seed)
  if preErr then
    callback(preErr)
    return
  end
  local dir = deps.dataDir()
  if dir == nil or dir == "" then
    callback(err("data_dir_unavailable", "plugin data dir is unavailable"))
    return
  end
  local seedPath = `{dir}/keyring-seed-{id}.tmp`
  stageFiles(deps, { seedPath }, function(staged)
    if not staged then
      callback(err("write_failed", "failed to stage the seed file"))
      return
    end
    if not deps.writeFile(seedPath, seed) then
      callback(err("write_failed", "failed to write the seed file"))
      return
    end
    deps.runAsync({ "chmod", "600", seedPath }, function(chmodResult)
      if chmodResult == nil or chmodResult.timedOut or chmodResult.exitCode ~= 0 then
        deps.removeFile(seedPath)
        callback(err("write_failed", "failed to restrict seed file permissions"))
        return
      end
      deps.runAsync(M.buildStoreArgv(seedPath, label or `authenticator account {id}`, id), function(result)
        deps.removeFile(seedPath)
        callback(interpret(result))
      end, TIMEOUT_MS)
    end, TIMEOUT_MS)
  end)
end

function M.lookup(deps: any, id: string?, callback: (string?, { code: string, message: string }?) -> ())
  local preErr = checkPrereqs(deps, id, nil)
  if preErr then
    callback(nil, preErr)
    return
  end
  deps.runAsync(M.buildLookupArgv(id), function(result)
    local interpretErr = interpret(result)
    if interpretErr then
      callback(nil, interpretErr)
      return
    end
    local seed = string.match(result.stdout or "", "^%s*(.-)%s*$")
    if seed == nil or seed == "" then
      callback(nil, nil)
      return
    end
    callback(seed, nil)
  end, TIMEOUT_MS)
end

function M.clear(deps: any, id: string?, callback: ({ code: string, message: string }?) -> ())
  local preErr = checkPrereqs(deps, id, nil)
  if preErr then
    callback(preErr)
    return
  end
  deps.runAsync(M.buildClearArgv(id), function(result)
    callback(interpret(result))
  end, TIMEOUT_MS)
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
    removeFile = function(path: string)
      pcall(noctalia.removeFile, path)
    end,
    runAsync = function(argv: { string }, onResult: (any) -> (), timeoutMs: number?)
      noctalia.runAsync(argv, onResult, timeoutMs)
    end,
  }
end

return M
