--!nonstrict

local otpauth = require("./otpauth.luau")

local M = {}

local TIMEOUT_MS = 5000

function M.new(deps)
  local self = {}
  local file = nil
  local uri = nil

  local function cleanup()
    if file ~= nil then
      deps.removeFile(file)
      file = nil
    end
    uri = nil
  end

  function self.cleanup()
    cleanup()
  end

  function self.close()
    cleanup()
    deps.publish({ cleared = true })
  end

  local function buildUri(row, seed)
    return otpauth.serialize({
      type = row.type,
      issuer = row.issuer,
      label = row.label,
      secret = seed,
      algorithm = row.algorithm,
      digits = row.digits,
      period = row.period,
      counter = row.counter,
    })
  end

  function self.copy()
    if uri == nil then
      return
    end
    deps.copyToClipboard(uri, "text/plain")
    deps.osd("clipboard", "otpauth://…")
    deps.scheduleWipe(uri)
  end

  function self.start(id)
    if not deps.unlocked() then
      deps.log("totp: export ignored while locked")
      return
    end
    local row = deps.getRow(id)
    if row == nil then
      return
    end
    local seed = deps.getSeed(id)
    if seed == nil then
      if row.storage == "keyring" then
        deps.lookupSeed(id, function(looked)
          if looked ~= nil then
            self.start(id)
          else
            deps.log("totp: export could not read the keyring")
          end
        end)
      else
        deps.log("totp: export found no stored seed for this account")
      end
      return
    end
    cleanup()
    local built, builtErr = buildUri(row, seed)
    if built == nil then
      deps.log(`totp: export serialization failed: {builtErr.message}`)
      return
    end
    local dir = deps.dataDir()
    if type(dir) ~= "string" then
      return
    end
    local dataPath = `{dir}/export-data-{id}.tmp`
    local pngPath = `{dir}/export-{id}.png`
    deps.stageFiles({ dataPath, pngPath }, function(staged)
      if not staged then
        deps.log("totp: export could not stage the files")
        return
      end
      if not deps.writeFile(dataPath, built) then
        deps.removeFile(dataPath)
        deps.log("totp: export could not stage the URI file")
        return
      end
      uri = built
      local launched = deps.runAsync({
        "sh",
        "-c",
        'chmod 600 "$1" && qrencode -o "$2" -s 8 -m 2 < "$1" && chmod 600 "$2"',
        "sh",
        dataPath,
        pngPath,
      }, function(result)
        deps.removeFile(dataPath)
        if result == nil or result.timedOut or result.exitCode ~= 0 then
          cleanup()
          deps.log("totp: qrencode failed")
          return
        end
        file = pngPath
        deps.publish({ id = id, file = pngPath })
      end, TIMEOUT_MS)
      if launched == false then
        deps.removeFile(dataPath)
        cleanup()
        deps.log("totp: could not launch qrencode")
      end
    end)
  end

  return self
end

return M
