--!nonstrict

local json = require("./json")

local M = {}

M.T0 = 1792411200000

function M.new()
  local host = {
    clock = M.T0,
    files = {} :: { [string]: string },
    processes = {} :: { any },
    state = {} :: { [string]: any },
    watchers = {} :: { [string]: { (any) -> () } },
    config = {
      storage_mode = "vault",
      lock_on_idle = 300,
      clipboard_clear_seconds = 30,
      reveal_codes = false,
      sort = "issuer",
    },
    commands = {} :: { [string]: boolean },
    clipboard = nil :: string?,
    clipboardHistory = {} :: { string? },
    logs = {} :: { string },
    idleWatches = {} :: { { seconds: number, callback: (boolean) -> () } },
  }

  local function copy(value)
    return json.decode(json.encode(value))
  end

  local noctalia = {
    json = { encode = json.encode, decode = json.decode },
    nowMs = function()
      return host.clock
    end,
    pluginDataDir = function()
      return "/data"
    end,
    pluginDir = function()
      return "/plugin"
    end,
    readFile = function(p)
      return host.files[p]
    end,
    writeFile = function(p, content)
      host.files[p] = content
      return true
    end,
    removeFile = function(p)
      host.files[p] = nil
      return true
    end,
    listDir = function(p)
      local out = {}
      for path in host.files do
        if string.sub(path, 1, #p + 1) == p .. "/" then
          table.insert(out, string.sub(path, #p + 2))
        end
      end
      table.sort(out)
      return out, nil
    end,
    getConfig = function(key)
      return host.config[key]
    end,
    setUpdateInterval = function() end,
    log = function(msg)
      table.insert(host.logs, msg)
    end,
    copyToClipboard = function(text, _mime)
      host.clipboard = text
      table.insert(host.clipboardHistory, text)
      return true
    end,
    clipboardText = function()
      return host.clipboard
    end,
    commandExists = function(name)
      return host.commands[name] ~= false
    end,
    runAsync = function(argv, cb, timeout)
      table.insert(host.processes, { argv = argv, cb = cb, timeout = timeout })
      return true
    end,
    idle = {
      watch = function(seconds, callback)
        table.insert(host.idleWatches, { seconds = seconds, callback = callback })
        return #host.idleWatches
      end,
      unwatch = function()
        return true
      end,
    },
    state = {
      set = function(key, value)
        host.state[key] = copy(value)
        for _, fn in host.watchers[key] or {} do
          fn(copy(value))
        end
      end,
      get = function(key)
        return host.state[key]
      end,
      watch = function(key, fn)
        host.watchers[key] = host.watchers[key] or {}
        table.insert(host.watchers[key], fn)
      end,
    },
  }
  host.globals = { noctalia = noctalia }

  function host.command(command)
    command.at = host.clock
    noctalia.state.set("command", command)
  end

  function host.finish(needle: string, answer: any, sideEffect: ((any) -> ())?): boolean
    for i, process in host.processes do
      local hay = table.concat(process.argv, " ")
      if string.find(hay, needle, 1, true) then
        table.remove(host.processes, i)
        local resolved = if type(answer) == "function" then answer(process) else answer
        if sideEffect then
          sideEffect(process)
        end
        process.cb({
          exitCode = resolved.exitCode or 0,
          stdout = resolved.stdout or "",
          stderr = "",
          timedOut = false,
        })
        return true
      end
    end
    return false
  end

  function host.drain(needle: string, answer: any)
    local guard = 0
    while host.finish(needle, answer) do
      guard += 1
      assert(guard < 200, `runaway drain on {needle}`)
    end
  end

  return host
end

return M
