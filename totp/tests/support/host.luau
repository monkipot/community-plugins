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
    writeFailures = {} :: { [string]: boolean },
    renames = {} :: { any },
    logs = {} :: { string },
    idleWatches = {} :: { { seconds: number, callback: (boolean) -> () } },
    osdShown = {} :: { any },
    panelTree = nil :: any,
    renderCount = 0,
    secondTicks = nil :: boolean?,
    panelClosed = false,
    settingsOpened = false,
    barTree = nil :: any,
    tooltip = nil :: string?,
    resultsText = nil :: string?,
    results = nil :: { any },
    panelsToggled = 0,
    lastPanel = nil :: string?,
  }

  local function copy(value)
    return json.decode(json.encode(value))
  end

  local noctalia = {
    json = { encode = json.encode, decode = json.decode },
    tr = function(key, subst)
      return key .. (if subst then " " .. json.encode(subst) else "")
    end,
    openSettings = function()
      host.settingsOpened = true
    end,
    osd = {
      show = function(icon, value, opts)
        table.insert(host.osdShown, { icon = icon, value = value, opts = opts })
      end,
    },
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
      if host.writeFailures[p] then
        return false
      end
      host.files[p] = content
      return true
    end,
    renameFile = function(from, to)
      table.insert(host.renames, { from = from, to = to })
      if host.files[from] == nil then
        return false, "no such file"
      end
      host.files[to] = host.files[from]
      host.files[from] = nil
      return true, nil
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
    togglePanel = function(id)
      host.panelsToggled += 1
      host.lastPanel = id
    end,
    fuzzyScore = function(query, text)
      local pos = string.find(string.lower(text), string.lower(query), 1, true)
      if pos then
        return 1000 - pos
      end
      return nil
    end,
    string = {
      trim = function(s)
        return (string.gsub(s, "^%s*(.-)%s*$", "%1"))
      end,
    },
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
  local function makeNode(kind: string)
    return function(props, children)
      return { kind = kind, props = props or {}, children = children }
    end
  end

  local ui = {
    column = makeNode("column"),
    row = makeNode("row"),
    box = makeNode("box"),
    label = makeNode("label"),
    glyph = makeNode("glyph"),
    image = makeNode("image"),
    scroll = makeNode("scroll"),
    separator = makeNode("separator"),
    spacer = makeNode("spacer"),
    progress = makeNode("progress"),
    button = makeNode("button"),
    input = makeNode("input"),
  }

  local panelApi = {
    render = function(tree)
      host.panelTree = tree
      host.renderCount += 1
    end,
    setWantsSecondTicks = function(wants)
      host.secondTicks = wants
    end,
    close = function()
      host.panelClosed = true
    end,
  }

  local barApi = {
    render = function(tree)
      host.barTree = tree
      host.renderCount += 1
    end,
    setTooltip = function(text)
      host.tooltip = text
    end,
    isVertical = function()
      return false
    end,
  }

  local launcherApi = {
    setResults = function(text, list)
      host.resultsText = text
      host.results = list
    end,
  }

  host.globals = {
    noctalia = noctalia,
    panel = panelApi,
    ui = ui,
    barWidget = barApi,
    launcher = launcherApi,
  }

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

  function host.walk(tree: any, visit: (any) -> ())
    if type(tree) ~= "table" or tree.kind == nil then
      return
    end
    visit(tree)
    for _, child in tree.children or {} do
      host.walk(child, visit)
    end
  end

  function host.findAll(tree: any, kind: string): { any }
    local out = {}
    host.walk(tree, function(node)
      if node.kind == kind then
        table.insert(out, node)
      end
    end)
    return out
  end

  function host.findText(tree: any, needle: string): any
    local found = nil
    host.walk(tree, function(node)
      local text = node.props.text
      if type(text) == "string" and string.find(text, needle, 1, true) then
        found = node
      end
    end)
    return found
  end

  return host
end

return M
