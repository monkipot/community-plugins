--!nonstrict

local otpauth = require("./otpauth.luau")
local err = require("./errors.luau")

local M = {}

M.SCHEMA = 1
M.INDEX_FILE = "accounts.json"

local STORAGE_MODES = { vault = true, keyring = true }
local ID_HEX_LEN = 32

function M.empty()
  return { schema = M.SCHEMA, accounts = {} }
end

function M.makeRow(fields: any, storage: string?)
  local normalized, normErr = otpauth.normalizeMeta(fields)
  if normalized == nil then
    return nil, normErr
  end
  if fields.id == nil or fields.id == "" then
    return nil, err("missing_id", "an index row needs an id")
  end
  if #fields.id ~= ID_HEX_LEN or string.match(fields.id, "^%x+$") == nil then
    return nil, err("invalid_id", `account id "{fields.id}" must be 32 hexadecimal characters`)
  end
  local mode = storage or fields.storage or "vault"
  if not STORAGE_MODES[mode] then
    return nil, err("invalid_storage", `unknown storage mode "{tostring(mode)}"`)
  end
  return {
    id = fields.id,
    issuer = normalized.issuer,
    label = normalized.label,
    type = normalized.type,
    algorithm = normalized.algorithm,
    digits = normalized.digits,
    period = normalized.period,
    counter = normalized.counter,
    folder = fields.folder,
    order = fields.order,
    createdAt = fields.createdAt,
    lastUsedAt = fields.lastUsedAt,
    storage = mode,
  }, nil
end

local function dupKey(row): string
  return string.lower(`{(row.issuer or "")}\n{(row.label or "")}`)
end

local function copyRow(row)
  local out = {}
  for k, v in row do
    out[k] = v
  end
  return out
end

function M.add(index, row: any)
  for _, existing in index.accounts do
    if existing.id == row.id then
      return nil, err("duplicate_id", `account id {row.id} already exists`)
    end
  end
  local key = dupKey(row)
  for _, existing in index.accounts do
    if dupKey(existing) == key then
      return nil, err("duplicate_account", "an account with the same issuer and label already exists")
    end
  end
  local next = { schema = index.schema or M.SCHEMA, accounts = {} }
  for _, existing in index.accounts do
    table.insert(next.accounts, existing)
  end
  table.insert(next.accounts, row)
  return next, nil
end

function M.remove(index, id: string)
  local next = { schema = index.schema or M.SCHEMA, accounts = {} }
  local found = false
  for _, existing in index.accounts do
    if existing.id == id then
      found = true
    else
      table.insert(next.accounts, existing)
    end
  end
  return next, found
end

function M.move(index, id: string, delta: number)
  local order = {}
  for position, existing in index.accounts do
    order[existing.id] = position
  end
  local from = order[id]
  if from == nil then
    return index, false
  end
  local to = from + delta
  if to < 1 or to > #index.accounts then
    return index, true
  end
  local next = { schema = index.schema or M.SCHEMA, accounts = {} }
  for _, existing in index.accounts do
    table.insert(next.accounts, copyRow(existing))
  end
  next.accounts[from], next.accounts[to] = next.accounts[to], next.accounts[from]
  for position, existing in next.accounts do
    existing.order = position
  end
  return next, true
end

function M.sortedForDisplay(index, mode: string?)
  local rows = {}
  for _, row in index.accounts do
    table.insert(rows, row)
  end
  if mode == "recent" then
    table.sort(rows, function(a, b)
      return (a.lastUsedAt or 0) > (b.lastUsedAt or 0)
    end)
  elseif mode == "manual" then
    table.sort(rows, function(a, b)
      return (a.order or 0) < (b.order or 0)
    end)
  else
    table.sort(rows, function(a, b)
      local ka = string.lower(`{(a.issuer or a.label or "")} {(a.label or "")}`)
      local kb = string.lower(`{(b.issuer or b.label or "")} {(b.label or "")}`)
      return ka < kb
    end)
  end
  return rows
end

function M.load(deps: any, callback: (any, { code: string, message: string }?) -> ())
  local dir = deps.dataDir()
  if dir == nil or dir == "" then
    callback(nil, err("data_dir_unavailable", "plugin data dir is unavailable"))
    return
  end
  local path = `{dir}/{M.INDEX_FILE}`
  local text = deps.readFile(path)
  if text == nil then
    callback(M.empty(), nil)
    return
  end
  local decoded, decodeErr = deps.jsonDecode(text)
  if decoded == nil then
    callback(nil, err("invalid_index", decodeErr or "accounts.json is not valid JSON"))
    return
  end
  if type(decoded) ~= "table" or type(decoded.accounts) ~= "table" then
    callback(nil, err("invalid_index", "accounts.json has an unexpected structure"))
    return
  end
  local schema = decoded.schema
  if schema ~= nil and schema ~= M.SCHEMA then
    callback(nil, err("unsupported_schema", `index schema {tostring(schema)} is not supported`))
    return
  end
  local accounts = {}
  local dropped = 0
  for _, fields in decoded.accounts do
    local row = M.makeRow(fields, fields.storage)
    if row ~= nil then
      table.insert(accounts, row)
    else
      dropped += 1
    end
  end
  callback({ schema = M.SCHEMA, accounts = accounts }, nil, dropped)
end

function M.save(deps: any, index: any, callback: ({ code: string, message: string }?) -> ())
  local dir = deps.dataDir()
  if dir == nil or dir == "" then
    callback(err("data_dir_unavailable", "plugin data dir is unavailable"))
    return
  end
  local text, encodeErr = deps.jsonEncode({ schema = index.schema or M.SCHEMA, accounts = index.accounts })
  if text == nil then
    callback(err("encode_failed", encodeErr or "failed to encode the index"))
    return
  end
  local path = `{dir}/{M.INDEX_FILE}`
  local staged = `{dir}/accounts-new.tmp`
  if not deps.writeFile(staged, text) then
    callback(err("write_failed", "failed to write the index staging file"))
    return
  end
  deps.runAsync({ "chmod", "600", staged }, function(result)
    if result == nil or result.timedOut or result.exitCode ~= 0 then
      callback(err("write_failed", "failed to restrict the index staging file permissions"))
      return
    end
    if not (deps.rename(staged, path)) then
      callback(err("write_failed", "failed to install the index file"))
      return
    end
    callback(nil)
  end, 2000)
end

function M.noctaliaDeps()
  return {
    dataDir = function()
      return noctalia.pluginDataDir()
    end,
    readFile = function(path: string)
      return noctalia.readFile(path)
    end,
    writeFile = function(path: string, contents: string)
      return noctalia.writeFile(path, contents)
    end,
    rename = function(from: string, to: string)
      return (noctalia.renameFile(from, to))
    end,
    runAsync = function(argv: { string }, onResult: (any) -> (), timeoutMs: number?)
      noctalia.runAsync(argv, onResult, timeoutMs)
    end,
    jsonDecode = function(text: string)
      return noctalia.json.decode(text)
    end,
    jsonEncode = function(value: any)
      return noctalia.json.encode(value)
    end,
  }
end

return M
