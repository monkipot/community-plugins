--!nonstrict

local base64 = require("./base64.luau")
local base32 = require("./base32.luau")
local otpauth = require("./otpauth.luau")

local M = {}

local ALGORITHMS = { [1] = "SHA1", [2] = "SHA256", [3] = "SHA512" }
local TYPES = { [1] = "TOTP", [2] = "HOTP" }

local function err(code: string, message: string)
  return { code = code, message = message }
end

local function reader(bytes: string)
  local position = 1
  local read = {}

  function read.atEnd(): boolean
    return position > #bytes
  end

  function read.varint(): number?
    local value = 0
    local shift = 0
    while true do
      if position > #bytes or shift > 63 then
        return nil
      end
      local byte = string.byte(bytes, position)
      position += 1
      value += (byte % 128) * 2 ^ shift
      if byte < 128 then
        return value
      end
      shift += 7
    end
  end

  function read.lengthDelimited(): string?
    local length = read.varint()
    if length == nil or position + length - 1 > #bytes then
      return nil
    end
    local value = string.sub(bytes, position, position + length - 1)
    position += length
    return value
  end

  function read.fixed(count: number): string?
    if position + count - 1 > #bytes then
      return nil
    end
    local value = string.sub(bytes, position, position + count - 1)
    position += count
    return value
  end

  return read
end

local function fields(bytes: string)
  local read = reader(bytes)
  local out = {}
  while not read.atEnd() do
    local tag = read.varint()
    if tag == nil then
      return nil
    end
    local field = math.floor(tag / 8)
    local wire = tag % 8
    local value
    if wire == 0 then
      value = read.varint()
    elseif wire == 2 then
      value = read.lengthDelimited()
    elseif wire == 1 then
      value = read.fixed(8)
    elseif wire == 5 then
      value = read.fixed(4)
    else
      return nil
    end
    if value == nil then
      return nil
    end
    if out[field] == nil then
      out[field] = {}
    end
    table.insert(out[field], value)
  end
  return out
end

local function firstText(fieldValues: any): string?
  if type(fieldValues) ~= "table" then
    return nil
  end
  local value = fieldValues[1]
  return if type(value) == "string" then value else nil
end

local function firstNumber(fieldValues: any): number?
  if type(fieldValues) ~= "table" then
    return nil
  end
  local value = fieldValues[1]
  return if type(value) == "number" then value else nil
end

local function parseOtp(bytes: string)
  local f = fields(bytes)
  if f == nil then
    return nil
  end
  local secretBytes = firstText(f[1])
  if secretBytes == nil or #secretBytes == 0 then
    return nil
  end
  local algorithmEnum = firstNumber(f[4])
  local typeEnum = firstNumber(f[5])
  return {
    secret = base32.encode(secretBytes),
    name = firstText(f[2]) or "",
    issuer = firstText(f[3]) or "",
    algorithm = if algorithmEnum ~= nil then ALGORITHMS[algorithmEnum] else nil,
    type = if typeEnum ~= nil then TYPES[typeEnum] else nil,
    counter = firstNumber(f[6]) or 0,
    digits = firstNumber(f[7]) or 6,
  }
end

function M.isMigration(text: any): boolean
  if type(text) ~= "string" then
    return false
  end
  return string.match(string.lower(text), "^%s*otpauth%-migration://") ~= nil
end

function M.parseUri(uri: string)
  if type(uri) ~= "string" or string.match(string.lower(uri), "^%s*otpauth%-migration://") == nil then
    return nil, err("invalid_uri", "not an otpauth-migration:// URI")
  end
  local query = string.match(uri, "%?(.*)$") or ""
  local data = nil
  for pair in string.gmatch(query, "[^&]+") do
    local key, value = string.match(pair, "^([^=]*)=(.*)$")
    if key ~= nil and string.lower(otpauth.decodePercent(key)) == "data" then
      data = otpauth.decodePercent(value)
    end
  end
  if data == nil or data == "" then
    return nil, err("missing_data", "the data parameter is missing or empty")
  end
  local bytes = base64.decode(data)
  if bytes == nil or #bytes == 0 then
    return nil, err("invalid_data", "the data parameter is not valid base64")
  end
  local f = fields(bytes)
  if f == nil then
    return nil, err("invalid_data", "malformed protobuf payload")
  end

  local otps = {}
  local skipped = 0
  for _, entry in f[1] or {} do
    if type(entry) == "string" then
      local otp = parseOtp(entry)
      if otp ~= nil then
        table.insert(otps, otp)
      else
        skipped += 1
      end
    end
  end

  return {
    otps = otps,
    skipped = skipped,
    version = firstNumber(f[2]) or 1,
    batchSize = firstNumber(f[3]) or 1,
    batchIndex = firstNumber(f[4]) or 0,
    batchId = firstNumber(f[5]) or 0,
  }, nil
end

return M
