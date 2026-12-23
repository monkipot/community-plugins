--!nonstrict

local M = {}
local err = require("./errors.luau")

local ALGORITHMS = {
  ["SHA1"] = "SHA1",
  ["SHA-1"] = "SHA1",
  ["SHA256"] = "SHA256",
  ["SHA-256"] = "SHA256",
  ["SHA512"] = "SHA512",
  ["SHA-512"] = "SHA512",
}

local function present(v): any
  if v == nil or v == "" then
    return nil
  end
  return v
end

local function percentDecode(s: string): string
  return (string.gsub(s, "%%(%x%x)", function(hex)
    return string.char(tonumber(hex, 16))
  end))
end

local function percentEncode(s: string, safe: string): string
  return (string.gsub(s, "[^%w%-._~" .. safe .. "]", function(c)
    return string.format("%%%02X", string.byte(c))
  end))
end

local function encodeLabelPath(s: string): string
  return percentEncode(s, ":@")
end

local function encodeQueryValue(s: string): string
  return percentEncode(s, "")
end

local SEED_MIN_CHARS = 16

local function normalizeSecret(raw: string)
  local cleaned = string.gsub(tostring(raw), "[%s=]", "")
  cleaned = string.upper(cleaned)
  if cleaned == "" then
    return nil, err("missing_secret", "secret is empty")
  end
  if string.match(cleaned, "[^A-Z2-7]") then
    return nil, err("invalid_secret", "secret contains characters outside the base32 alphabet (A-Z, 2-7)")
  end
  local rem = #cleaned % 8
  if rem == 1 or rem == 3 or rem == 6 then
    return nil, err("invalid_secret", "secret length is not a valid base32 encoding length")
  end
  if #cleaned < SEED_MIN_CHARS then
    return nil, err("seed_too_short", "secret is too short (minimum 16 base32 characters)")
  end
  return cleaned, nil
end

local function normalizeAccount(account, opts)
  if type(account) ~= "table" then
    return nil, err("invalid_account", "account must be a table")
  end

  local kind = string.lower(tostring(present(account.type) or ""))
  if kind ~= "totp" and kind ~= "hotp" then
    return nil, err("unknown_type", `unknown type "{tostring(account.type)}" (expected totp or hotp)`)
  end

  local secret = nil
  if not (opts and opts.metaOnly) then
    local secretErr
    secret, secretErr = normalizeSecret(tostring(present(account.secret) or ""))
    if not secret then
      return nil, secretErr
    end
  end

  local algorithm = ALGORITHMS[string.upper(tostring(present(account.algorithm) or "SHA1"))]
  if algorithm == nil then
    return nil, err("unknown_algorithm", `unsupported algorithm "{tostring(account.algorithm)}" (expected SHA1, SHA256 or SHA512)`)
  end

  local digitsRaw = present(account.digits)
  local digits = if digitsRaw == nil then 6 else tonumber(digitsRaw)
  if digits == nil or (digits ~= 6 and digits ~= 8) then
    return nil, err("invalid_param", "digits must be 6 or 8")
  end

  local issuer = present(account.issuer)
  if issuer ~= nil then
    issuer = tostring(issuer)
  end
  local label = tostring(account.label or "")
  if label == "" and issuer == nil then
    return nil, err("missing_label", "an account needs a label, an issuer, or both")
  end

  local prefix, rest = string.match(label, "^([^:]+):(.*)$")
  if prefix then
    if issuer == nil then
      issuer = prefix
      label = rest
    elseif prefix == issuer then
      label = rest
    end
  end

  if kind == "totp" then
    local periodRaw = present(account.period)
    local period = if periodRaw == nil then 30 else tonumber(periodRaw)
    if period == nil or period % 1 ~= 0 or period < 1 or period > 86400 then
      return nil, err("invalid_param", "period must be an integer number of seconds between 1 and 86400")
    end
    local row = {
      type = "TOTP",
      issuer = issuer,
      label = label,
      algorithm = algorithm,
      digits = digits,
      period = period,
    }
    if secret ~= nil then
      row.secret = secret
    end
    return row
  end

  local counterRaw = present(account.counter)
  if counterRaw == nil then
    return nil, err("missing_counter", "a hotp account needs a counter")
  end
  local counter = tonumber(counterRaw)
  if counter == nil or counter % 1 ~= 0 or counter < 0 then
    return nil, err("invalid_param", "counter must be a non-negative integer")
  end
  local row = {
    type = "HOTP",
    issuer = issuer,
    label = label,
    algorithm = algorithm,
    digits = digits,
    counter = counter,
  }
  if secret ~= nil then
    row.secret = secret
  end
  return row
end

function M.isOtpauth(text): boolean
  if type(text) ~= "string" then
    return false
  end
  return string.match(string.lower(text), "^%s*otpauth://") ~= nil
end

function M.parse(uri: string)
  if type(uri) ~= "string" then
    return nil, err("invalid_uri", "an otpauth URI must be a string")
  end
  local text = string.gsub(uri, "^%s+", "")
  text = string.gsub(text, "%s+$", "")
  if string.sub(string.lower(text), 1, 10) ~= "otpauth://" then
    return nil, err("invalid_uri", "not an otpauth:// URI")
  end

  local rest = string.sub(text, 11)
  local typeName = string.match(rest, "^[^/?]*")
  local kind = string.lower(typeName)
  if kind ~= "totp" and kind ~= "hotp" then
    return nil, err("unknown_type", `unknown otpauth type "{typeName}" (expected totp or hotp)`)
  end

  local afterType = string.sub(rest, #typeName + 1)
  local labelEncoded, query = "", ""
  if string.sub(afterType, 1, 1) == "/" then
    local body = string.sub(afterType, 2)
    local split = string.find(body, "?", 1, true)
    if split then
      labelEncoded = string.sub(body, 1, split - 1)
      query = string.sub(body, split + 1)
    else
      labelEncoded = body
    end
  elseif string.sub(afterType, 1, 1) == "?" then
    query = string.sub(afterType, 2)
  end

  local params = {}
  for pair in string.gmatch(query, "[^&]+") do
    local key, value = string.match(pair, "^([^=]*)=(.*)$")
    if key then
      params[string.lower(percentDecode(key))] = percentDecode(value)
    else
      params[string.lower(percentDecode(pair))] = ""
    end
  end

  return normalizeAccount({
    type = kind,
    issuer = params.issuer,
    label = percentDecode(labelEncoded),
    secret = params.secret,
    algorithm = params.algorithm,
    digits = params.digits,
    period = params.period,
    counter = params.counter,
  })
end

function M.serialize(account: any)
  local normalized, normErr = normalizeAccount(account)
  if not normalized then
    return nil, normErr
  end

  local label = normalized.label
  if normalized.issuer then
    label = normalized.issuer .. ":" .. label
  end

  local query = {
    "secret=" .. normalized.secret,
    "algorithm=" .. normalized.algorithm,
    `digits={normalized.digits}`,
  }
  if normalized.issuer then
    table.insert(query, "issuer=" .. encodeQueryValue(normalized.issuer))
  end
  if normalized.type == "TOTP" then
    table.insert(query, `period={normalized.period}`)
  else
    table.insert(query, `counter={normalized.counter}`)
  end

  return `otpauth://{string.lower(normalized.type)}/{encodeLabelPath(label)}?{table.concat(query, "&")}`, nil
end

M.normalize = normalizeAccount
M.decodePercent = percentDecode

function M.normalizeMeta(account: any)
  return normalizeAccount(account, { metaOnly = true })
end

function M.validateSeed(raw: string)
  local _, e = normalizeSecret(tostring(raw or ""))
  return e
end

return M
