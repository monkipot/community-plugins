--!nonstrict

local otpauth = require("./otpauth.luau")
local migration = require("./migration.luau")
local aegis = require("./importers/aegis.luau")
local twofas = require("./importers/2fas.luau")
local andotp = require("./importers/andotp.luau")
local bitwarden = require("./importers/bitwarden.luau")
local protonpass = require("./importers/protonpass.luau")
local err = require("./errors.luau")

local M = {}

local JSON_SOURCES = {
  { name = "aegis", module = aegis },
  { name = "2fas", module = twofas },
  { name = "andotp", module = andotp },
  { name = "bitwarden", module = bitwarden },
  { name = "protonpass", module = protonpass },
}

local function trim(s: string): string
  return (string.gsub(s, "^%s*(.-)%s*$", "%1"))
end

local function dupKey(issuer: any, label: any): string
  return string.lower(`{tostring(issuer or "")}\n{tostring(label or "")}`)
end

function M.migrationToCandidates(payload)
  local candidates = {}
  for _, otp in payload.otps or {} do
    local issuer = otp.issuer or ""
    local label = otp.name or ""
    if issuer == "" then
      local prefix, rest = string.match(label, "^([^:]+):(.*)$")
      if prefix ~= nil then
        issuer = prefix
        label = rest
      end
    end
    if issuer ~= "" and string.sub(label, 1, #issuer + 1) == `{issuer}:` then
      label = string.sub(label, #issuer + 2)
    end
    table.insert(candidates, {
      issuer = issuer,
      label = label,
      secret = otp.secret,
      type = if otp.type ~= nil then otp.type else "TOTP",
      algorithm = if otp.algorithm ~= nil then otp.algorithm else "SHA1",
      digits = if otp.digits == 6 or otp.digits == 8 then otp.digits else nil,
      period = nil,
      counter = if otp.type == "HOTP" then otp.counter else nil,
    })
  end
  return candidates
end

function M.dispatch(text: any, jsonDecode: (string) -> (any, string?))
  if type(text) ~= "string" or trim(text) == "" then
    return nil, err("empty_input", "nothing to import")
  end

  local candidates = {}
  local rejected = {}
  local source = nil
  local partial = nil

  for line in string.gmatch(text, "[^\r\n]+") do
    local trimmed = trim(line)
    if otpauth.isOtpauth(trimmed) then
      source = "otpauth"
      local account, parseErr = otpauth.parse(trimmed)
      if account ~= nil then
        table.insert(candidates, account)
      else
        table.insert(rejected, { input = trimmed, error = parseErr })
      end
    elseif migration.isMigration(trimmed) then
      source = "migration"
      local payload, parseErr = migration.parseUri(trimmed)
      if payload ~= nil then
        if payload.batchSize > 1 and partial == nil then
          partial = { batchSize = payload.batchSize, batchIndex = payload.batchIndex }
        end
        for _, candidate in M.migrationToCandidates(payload) do
          table.insert(candidates, candidate)
        end
        for _ = 1, payload.skipped do
          table.insert(rejected, { input = trimmed, error = err("invalid_entry", "an entry without a usable secret was skipped") })
        end
      else
        table.insert(rejected, { input = trimmed, error = parseErr })
      end
    end
  end
  if source ~= nil then
    return { source = source, candidates = candidates, rejected = rejected, partial = partial }, nil
  end

  local decoded, decodeErr = jsonDecode(text)
  if decoded == nil then
    return nil, err("invalid_json", decodeErr or "the text is not valid JSON")
  end
  for _, entry in JSON_SOURCES do
    if entry.module.sniff(decoded) then
      local list, parseErr = entry.module.parse(decoded)
      if list == nil then
        return nil, parseErr
      end
      return { source = entry.name, candidates = list, rejected = rejected }, nil
    end
  end
  return nil, err("unknown_format", "the text does not match any supported import format")
end

function M.normalize(candidates: { any })
  local accounts = {}
  local rejected = {}
  for _, candidate in candidates or {} do
    local account, normalizeErr = otpauth.normalize(candidate)
    if account ~= nil then
      table.insert(accounts, account)
    else
      table.insert(rejected, { input = candidate, error = normalizeErr })
    end
  end
  return { accounts = accounts, rejected = rejected }
end

function M.mergeCandidates(candidates: { any }, indexRows: { any })
  local seen = {}
  for _, row in indexRows or {} do
    seen[dupKey(row.issuer, row.label)] = true
  end
  local fresh = {}
  local duplicates = {}
  for _, candidate in candidates or {} do
    local key = dupKey(candidate.issuer, candidate.label)
    if seen[key] then
      table.insert(duplicates, candidate)
    else
      seen[key] = true
      table.insert(fresh, candidate)
    end
  end
  return { fresh = fresh, duplicates = duplicates }
end

return M
