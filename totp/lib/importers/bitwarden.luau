--!nonstrict

local otpauth = require("../otpauth.luau")

local M = {}

function M.sniff(decoded: any): boolean
  return type(decoded) == "table" and type(decoded.items) == "table"
end

local function fieldTotp(item)
  if type(item.fields) ~= "table" then
    return nil
  end
  for _, field in item.fields do
    if type(field) == "table" and string.lower(tostring(field.name or "")) == "totp" then
      return tostring(field.value or "")
    end
  end
  return nil
end

local function candidateFromUri(uri: string)
  local account = otpauth.parse(uri)
  if account == nil then
    return nil
  end
  return {
    issuer = account.issuer or "",
    label = account.label or "",
    secret = account.secret,
    type = account.type,
    algorithm = account.algorithm,
    digits = account.digits,
    period = account.period,
    counter = account.counter,
  }
end

function M.parse(decoded)
  if decoded.encrypted == true then
    return nil, { code = "encrypted_export", message = "this Bitwarden export is password-protected; export it again in plain text" }
  end
  local out = {}
  for _, item in decoded.items or {} do
    if type(item) == "table" then
      local totp = nil
      if type(item.login) == "table" and item.login.totp ~= nil then
        totp = tostring(item.login.totp)
      else
        totp = fieldTotp(item)
      end
      if totp ~= nil and tostring(totp) ~= "" then
        local candidate = nil
        if otpauth.isOtpauth(totp) then
          candidate = candidateFromUri(totp)
        end
        if candidate == nil then
          local username = if type(item.login) == "table" then tostring(item.login.username or "") else ""
          candidate = {
            issuer = tostring(item.name or ""),
            label = if username ~= "" then username else tostring(item.name or ""),
            secret = totp,
            type = "TOTP",
            algorithm = "SHA1",
            digits = nil,
            period = nil,
            counter = nil,
          }
        end
        table.insert(out, candidate)
      end
    end
  end
  return out, nil
end

return M
