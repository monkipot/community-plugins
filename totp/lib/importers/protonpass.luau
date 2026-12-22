--!nonstrict

local otpauth = require("../otpauth.luau")

local M = {}

function M.sniff(decoded: any): boolean
  return type(decoded) == "table" and type(decoded.vaults) == "table"
end

local function candidate(name: string, username: string, totp: string)
  if otpauth.isOtpauth(totp) then
    local account = otpauth.parse(totp)
    if account ~= nil then
      return {
        issuer = account.issuer,
        label = account.label,
        secret = account.secret,
        type = account.type,
        algorithm = account.algorithm,
        digits = account.digits,
        period = account.period,
        counter = account.counter,
      }
    end
  end
  return {
    issuer = name,
    label = if username ~= "" then username else name,
    secret = totp,
    type = "TOTP",
    algorithm = "SHA1",
    digits = nil,
    period = nil,
    counter = nil,
  }
end

function M.parse(decoded)
  local out = {}
  for _, vault in decoded.vaults do
    if type(vault) == "table" and type(vault.items) == "table" then
      for _, item in vault.items do
        if type(item) == "table" and item.totp ~= nil then
          local totp = tostring(item.totp)
          if totp ~= "" then
            table.insert(out, candidate(tostring(item.name or ""), tostring(item.username or ""), totp))
          end
        end
      end
    end
  end
  return out, nil
end

return M
