--!nonstrict

local M = {}

function M.sniff(decoded: any): boolean
  return type(decoded) == "table" and type(decoded.services) == "table"
end

function M.parse(decoded: any)
  local out = {}
  for _, service in decoded.services or {} do
    if type(service) == "table" then
      local otp = if type(service.otp) == "table" then service.otp else {}
      local kind = string.lower(tostring(otp.tokenType or "totp"))
      if kind == "totp" or kind == "hotp" then
        local account = tostring(otp.account or "")
        table.insert(out, {
          issuer = tostring(otp.issuer or ""),
          label = if account ~= "" then account else tostring(service.name or ""),
          secret = tostring(otp.secret or ""),
          type = string.upper(kind),
          algorithm = tostring(otp.algorithm or "SHA1"),
          digits = otp.digits,
          period = otp.period,
          counter = otp.counter,
        })
      end
    end
  end
  return out, nil
end

return M
