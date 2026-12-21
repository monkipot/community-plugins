--!nonstrict

local M = {}

function M.sniff(decoded: any): boolean
  return type(decoded) == "table"
    and type(decoded[1]) == "table"
    and decoded[1].secret ~= nil
    and decoded.items == nil
    and decoded.services == nil
    and decoded.db == nil
end

function M.parse(decoded: any)
  local out = {}
  for _, entry in decoded do
    if type(entry) == "table" then
      local kind = string.lower(tostring(entry.type or "totp"))
      if kind == "totp" or kind == "hotp" then
        table.insert(out, {
          issuer = tostring(entry.issuer or ""),
          label = tostring(entry.label or entry.account or ""),
          secret = tostring(entry.secret or ""),
          type = string.upper(kind),
          algorithm = tostring(entry.algorithm or "SHA1"),
          digits = entry.digits,
          period = entry.period,
          counter = entry.counter,
        })
      end
    end
  end
  return out, nil
end

return M
