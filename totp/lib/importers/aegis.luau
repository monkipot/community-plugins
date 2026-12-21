--!nonstrict

local M = {}

function M.sniff(decoded: any): boolean
  return type(decoded) == "table"
    and type(decoded.db) == "table"
    and type(decoded.db.entries) == "table"
end

function M.parse(decoded: any)
  local out = {}
  for _, entry in decoded.db.entries or {} do
    if type(entry) == "table" then
      local info = if type(entry.info) == "table" then entry.info else {}
      local kind = string.lower(tostring(info.type or entry.type or "totp"))
      if kind == "totp" or kind == "hotp" then
        table.insert(out, {
          issuer = tostring(info.issuer or entry.issuer or ""),
          label = tostring(entry.name or ""),
          secret = tostring(info.secret or entry.secret or ""),
          type = string.upper(kind),
          algorithm = tostring(info.algo or entry.algorithm or "SHA1"),
          digits = info.digits or entry.digits,
          period = info.period or entry.period,
          counter = info.counter or entry.counter,
        })
      end
    end
  end
  return out, nil
end

return M
