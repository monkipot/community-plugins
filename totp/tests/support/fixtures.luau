--!nonstrict

local json = require("./json")

local M = {}

local B64_MAP = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

local function b64EncodeWith(padding: boolean, bytes: string): string
  local out = {}
  local acc, bits = 0, 0
  for i = 1, #bytes do
    acc = acc * 256 + string.byte(bytes, i)
    bits += 8
    while bits >= 6 do
      bits -= 6
      local value = math.floor(acc / 2 ^ bits) % 64
      table.insert(out, string.sub(B64_MAP, value + 1, value + 1))
      acc = acc % 2 ^ bits
    end
  end
  if bits > 0 then
    local value = math.floor(acc * 2 ^ (6 - bits)) % 64
    table.insert(out, string.sub(B64_MAP, value + 1, value + 1))
  end
  if padding then
    while #out % 4 ~= 0 do
      table.insert(out, "=")
    end
  end
  return table.concat(out)
end

function M.b64(bytes: string): string
  return b64EncodeWith(false, bytes)
end

function M.b64padded(bytes: string): string
  return b64EncodeWith(true, bytes)
end

function M.hexOf(bytes: string): string
  local out = {}
  for i = 1, #bytes do
    table.insert(out, string.format("%02x", string.byte(bytes, i)))
  end
  return table.concat(out)
end

function M.bytes(count: number, fill: number): string
  local parts = {}
  for _ = 1, count do
    table.insert(parts, string.char(fill))
  end
  return table.concat(parts)
end

function M.seqBytes(count: number): string
  local parts = {}
  for i = 0, count - 1 do
    table.insert(parts, string.char(i))
  end
  return table.concat(parts)
end

function M.argon2Line(rawHash: string): string
  return `$argon2id$v=19$m=19456,t=2,p=1$c2FsdA${M.b64(rawHash)}`
end

function M.account(overrides)
  local row = {
    id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    type = "TOTP",
    issuer = "GitHub",
    label = "perso",
    algorithm = "SHA1",
    digits = 6,
    period = 30,
    storage = "vault",
  }
  for k, v in overrides or {} do
    row[k] = v
  end
  return row
end

function M.indexJson(accounts: { any }): string
  return json.encode({ schema = 1, accounts = accounts })
end

return M
