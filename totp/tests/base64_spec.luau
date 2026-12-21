--!nonstrict

local t = require("./support/t")
local base64 = require("../lib/base64")

t.test("decode handles padded and unpadded standard base64", function()
  t.eq(base64.decode("Zm9vYmFy"), "foobar")
  t.eq(base64.decode("Zm9vYmE="), "fooba")
  t.eq(base64.decode("Zm9vYmE"), "fooba")
  t.eq(base64.decode(""), "")
end)

t.test("decode ignores whitespace and rejects non-alphabet characters", function()
  t.eq(base64.decode("Zm9v\n\tYmE="), "fooba")
  t.eq(base64.decode("Zm9!YmE"), nil)
  t.eq(base64.decode(nil), nil)
  t.eq(base64.decode(42), nil)
end)

t.test("decode round-trips argon2-style 64 byte hashes", function()
  local map = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  local function b64encode(bytes)
    local out = {}
    local acc, bits = 0, 0
    for i = 1, #bytes do
      acc = acc * 256 + string.byte(bytes, i)
      bits += 8
      while bits >= 6 do
        bits -= 6
        local value = math.floor(acc / 2 ^ bits) % 64
        table.insert(out, string.sub(map, value + 1, value + 1))
        acc = acc % 2 ^ bits
      end
    end
    if bits > 0 then
      local value = math.floor(acc * 2 ^ (6 - bits)) % 64
      table.insert(out, string.sub(map, value + 1, value + 1))
    end
    return table.concat(out)
  end
  local raw = table.concat((function()
    local parts = {}
    for i = 0, 63 do
      table.insert(parts, string.char(i))
    end
    return parts
  end)())
  t.eq(#base64.decode(b64encode(raw)), 64)
  t.eq(base64.decode(b64encode(raw)), raw)
  t.eq(base64.decode("/////w=="), "\255\255\255\255")
end)

return {}
