--!nonstrict

local t = require("./support/t")
local base32 = require("../lib/base32")

t.test("encode and decode round-trip on the RFC 4648 vectors (unpadded)", function()
  t.eq(base32.encode("Hello"), "JBSWY3DP")
  t.eq(base32.decode("JBSWY3DP"), "Hello")
  t.eq(base32.encode(""), "")
  t.eq(base32.decode(""), "")
  t.eq(base32.encode("foo"), "MZXW6")
  t.eq(base32.decode("MZXW6"), "foo")
  t.eq(base32.decode("MZXW6==="), "foo")
  t.eq(base32.encode("foobar"), "MZXW6YTBOI")
  t.eq(base32.decode("MZXW6YTBOI"), "foobar")
end)

t.test("decode is case-insensitive, whitespace- and padding-tolerant", function()
  t.eq(base32.decode("jbswy3dp"), "Hello")
  t.eq(base32.decode("JBSW Y3D\nP===="), "Hello")
  t.eq(base32.decode("1BSWY3DP"), nil)
  t.eq(base32.decode("Zm9v"), nil)
  t.eq(base32.decode(nil), nil)
end)

t.test("round-trip holds on arbitrary binary bytes", function()
  local bytes = {}
  for i = 1, 64 do
    table.insert(bytes, string.char(i * 4 - math.floor(i * 4 / 256) * 256))
  end
  local raw = table.concat(bytes)
  t.eq(base32.decode(base32.encode(raw)), raw)
  local all = {}
  for i = 0, 255 do
    table.insert(all, string.char(i))
  end
  local full = table.concat(all)
  t.eq(base32.decode(base32.encode(full)), full)
end)

return {}
