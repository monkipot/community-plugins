--!nonstrict

local t = require("./support/t")
local base64 = require("../lib/base64")
local fixtures = require("./support/fixtures")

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
  local raw = fixtures.seqBytes(64)
  t.eq(#base64.decode(fixtures.b64(raw)), 64)
  t.eq(base64.decode(fixtures.b64(raw)), raw)
  t.eq(base64.decode("/////w=="), "\255\255\255\255")
end)

return {}
