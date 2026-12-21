--!nonstrict

local t = require("./support/t")
local json = require("./support/json")
local import = require("../lib/import")

local function varint(value: number): string
  local out = {}
  while value >= 128 do
    table.insert(out, string.char(128 + value % 128))
    value = math.floor(value / 128)
  end
  table.insert(out, string.char(value))
  return table.concat(out)
end

local function lenField(field: number, value: string): string
  return varint(field * 8 + 2) .. varint(#value) .. value
end

local function intField(field: number, value: number): string
  return varint(field * 8) .. varint(value)
end

local function b64padded(bytes: string): string
  local map = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  local out = {}
  local acc, bits = 0, 0
  for i = 1, #bytes do
    acc = acc * 256 + string.byte(bytes, i)
    bits += 8
    while bits >= 6 do
      bits -= 6
      local v = math.floor(acc / 2 ^ bits) % 64
      table.insert(out, string.sub(map, v + 1, v + 1))
      acc = acc % 2 ^ bits
    end
  end
  if bits > 0 then
    local v = math.floor(acc * 2 ^ (6 - bits)) % 64
    table.insert(out, string.sub(map, v + 1, v + 1))
  end
  while #out % 4 ~= 0 do
    table.insert(out, "=")
  end
  return table.concat(out)
end

local function migrationUri(secrets: { string }): string
  local parts = {}
  for _, secret in secrets do
    local otp = lenField(1, secret)
      .. lenField(2, "ACME:carol")
      .. intField(3, 1)
      .. intField(4, 1)
      .. intField(5, 1)
      .. intField(7, 6)
    table.insert(parts, lenField(1, otp))
  end
  local body = table.concat(parts)
    .. intField(2, 1)
    .. intField(3, #secrets)
    .. intField(4, 0)
    .. intField(5, 99)
  local data = string.gsub(string.gsub(string.gsub(b64padded(body), "%+", "%%2B"), "/", "%%2F"), "=", "%%3D")
  return `otpauth-migration://offline?data={data}`
end

t.test("dispatch routes otpauth URIs line by line with per-line rejections", function()
  local text = table.concat({
    "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
    "",
    "otpauth://hotp/ACME:bob?secret=GEZDGNBVGY3TQOJQ&counter=4",
    "otpauth://totp/Bad?secret=!!",
  }, "\n")
  local result, e = import.dispatch(text, function(text2)
    return json.decode(text2)
  end)
  t.eq(e, nil)
  t.eq(result.source, "otpauth")
  t.eq(#result.candidates, 2)
  t.eq(result.candidates[1].issuer, "GitHub")
  t.eq(result.candidates[2].type, "HOTP")
  t.eq(#result.rejected, 1)
  t.eq(result.rejected[1].error.code, "invalid_secret")
end)

t.test("dispatch routes migration URIs through the protobuf parser", function()
  local result, e = import.dispatch(migrationUri({ "Hello" }), function(text)
    return json.decode(text)
  end)
  t.eq(e, nil)
  t.eq(result.source, "migration")
  t.eq(#result.candidates, 1)
  t.eq(result.candidates[1].issuer, "ACME")
  t.eq(result.candidates[1].label, "carol")
  t.eq(result.candidates[1].secret, "JBSWY3DP")
  t.eq(result.candidates[1].algorithm, "SHA1")
  t.eq(result.candidates[1].type, "TOTP")
end)

t.test("dispatch sniffs JSON dialects and reports unknown formats", function()
  local decode = function(text)
    return json.decode(text)
  end
  local aegisJson = '{"db":{"entries":[{"name":"ACME:carol","issuer":"ACME","info":{"secret":"JBSWY3DPEHPK3PXP","type":"totp","algo":"sha256","digits":6,"period":60}}]}}'
  local result, e = import.dispatch(aegisJson, decode)
  t.eq(e, nil)
  t.eq(result.source, "aegis")
  t.eq(#result.candidates, 1)
  t.eq(result.candidates[1].label, "ACME:carol")

  local _, e2 = import.dispatch('{"nothing":"here"}', decode)
  t.eq(e2.code, "unknown_format")
  local _, e3 = import.dispatch("not json at all {{{", decode)
  t.eq(e3.code, "invalid_json")
  local _, e4 = import.dispatch("   ", decode)
  t.eq(e4.code, "empty_input")
  local _, e5 = import.dispatch(nil, decode)
  t.eq(e5.code, "empty_input")
end)

t.test("normalize validates every candidate independently", function()
  local normalized = import.normalize({
    { type = "totp", issuer = "A", label = "x", secret = "jbsw y3dp", digits = "6" },
    { type = "totp", issuer = "B", label = "y", secret = "!!bad!!" },
    { type = "hotp", issuer = "C", label = "z", secret = "GEZDGNBVGY3TQOJQ", counter = "3" },
  })
  t.eq(#normalized.accounts, 2)
  t.eq(#normalized.rejected, 1)
  t.eq(normalized.rejected[1].error.code, "invalid_secret")
  t.eq(normalized.accounts[1].algorithm, "SHA1")
  t.eq(normalized.accounts[1].period, 30)
  t.eq(normalized.accounts[2].type, "HOTP")
  t.eq(normalized.accounts[2].counter, 3)
end)

t.test("mergeCandidates deduplicates against the index and within the batch", function()
  local indexRows = {
    { issuer = "github", label = "alice" },
  }
  local candidates = {
    { issuer = "GitHub", label = "alice" },
    { issuer = "ACME", label = "bob" },
    { issuer = "acme", label = "Bob" },
    { issuer = nil, label = "solo" },
  }
  local merged = import.mergeCandidates(candidates, indexRows)
  t.eq(#merged.fresh, 2)
  t.eq(merged.fresh[1].label, "bob")
  t.eq(merged.fresh[2].label, "solo")
  t.eq(#merged.duplicates, 2)
  t.eq(merged.duplicates[1].issuer, "GitHub")
end)

t.test("the support json module decodes importer fixtures for the host-side pipeline", function()
  local decoded = json.decode('{"services":[{"name":"n"}]}')
  t.eq(decoded.services[1].name, "n")
end)

return {}
