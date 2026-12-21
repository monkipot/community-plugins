--!nonstrict

local t = require("./support/t")
local migration = require("../lib/migration")

local function varint(value: number): string
  local out = {}
  while value >= 128 do
    table.insert(out, string.char(128 + value % 128))
    value = math.floor(value / 128)
  end
  table.insert(out, string.char(value))
  return table.concat(out)
end

local function tagOf(field: number, wire: number): string
  return varint(field * 8 + wire)
end

local function lenField(field: number, value: string): string
  return tagOf(field, 2) .. varint(#value) .. value
end

local function intField(field: number, value: number): string
  return tagOf(field, 0) .. varint(value)
end

local function otpEntry(secret: string, name: string?, issuer: string?, algorithm: number, kind: number, counter: number, digits: number): string
  return lenField(1, secret)
    .. (if name ~= nil then lenField(2, name) else "")
    .. (if issuer ~= nil then lenField(3, issuer) else "")
    .. intField(4, algorithm)
    .. intField(5, kind)
    .. intField(6, counter)
    .. intField(7, digits)
end

local function payloadBytes(entries: { string }, batchId: number?): string
  local out = {}
  for _, entry in entries do
    table.insert(out, lenField(1, entry))
  end
  table.insert(out, intField(2, 1))
  table.insert(out, intField(3, #entries))
  table.insert(out, intField(4, 0))
  table.insert(out, intField(5, batchId or 1234567890))
  return table.concat(out)
end

local MAP = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

local function b64padded(bytes: string): string
  local out = {}
  local acc, bits = 0, 0
  for i = 1, #bytes do
    acc = acc * 256 + string.byte(bytes, i)
    bits += 8
    while bits >= 6 do
      bits -= 6
      local value = math.floor(acc / 2 ^ bits) % 64
      table.insert(out, string.sub(MAP, value + 1, value + 1))
      acc = acc % 2 ^ bits
    end
  end
  if bits > 0 then
    local value = math.floor(acc * 2 ^ (6 - bits)) % 64
    table.insert(out, string.sub(MAP, value + 1, value + 1))
  end
  while #out % 4 ~= 0 do
    table.insert(out, "=")
  end
  return table.concat(out)
end

local function toUri(bytes: string): string
  local data = string.gsub(string.gsub(string.gsub(b64padded(bytes), "%+", "%%2B"), "/", "%%2F"), "=", "%%3D")
  return `otpauth-migration://offline?data={data}`
end

t.test("a single TOTP entry round-trips through the protobuf parser", function()
  local entry = otpEntry("Hello", "GitHub:alice", "GitHub", 1, 1, 0, 6)
  local payload, e = migration.parseUri(toUri(payloadBytes({ entry })))
  t.eq(e, nil)
  t.eq(#payload.otps, 1)
  t.eq(payload.otps[1], {
    secret = "JBSWY3DP",
    name = "GitHub:alice",
    issuer = "GitHub",
    algorithm = "SHA1",
    type = "TOTP",
    counter = 0,
    digits = 6,
  })
  t.eq(payload.version, 1)
  t.eq(payload.batchSize, 1)
  t.eq(payload.batchIndex, 0)
  t.eq(payload.batchId, 1234567890)
  t.eq(payload.skipped, 0)
end)

t.test("multi-entry payloads keep order and HOTP entries carry counters", function()
  local entries = {
    otpEntry("Hello", "GitHub:alice", "GitHub", 1, 1, 0, 6),
    otpEntry(string.rep("k", 32), "ACME:bob", "ACME", 3, 2, 42, 8),
  }
  local payload, e = migration.parseUri(toUri(payloadBytes(entries)))
  t.eq(e, nil)
  t.eq(#payload.otps, 2)
  t.eq(payload.otps[1].secret, "JBSWY3DP")
  t.eq(payload.otps[2].type, "HOTP")
  t.eq(payload.otps[2].algorithm, "SHA512")
  t.eq(payload.otps[2].digits, 8)
  t.eq(payload.otps[2].counter, 42)
  t.eq(payload.otps[2].secret, string.upper(require("../lib/base32").encode(string.rep("k", 32))))
end)

t.test("unknown fields and fixed wires are skipped, missing enum values default", function()
  local entry = otpEntry("Hello", "GitHub:alice", nil, 7, 9, 0, 6)
    .. lenField(9, "unknown-extension")
    .. tagOf(8, 1)
    .. string.rep("Z", 8)
    .. tagOf(10, 5)
    .. string.rep("Z", 4)
  local payload, e = migration.parseUri(toUri(payloadBytes({ entry })))
  t.eq(e, nil)
  t.eq(#payload.otps, 1)
  t.eq(payload.otps[1].algorithm, nil)
  t.eq(payload.otps[1].type, nil)
  t.eq(payload.otps[1].name, "GitHub:alice")
  t.eq(payload.otps[1].issuer, "")
end)

t.test("entries without a secret are skipped and counted", function()
  local entries = {
    otpEntry("", "empty", "ACME", 1, 1, 0, 6),
    otpEntry("Hello", "GitHub:alice", "GitHub", 1, 1, 0, 6),
  }
  local payload, e = migration.parseUri(toUri(payloadBytes(entries)))
  t.eq(e, nil)
  t.eq(#payload.otps, 1)
  t.eq(payload.skipped, 1)
end)

t.test("multi-byte varints carry large batch ids", function()
  local payload, e = migration.parseUri(toUri(payloadBytes({ otpEntry("Hello", "n", nil, 1, 1, 0, 6) }, 2 ^ 40 + 3)))
  t.eq(e, nil)
  t.eq(payload.batchId, 2 ^ 40 + 3)
end)

t.test("non-migration input and broken payloads return typed errors", function()
  local _, e1 = migration.parseUri("otpauth://totp/A?secret=X")
  t.eq(e1.code, "invalid_uri")
  local _, e2 = migration.parseUri("otpauth-migration://offline?foo=bar")
  t.eq(e2.code, "missing_data")
  local _, e3 = migration.parseUri("otpauth-migration://offline?data=%21%21%21%21")
  t.eq(e3.code, "invalid_data")
  local _, e4 = migration.parseUri("otpauth-migration://offline?data=AAAA")
  t.eq(e4.code, "invalid_data")
  local _, e5 = migration.parseUri(nil)
  t.eq(e5.code, "invalid_uri")
end)

t.test("a truncated length-delimited field is rejected", function()
  local bytes = lenField(1, string.rep("Z", 12))
  local truncated = string.sub(bytes, 1, #bytes - 4)
  local _, e = migration.parseUri(toUri(truncated))
  t.eq(e.code, "invalid_data")
end)

t.test("isMigration dispatches but not plain otpauth URIs", function()
  t.eq(migration.isMigration("otpauth-migration://offline?data=X"), true)
  t.eq(migration.isMigration("  \notpauth-migration://offline?data=X"), true)
  t.eq(migration.isMigration("otpauth://totp/A"), false)
  t.eq(migration.isMigration(nil), false)
end)

return {}
