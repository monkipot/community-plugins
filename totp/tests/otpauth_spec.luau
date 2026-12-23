--!nonstrict

local t = require("./support/t")
local otpauth = require("../lib/otpauth")

-- Helper: parse and return only the error code (nil on success).
local function code(uri)
  local _, e = otpauth.parse(uri)
  return if e then e.code else nil
end

t.test("a canonical Google Authenticator URI parses to a full account", function()
  local acct, e = otpauth.parse("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
  t.eq(e, nil)
  t.eq(acct, {
    type = "TOTP",
    issuer = "Example",
    label = "alice@example.com",
    secret = "JBSWY3DPEHPK3PXP",
    algorithm = "SHA1",
    digits = 6,
    period = 30,
  })
end)

t.test("issuer comes from the label prefix when the parameter is absent", function()
  local acct, e = otpauth.parse("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP")
  t.eq(e, nil)
  t.eq(acct.issuer, "Example")
  t.eq(acct.label, "alice@example.com")
end)

t.test("a conflicting issuer parameter wins and the raw label is kept", function()
  local acct, e = otpauth.parse("otpauth://totp/ACME:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Other")
  t.eq(e, nil)
  t.eq(acct.issuer, "Other")
  t.eq(acct.label, "ACME:alice@example.com")
end)

t.test("percent-encoded labels decode, then the prefix splits", function()
  local acct, e = otpauth.parse("otpauth://totp/My%20Bank%3Aalice%40mail.com?secret=JBSWY3DPEHPK3PXP&issuer=My%20Bank")
  t.eq(e, nil)
  t.eq(acct.issuer, "My Bank")
  t.eq(acct.label, "alice@mail.com")
end)

t.test("a plus sign in a query value is a literal plus, not a space", function()
  local acct, e = otpauth.parse("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&issuer=ACME+Inc")
  t.eq(e, nil)
  t.eq(acct.issuer, "ACME+Inc")
  local decoded, _ = otpauth.parse("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&issuer=ACME%2BInc")
  t.eq(decoded.issuer, "ACME+Inc")
end)

t.test("parameters and type are case-insensitive, defaults apply", function()
  local acct, e = otpauth.parse("otpauth://TOTP/A?SECRET=JBSWY3DPEHPK3PXP&Algorithm=sha-256&DIGITS=8&Period=60")
  t.eq(e, nil)
  t.eq(acct, {
    type = "TOTP",
    issuer = nil,
    label = "A",
    secret = "JBSWY3DPEHPK3PXP",
    algorithm = "SHA256",
    digits = 8,
    period = 60,
  })
end)

t.test("secrets normalize: lowercase, display spaces and padding are accepted", function()
  local acct, e = otpauth.parse("otpauth://totp/A?secret=jbsw y3dp ehpk 3pxp==")
  t.eq(e, nil)
  t.eq(acct.secret, "JBSWY3DPEHPK3PXP")
end)

t.test("hotp parses with a counter and no period field", function()
  local acct, e = otpauth.parse(
    "otpauth://hotp/Counter:acct?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=4&algorithm=SHA256&digits=8")
  t.eq(e, nil)
  t.eq(acct, {
    type = "HOTP",
    issuer = "Counter",
    label = "acct",
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
    algorithm = "SHA256",
    digits = 8,
    counter = 4,
  })
end)

t.test("parse trims surrounding whitespace and accepts any scheme case", function()
  local acct, e = otpauth.parse("\n  OTPAUTH://totp/A?secret=JBSWY3DPEHPK3PXP&issuer=A  \n")
  t.eq(e, nil)
  t.eq(acct.issuer, "A")
  t.eq(acct.type, "TOTP")
end)

t.test("duplicate parameters: the last occurrence wins", function()
  local acct, e = otpauth.parse("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&digits=8&digits=6")
  t.eq(e, nil)
  t.eq(acct.digits, 6)
end)

t.test("out-of-type parameters are ignored", function()
  local totp, e = otpauth.parse("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&counter=42")
  t.eq(e, nil)
  t.eq(totp.counter, nil)
  t.eq(totp.period, 30)
  local hotp, e2 = otpauth.parse("otpauth://hotp/A?secret=JBSWY3DPEHPK3PXP&counter=1&period=15")
  t.eq(e2, nil)
  t.eq(hotp.period, nil)
  t.eq(hotp.counter, 1)
end)

t.test("a URI without a label or issuer is rejected as missing_label", function()
  t.eq(code("otpauth://totp/?secret=JBSWY3DPEHPK3PXP"), "missing_label")
  -- An issuer alone is enough to display the account.
  local acct, e = otpauth.parse("otpauth://totp?secret=JBSWY3DPEHPK3PXP&issuer=OnlyIssuer")
  t.eq(e, nil)
  t.eq(acct.issuer, "OnlyIssuer")
  t.eq(acct.label, "")
end)

t.test("structural and validation errors carry stable codes", function()
  t.eq(code("https://example.com"), "invalid_uri")
  t.eq(code("otpauth://xotp/A?secret=JBSWY3DPEHPK3PXP"), "unknown_type")
  t.eq(code("otpauth://totp/A"), "missing_secret")
  t.eq(code("otpauth://totp/A?secret===="), "missing_secret")
  t.eq(code("otpauth://totp/A?secret=JBSWY3DPEHPK3P1"), "invalid_secret") -- '1' not in base32 alphabet
  t.eq(code("otpauth://totp/A?secret=JBSWY3DPEHPK3PXPA"), "invalid_secret") -- impossible length (17)
  t.eq(code("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&algorithm=SHA3"), "unknown_algorithm")
  t.eq(code("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&digits=7"), "invalid_param")
  t.eq(code("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&period=0"), "invalid_param")
  t.eq(code("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&period=abc"), "invalid_param")
  t.eq(code("otpauth://hotp/A?secret=JBSWY3DPEHPK3PXP"), "missing_counter")
  t.eq(code("otpauth://hotp/A?secret=JBSWY3DPEHPK3PXP&counter=-1"), "invalid_param")
  t.eq(code("otpauth://hotp/A?secret=JBSWY3DPEHPK3PXP&counter=3.5"), "invalid_param")
  t.eq(code("otpauth://hotp/A?secret=JBSWY3DPEHPK3PXP&counter=abc"), "invalid_param")
end)

t.test("parse rejects non-string input with invalid_uri", function()
  local acct, e = otpauth.parse(nil)
  t.eq(acct, nil)
  t.eq(e.code, "invalid_uri")
end)

t.test("serialize percent-encodes labels and uppercases secrets", function()
  local uri, e = otpauth.serialize({
    type = "TOTP",
    issuer = "My Bank",
    label = "a b@c",
    secret = "jbswy3dpehpk3pxp",
    algorithm = "SHA1",
    digits = 6,
    period = 30,
  })
  t.eq(e, nil)
  t.eq(uri, "otpauth://totp/My%20Bank:a%20b@c?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&issuer=My%20Bank&period=30")
end)

t.test("serialize omits the issuer parameter when there is none", function()
  local uri, e = otpauth.serialize({
    type = "TOTP",
    label = "plain",
    secret = "JBSWY3DPEHPK3PXP",
    algorithm = "SHA1",
    digits = 6,
    period = 30,
  })
  t.eq(e, nil)
  t.eq(uri, "otpauth://totp/plain?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30")
end)

t.test("serialize is the inverse of parse (round-trip)", function()
  local totp, e = otpauth.parse("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
  t.eq(e, nil)
  local uri, _ = otpauth.serialize(totp)
  t.eq(otpauth.parse(uri), totp)

  local hotp, e2 = otpauth.parse(
    "otpauth://hotp/Counter:acct?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=4&algorithm=SHA256&digits=8")
  t.eq(e2, nil)
  local uri2, _ = otpauth.serialize(hotp)
  t.eq(otpauth.parse(uri2), hotp)
end)

t.test("UTF-8 labels survive a serialize/parse round-trip", function()
  local acct, e = otpauth.parse("otpauth://totp/Example:%C3%89tienne?secret=JBSWY3DPEHPK3PXP&issuer=Example")
  t.eq(e, nil)
  t.eq(acct.label, "Étienne")
  local uri, e2 = otpauth.serialize(acct)
  t.eq(e2, nil)
  t.eq(otpauth.parse(uri), acct)
end)

t.test("an account with only an issuer round-trips through serialize", function()
  local acct, e = otpauth.parse("otpauth://totp?secret=JBSWY3DPEHPK3PXP&issuer=OnlyIssuer")
  t.eq(e, nil)
  local uri, e2 = otpauth.serialize(acct)
  t.eq(e2, nil)
  t.eq(otpauth.parse(uri), acct)
end)

t.test("serialize validates and returns typed errors", function()
  local uri, e = otpauth.serialize({ type = "TOTP", secret = "JBSWY3DPEHPK3PXP" })
  t.eq(uri, nil)
  t.eq(e.code, "missing_label")
  local uri2, e2 = otpauth.serialize("not a table")
  t.eq(uri2, nil)
  t.eq(e2.code, "invalid_account")
end)

t.test("normalize coerces raw importer rows", function()
  local acct, e = otpauth.normalize({
    type = "totp",
    issuer = "A",
    label = "",
    secret = "jbsw y3dp ehpk 3pxp",
    digits = "8",
    period = "60",
  })
  t.eq(e, nil)
  t.eq(acct, {
    type = "TOTP",
    issuer = "A",
    label = "",
    secret = "JBSWY3DPEHPK3PXP",
    algorithm = "SHA1",
    digits = 8,
    period = 60,
  })
end)

t.test("normalizeMeta validates index rows without a secret", function()
  local row, e = otpauth.normalizeMeta({
    id = "a1",
    type = "totp",
    issuer = "A",
    label = "alice",
    algorithm = "sha256",
    digits = "8",
    period = "60",
  })
  t.eq(e, nil)
  t.eq(row, {
    type = "TOTP",
    issuer = "A",
    label = "alice",
    algorithm = "SHA256",
    digits = 8,
    period = 60,
  })
  t.eq(row.secret, nil)
  local _, e2 = otpauth.normalizeMeta({ type = "totp", secret = "JBSWY3DPEHPK3PXP", digits = 7 })
  t.eq(e2.code, "invalid_param")
  local _, e3 = otpauth.normalizeMeta({ type = "hotp", label = "x", secret = "JBSWY3DPEHPK3PXP" })
  t.eq(e3.code, "missing_counter")
end)

t.test("isOtpauth dispatches otpauth URIs but not migration URIs", function()
  t.eq(otpauth.isOtpauth("otpauth://totp/A?secret=X"), true)
  t.eq(otpauth.isOtpauth("  \n otpauth://totp/A?secret=X"), true)
  t.eq(otpauth.isOtpauth("otpauth-migration://offsite?data=x"), false)
  t.eq(otpauth.isOtpauth("https://example.com"), false)
  t.eq(otpauth.isOtpauth(nil), false)
end)

t.test("seeds shorter than 16 base32 characters are refused with seed_too_short", function()
  local _, e1 = otpauth.normalize({ type = "totp", label = "x", secret = "JBSWY3DPEHPK3PX" })
  t.eq(e1.code, "seed_too_short")
  local _, e2 = otpauth.normalize({ type = "totp", label = "x", secret = "JBSWY3DPEHPK3PX=" })
  t.eq(e2.code, "seed_too_short")
  local ok, e3 = otpauth.normalize({ type = "totp", label = "x", secret = "JBSWY3DPEHPK3PXP" })
  t.eq(ok ~= nil and e3 == nil, true)
  local ok2, e4 = otpauth.normalize({ type = "totp", label = "x", secret = "jbswy3dpehpk3pxp" })
  t.eq(ok2 ~= nil and e4 == nil, true)
  t.eq(otpauth.validateSeed("JBSWY3DPEHPK3PX").code, "seed_too_short")
  t.eq(otpauth.validateSeed("JBSWY3DPEHPK3PXP"), nil)
end)

return {}
