--!nonstrict

local t = require("./support/t")
local aegis = require("../lib/importers/aegis")
local twofas = require("../lib/importers/2fas")
local andotp = require("../lib/importers/andotp")
local bitwarden = require("../lib/importers/bitwarden")
local protonpass = require("../lib/importers/protonpass")

local AEGIS = {
  version = 1,
  header = {},
  db = {
    entries = {
      {
        type = "totp",
        uuid = "u1",
        name = "GitHub:alice",
        issuer = "GitHub",
        algorithm = "SHA1",
        digits = 6,
        period = 30,
        info = { secret = "JBSWY3DPEHPK3PXP", type = "totp", algo = "SHA1", digits = 6, period = 30 },
      },
      {
        type = "hotp",
        uuid = "u2",
        name = "ACME:bob",
        issuer = "ACME",
        counter = 4,
        info = { secret = "GEZDGNBVGY3TQOJQ", type = "hotp", algo = "SHA256", digits = 8, period = nil, counter = 4 },
      },
      { type = "steam", uuid = "u3", name = "steam", info = { secret = "X" } },
    },
  },
}

t.test("aegis reads secrets from info with fallbacks and skips unknown types", function()
  t.eq(aegis.sniff(AEGIS), true)
  t.eq(aegis.sniff({ items = {} }), false)
  local candidates, e = aegis.parse(AEGIS)
  t.eq(e, nil)
  t.eq(#candidates, 2)
  t.eq(candidates[1], {
    issuer = "GitHub",
    label = "GitHub:alice",
    secret = "JBSWY3DPEHPK3PXP",
    type = "TOTP",
    algorithm = "SHA1",
    digits = 6,
    period = 30,
    counter = nil,
  })
  t.eq(candidates[2].type, "HOTP")
  t.eq(candidates[2].digits, 8)
  t.eq(candidates[2].counter, 4)
end)

local TWOFAS = {
  services = {
    {
      name = "perso",
      otp = { account = "alice", issuer = "GitHub", secret = "JBSWY3DPEHPK3PXP", tokenType = "TOTP", algorithm = "SHA1", digits = 6, period = 30 },
    },
    {
      name = "Counter",
      otp = { account = "", issuer = "ACME", secret = "GEZDGNBVGY3TQOJQ", tokenType = "HOTP", algorithm = "SHA1", digits = 6, period = nil, counter = 2 },
    },
  },
}

t.test("2fas reads the otp block with account as label", function()
  t.eq(twofas.sniff(TWOFAS), true)
  local candidates, e = twofas.parse(TWOFAS)
  t.eq(e, nil)
  t.eq(#candidates, 2)
  t.eq(candidates[1].label, "alice")
  t.eq(candidates[1].issuer, "GitHub")
  t.eq(candidates[2].type, "HOTP")
  t.eq(candidates[2].label, "Counter")
  t.eq(candidates[2].counter, 2)
end)

local ANDOTP = {
  { secret = "JBSWY3DPEHPK3PXP", issuer = "GitHub", label = "alice", type = "TOTP", algorithm = "SHA1", digits = 6, period = 30 },
  { secret = "GEZDGNBVGY3TQOJQ", issuer = "ACME", label = "bob", type = "HOTP", algorithm = "SHA1", digits = 6, period = nil, counter = 7 },
}

t.test("andotp reads a top-level array", function()
  t.eq(andotp.sniff(ANDOTP), true)
  t.eq(andotp.sniff({ { name = "x" } }), false)
  local candidates, e = andotp.parse(ANDOTP)
  t.eq(e, nil)
  t.eq(#candidates, 2)
  t.eq(candidates[1].issuer, "GitHub")
  t.eq(candidates[2].counter, 7)
end)

local BITWARDEN = {
  encrypted = false,
  items = {
    { name = "GitHub", login = { username = "alice", totp = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub" } },
    { name = "ACME", login = { username = "bob", totp = "JBSWY3DPEHPK3PXP" } },
    { name = "Zeta", fields = { { name = "totp", value = "GEZDGNBVGY3TQOJQ" } } },
    { name = "no totp", login = { username = "x" } },
  },
}

t.test("bitwarden handles otpauth URIs, bare secrets and totp fields", function()
  t.eq(bitwarden.sniff(BITWARDEN), true)
  local candidates, e = bitwarden.parse(BITWARDEN)
  t.eq(e, nil)
  t.eq(#candidates, 3)
  t.eq(candidates[1], {
    issuer = "GitHub",
    label = "alice",
    secret = "JBSWY3DPEHPK3PXP",
    type = "TOTP",
    algorithm = "SHA1",
    digits = 6,
    period = 30,
    counter = nil,
  })
  t.eq(candidates[2].issuer, "ACME")
  t.eq(candidates[2].label, "bob")
  t.eq(candidates[2].secret, "JBSWY3DPEHPK3PXP")
  t.eq(candidates[3].label, "Zeta")
end)

t.test("bitwarden rejects password-protected exports with a clear error", function()
  local _, e = bitwarden.parse({ encrypted = true, items = {} })
  t.eq(e.code, "encrypted_export")
end)

local PROTONPASS = {
  encrypted = false,
  format = "clear",
  vaults = {
    v1 = {
      name = "Personal",
      items = {
        i1 = { name = "GitHub", username = "alice", totp = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub" },
        i2 = { name = "ACME", username = "bob", totp = "GEZDGNBVGY3TQOJQ" },
        i3 = { name = "no totp", username = "x" },
      },
    },
    v2 = {
      name = "Work",
      items = { i4 = { name = "Zeta", totp = "JBSWY3DPEHPK3PXP" } },
    },
  },
}

t.test("protonpass walks every vault and handles URI and bare secrets", function()
  t.eq(protonpass.sniff(PROTONPASS), true)
  t.eq(protonpass.sniff({ items = {} }), false)
  local candidates, e = protonpass.parse(PROTONPASS)
  t.eq(e, nil)
  t.eq(#candidates, 3)
  local seen = {}
  for _, c in candidates do
    seen[c.issuer] = c
  end
  t.eq(seen.GitHub ~= nil, true)
  t.eq(seen.GitHub.label, "alice")
  t.eq(seen.GitHub.secret, "JBSWY3DPEHPK3PXP")
  t.eq(seen.GitHub.digits, 6)
  t.eq(seen.ACME ~= nil, true)
  t.eq(seen.ACME.label, "bob")
  t.eq(seen.ACME.secret, "GEZDGNBVGY3TQOJQ")
  t.eq(seen.Zeta ~= nil, true)
  t.eq(seen.Zeta.secret, "JBSWY3DPEHPK3PXP")
end)

t.test("protonpass accepts array-shaped item lists", function()
  local candidates, e = protonpass.parse({
    vaults = { v = { items = { { name = "Solo", totp = "JBSWY3DPEHPK3PXP" } } } },
  })
  t.eq(e, nil)
  t.eq(#candidates, 1)
  t.eq(candidates[1].issuer, "Solo")
end)

return {}
