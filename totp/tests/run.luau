--!nonstrict

local t = require("./support/t")

require("./otpauth_spec")
require("./codegen_spec")
require("./base64_spec")
require("./vault_spec")
require("./keyring_spec")
require("./store_spec")
require("./service_spec")
require("./panel_spec")

local failed = t.run()
if failed > 0 then
  error(`{failed} test(s) failed`, 0)
end
