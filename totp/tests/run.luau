--!nonstrict

local t = require("./support/t")

require("./otpauth_spec")
require("./codegen_spec")
require("./base64_spec")
require("./base32_spec")
require("./migration_spec")
require("./importers_spec")
require("./import_spec")
require("./vault_spec")
require("./keyring_spec")
require("./store_spec")
require("./service_spec")
require("./panel_spec")
require("./widget_spec")
require("./launcher_spec")
require("./shortcut_spec")

local failed = t.run()
if failed > 0 then
  error(`{failed} test(s) failed`, 0)
end
