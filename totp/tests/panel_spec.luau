--!nonstrict

local t = require("./support/t")
local hostLib = require("./support/host")
local fixtures = require("./support/fixtures")
local loader = require("./support/loader")
local sources = require("../_generated/sources")

local A1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
local A2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

local INDEX_ROWS = {
  fixtures.account({ id = A1 }),
  fixtures.account({ id = A2, issuer = "GitLab", label = "work", algorithm = "SHA256", digits = 8, period = 60 }),
}

local function startPanel(config)
  local host = hostLib.new()
  if config then
    for k, v in config do
      host.config[k] = v
    end
  end
  local runtime = loader.entry(sources, host, "panel.luau").start()
  return host, runtime
end

local function publish(host, key, value)
  value.version = 1
  value.at = host.clock
  host.globals.noctalia.state.set(key, value)
end

t.test("onOpen subscribes to ticks and asks the service for the visible accounts", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  t.eq(host.secondTicks, true)
  t.eq(host.renderCount > 0, true)
  local command = host.state.command
  t.eq(command.action, "generate")
  t.eq(command.ids, {})
end)

t.test("a locked vault renders the PIN screen; typing enables unlock", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = false, mode = "vault", error = nil })
  local inputs = host.findAll(host.panelTree, "input")
  t.eq(#inputs, 1)
  t.eq(inputs[1].props.placeholder, "panel.pin_placeholder")
  t.eq(#inputs, 1)
  t.eq(inputs[1].props.password, true)
  local buttons = host.findAll(host.panelTree, "button")
  local unlockEnabled = false
  for _, button in buttons do
    if button.props.text == "panel.unlock" then
      unlockEnabled = button.props.enabled == true
    end
  end
  t.eq(unlockEnabled, false)
  inputs[1].props.onChange("1234")
  buttons = host.findAll(host.panelTree, "button")
  for _, button in buttons do
    if button.props.text == "panel.unlock" then
      unlockEnabled = button.props.enabled == true
    end
  end
  t.eq(unlockEnabled, true)
  local unlock = nil
  for _, button in buttons do
    if button.props.text == "panel.unlock" then
      unlock = button
    end
  end
  unlock.props.onClick()
  local command = host.state.command
  t.eq(command.action, "unlock")
  t.eq(command.pin, "1234")
end)

t.test("the unlocked list shows rows with masked codes and a slot progress bar", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", error = nil })
  publish(host, "index", { accounts = INDEX_ROWS })
  publish(host, "codes", { codes = { [A1] = "123456", [A2] = "12345678" } })

  t.eq(host.findText(host.panelTree, "GitHub · perso") ~= nil, true)
  t.eq(host.findText(host.panelTree, "GitLab · work") ~= nil, true)
  t.eq(host.findText(host.panelTree, "••• •••") ~= nil, true)
  t.eq(host.findText(host.panelTree, "123 456") == nil, true)
  local progress = host.findAll(host.panelTree, "progress")
  t.eq(#progress, 2)
  t.eq(#host.findAll(host.panelTree, "button") >= 2, true)
end)

t.test("the reveal setting shows grouped codes in plain sight", function()
  local host, runtime = startPanel({ reveal_codes = true })
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", error = nil })
  publish(host, "index", { accounts = INDEX_ROWS })
  publish(host, "codes", { codes = { [A1] = "123456", [A2] = "12345678" } })
  t.eq(host.findText(host.panelTree, "123 456") ~= nil, true)
  t.eq(host.findText(host.panelTree, "1234 5678") ~= nil, true)
  local clicked = nil
  host.walk(host.panelTree, function(node)
    if node.kind == "row" and node.props.key == "row-" .. A1 then
      clicked = node
    end
  end)
  clicked.props.onClick()
  t.eq(#host.osdShown, 1)
  t.eq(host.osdShown[1].value, "123 456")
end)

t.test("clicking a row copies the code, confirms and reports to the service", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", error = nil })
  publish(host, "index", { accounts = INDEX_ROWS })
  publish(host, "codes", { codes = { [A1] = "123456" } })
  local clicked = nil
  host.walk(host.panelTree, function(node)
    if node.kind == "row" and node.props.key == "row-" .. A1 then
      clicked = node
    end
  end)
  t.eq(clicked ~= nil, true)
  clicked.props.onClick()
  t.eq(host.clipboard, "123456")
  t.eq(#host.osdShown, 1)
  t.eq(host.osdShown[1].value, "••• •••")
  local command = host.state.command
  t.eq(command.action, "copied")
  t.eq(command.id, A1)
end)

t.test("search filters rows and requests generation only for matches", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", error = nil })
  publish(host, "index", { accounts = INDEX_ROWS })
  publish(host, "codes", { codes = {} })
  local inputs = host.findAll(host.panelTree, "input")
  t.eq(#inputs, 1)
  inputs[1].props.onChange("github")
  t.eq(host.findText(host.panelTree, "GitLab · work") == nil, true)
  t.eq(host.findText(host.panelTree, "GitHub · perso") ~= nil, true)
  local command = host.state.command
  t.eq(command.action, "generate")
  t.eq(command.ids, { A1 })
end)

t.test("a wrong PIN shows the banner and the error code passes through", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = false, mode = "vault", error = "auth_failed" })
  t.eq(host.findText(host.panelTree, "panel.wrong_pin") ~= nil, true)
  publish(host, "lock", { unlocked = false, mode = "vault", error = "derive_failed" })
  t.eq(host.findText(host.panelTree, "panel.error_generic") ~= nil, true)
  t.eq(host.findText(host.panelTree, "derive_failed") ~= nil, true)
end)

t.test("a missing vault shows a confirmed creation screen and reports unlock on create", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = false, mode = "vault", vaultMissing = true, error = nil })
  local inputs = host.findAll(host.panelTree, "input")
  t.eq(#inputs, 2)
  t.eq(inputs[1].props.placeholder, "panel.create_pin_placeholder")
  t.eq(inputs[2].props.placeholder, "panel.create_confirm_placeholder")
  local function createButton()
    for _, button in host.findAll(host.panelTree, "button") do
      if button.props.text == "panel.create" then
        return button
      end
    end
    return nil
  end
  local button = createButton()
  t.eq(button ~= nil, true)
  t.eq(button.props.enabled, false)
  t.eq(host.findText(host.panelTree, "panel.create_hint") ~= nil, true)
  t.eq(host.findText(host.panelTree, "panel.error_generic") == nil, true)

  inputs[1].props.onChange("9876")
  t.eq(createButton().props.enabled, false)
  host.findAll(host.panelTree, "input")[2].props.onChange("9877")
  t.eq(createButton().props.enabled, false)
  host.findAll(host.panelTree, "input")[2].props.onChange("9876")
  t.eq(createButton().props.enabled, true)
  createButton().props.onClick()
  local command = host.state.command
  t.eq(command.action, "unlock")
  t.eq(command.pin, "9876")
end)

t.test("the creation screen can reveal both PIN fields", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = false, mode = "vault", vaultMissing = true, error = nil })
  t.eq(host.findAll(host.panelTree, "input")[1].props.password, true)
  local function revealButton()
    for _, button in host.findAll(host.panelTree, "button") do
      if button.props.key ~= nil and string.find(button.props.key, "pin-reveal", 1, true) then
        return button
      end
    end
    return nil
  end
  revealButton().props.onClick()
  local revealed = host.findAll(host.panelTree, "input")
  t.eq(revealed[1].props.password, false)
  t.eq(revealed[2].props.password, false)
  revealButton().props.onClick()
  t.eq(host.findAll(host.panelTree, "input")[1].props.password, true)
end)

t.test("a fresh creation announces the unrecoverable PIN until the next lock state", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", created = true })
  publish(host, "index", { accounts = {} })
  t.eq(host.findText(host.panelTree, "panel.vault_created") ~= nil, true)

  publish(host, "lock", { unlocked = true, mode = "vault" })
  t.eq(host.findText(host.panelTree, "panel.vault_created") == nil, true)
end)

t.test("a throttled attempt shows the countdown banner", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = false, mode = "vault", error = "pin_throttled", retryAfter = 8 })
  t.eq(host.findText(host.panelTree, "panel.pin_throttled") ~= nil, true)
  t.eq(host.findText(host.panelTree, '"n":8') ~= nil, true)
end)

t.test("a failed creation keeps the creation screen and shows the error banner", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = false, mode = "vault", vaultMissing = true, error = "derive_failed" })
  t.eq(host.findText(host.panelTree, "panel.error_generic") ~= nil, true)
  t.eq(host.findText(host.panelTree, "derive_failed") ~= nil, true)
  t.eq(host.findText(host.panelTree, "panel.create") ~= nil, true)
  t.eq(host.findText(host.panelTree, "panel.unlock") == nil, true)
end)

t.test("an empty index shows the empty card; filtering everything out shows no match", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "keyring", error = nil })
  publish(host, "index", { accounts = {} })
  t.eq(host.findText(host.panelTree, "panel.empty_title") ~= nil, true)
  t.eq(host.findText(host.panelTree, "panel.empty_body") ~= nil, true)

  publish(host, "index", { accounts = INDEX_ROWS })
  local inputs = host.findAll(host.panelTree, "input")
  inputs[1].props.onChange("zzz")
  t.eq(host.findText(host.panelTree, "panel.no_match") ~= nil, true)
end)

t.test("the keyring mode skips the PIN screen; settings closes the panel", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "keyring", error = nil })
  publish(host, "index", { accounts = INDEX_ROWS })
  t.eq(host.findText(host.panelTree, "panel.pin_placeholder") == nil, true)
  t.eq(host.findText(host.panelTree, "GitHub · perso") ~= nil, true)
  local buttons = host.findAll(host.panelTree, "button")
  local opened = false
  for _, button in buttons do
    if button.props.glyph == "settings" then
      opened = true
      button.props.onClick()
    end
  end
  t.eq(opened, true)
  t.eq(host.panelClosed, true)
  t.eq(host.settingsOpened, true)
end)

t.test("second ticks re-render so countdowns and progress stay honest", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", error = nil })
  publish(host, "index", { accounts = INDEX_ROWS })
  local before = host.renderCount
  runtime.call("update")
  runtime.call("update")
  t.eq(host.renderCount == before + 2, true)
  host.clock += 29_000
  runtime.call("update")
  t.eq(host.findText(host.panelTree, "1s") ~= nil, true)
end)

t.test("onClose unsubscribes from ticks", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  runtime.call("onClose")
  t.eq(host.secondTicks, false)
  local command = host.state.command
  t.eq(command.action, "panel")
  t.eq(command.open, false)
end)

local function findByKey(host, key: string)
  local found = nil
  host.walk(host.panelTree, function(node)
    if node.props.key == key then
      found = node
    end
  end)
  return found
end

t.test("the import button opens the screen and analyze stages the draft in a data-dir file", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", error = nil })
  publish(host, "index", { accounts = INDEX_ROWS })
  local importButton = findByKey(host, "open-import")
  t.eq(importButton ~= nil, true)
  importButton.props.onClick()

  local drafts = {}
  host.walk(host.panelTree, function(node)
    if node.kind == "input" and node.props.multiline == true then
      table.insert(drafts, node)
    end
  end)
  t.eq(#drafts, 1)
  drafts[1].props.onChange("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub")

  local analyze = findByKey(host, "import-analyze")
  t.eq(analyze ~= nil, true)
  t.eq(analyze.props.enabled, true)
  analyze.props.onClick()
  host.drain("umask", { exitCode = 0 })

  local command = host.state.command
  t.eq(command.action, "import")
  t.eq(string.match(command.file, "^/data/import%-%d+%.tmp$") ~= nil, true)
  t.eq(host.files[command.file], "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub")
end)

t.test("the import preview lists accounts and confirm reports the batch", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", error = nil })
  publish(host, "index", { accounts = {} })
  local importButton = findByKey(host, "open-import")
  importButton.props.onClick()

  publish(host, "import_preview", {
    batch = 5,
    source = "otpauth",
    accounts = { { issuer = "GitHub", label = "alice", type = "TOTP", algorithm = "SHA1", digits = 6, period = 30 } },
    duplicates = { { issuer = "ACME", label = "bob", type = "TOTP", algorithm = "SHA1", digits = 6, period = 30 } },
    rejected = { { reason = "invalid_secret" } },
  })
  t.eq(host.findText(host.panelTree, "GitHub · alice") ~= nil, true)
  t.eq(host.findText(host.panelTree, "ACME · bob") ~= nil, true)
  t.eq(host.findText(host.panelTree, "panel.import_rejected") ~= nil, true)

  local confirm = findByKey(host, "import-confirm")
  t.eq(confirm ~= nil, true)
  confirm.props.onClick()
  local command = host.state.command
  t.eq(command.action, "import_confirm")
  t.eq(command.batch, 5)
end)

t.test("the export screen shows the QR once ready and copy reports to the service", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", error = nil })
  publish(host, "index", { accounts = INDEX_ROWS })
  publish(host, "codes", { codes = {} })
  local exportButton = findByKey(host, `export-{A1}`)
  t.eq(exportButton ~= nil, true)
  exportButton.props.onClick()
  local command = host.state.command
  t.eq(command.action, "export")
  t.eq(command.id, A1)
  t.eq(host.findText(host.panelTree, "panel.export_waiting") ~= nil, true)

  publish(host, "export", { id = A1, file = `/data/export-{A1}.png` })
  local images = host.findAll(host.panelTree, "image")
  t.eq(#images, 1)
  t.eq(images[1].props.path, `/data/export-{A1}.png`)
  t.eq(host.findText(host.panelTree, "panel.export_warning") ~= nil, true)

  local copy = findByKey(host, "export-copy")
  t.eq(copy ~= nil, true)
  copy.props.onClick()

  local confirm = findByKey(host, "export-copy-confirm")
  t.eq(confirm ~= nil, true)
  confirm.props.onClick()
  local copyCommand = host.state.command
  t.eq(copyCommand.action, "export_copy")
  t.eq(copyCommand.id, A1)

  publish(host, "export", { cleared = true })
  t.eq(host.findText(host.panelTree, "panel.export_waiting") == nil, true)
  t.eq(host.findText(host.panelTree, "GitHub · perso") ~= nil, true)
end)

t.test("a newer service snapshot shows a reload banner instead of stale data", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  host.globals.noctalia.state.set("index", { version = 2, at = host.clock, accounts = INDEX_ROWS })
  t.eq(host.findText(host.panelTree, "panel.reload_needed") ~= nil, true)
  t.eq(host.findText(host.panelTree, "GitHub · perso") == nil, true)

  publish(host, "index", { accounts = INDEX_ROWS })
  t.eq(host.findText(host.panelTree, "panel.reload_needed") == nil, true)
  t.eq(host.findText(host.panelTree, "GitHub · perso") ~= nil, true)
end)

t.test("a storage mismatch banner shows and unavailable seeds get a caption", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", storageMismatch = true })
  publish(host, "index", { accounts = INDEX_ROWS })
  publish(host, "codes", { codes = {}, errors = { [A2] = "keyring_missing" } })
  t.eq(host.findText(host.panelTree, "panel.storage_mismatch") ~= nil, true)
  t.eq(host.findText(host.panelTree, "panel.seed_missing") ~= nil, true)

  publish(host, "codes", { codes = { [A1] = "123456" }, errors = {} })
  t.eq(host.findText(host.panelTree, "panel.seed_missing") == nil, true)
  t.eq(host.findText(host.panelTree, "panel.storage_mismatch") ~= nil, true)
end)

t.test("copying the export URI requires an explicit confirmation", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", error = nil })
  publish(host, "index", { accounts = INDEX_ROWS })
  publish(host, "codes", { codes = {} })
  local exportButton = findByKey(host, `export-{A1}`)
  exportButton.props.onClick()
  publish(host, "export", { id = A1, file = `/data/export-{A1}.png` })

  local copy = findByKey(host, "export-copy")
  t.eq(copy ~= nil, true)
  copy.props.onClick()
  t.eq(host.findText(host.panelTree, "panel.export_copy_warning") ~= nil, true)
  t.eq(findByKey(host, "export-copy-confirm") ~= nil, true)
  t.eq(host.state.command.action ~= "export_copy", true)

  findByKey(host, "export-copy-confirm").props.onClick()
  local command = host.state.command
  t.eq(command.action, "export_copy")
  t.eq(command.id, A1)
  t.eq(findByKey(host, "export-copy-confirm"), nil)
  t.eq(findByKey(host, "export-copy") ~= nil, true)
end)

t.test("cancelling the export copy keeps the secret off the clipboard", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", error = nil })
  publish(host, "index", { accounts = INDEX_ROWS })
  publish(host, "codes", { codes = {} })
  findByKey(host, `export-{A1}`).props.onClick()
  publish(host, "export", { id = A1, file = `/data/export-{A1}.png` })

  findByKey(host, "export-copy").props.onClick()
  findByKey(host, "export-copy-cancel").props.onClick()
  t.eq(findByKey(host, "export-copy") ~= nil, true)
  t.eq(findByKey(host, "export-copy-cancel"), nil)
  t.eq(host.state.command.action ~= "export_copy", true)
  t.eq(host.clipboard, nil)
end)

t.test("a partial migration preview shows the remaining-batches caption", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", error = nil })
  publish(host, "index", { accounts = {} })
  local importButton = findByKey(host, "open-import")
  importButton.props.onClick()

  publish(host, "import_preview", {
    batch = 9,
    source = "migration",
    accounts = { { issuer = "GitHub", label = "alice", type = "TOTP", algorithm = "SHA1", digits = 6, period = 30 } },
    partial = { batchSize = 3, batchIndex = 0 },
  })
  t.eq(host.findText(host.panelTree, "panel.import_partial") ~= nil, true)
  t.eq(host.findText(host.panelTree, '"i":1') ~= nil, true)
  t.eq(host.findText(host.panelTree, '"n":3') ~= nil, true)

  publish(host, "import_preview", {
    batch = 10,
    source = "otpauth",
    accounts = { { issuer = "GitLab", label = "work", type = "TOTP", algorithm = "SHA1", digits = 6, period = 30 } },
  })
  t.eq(host.findText(host.panelTree, "panel.import_partial") == nil, true)
end)

t.test("an unreadable index shows a blocking banner and disables import", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "keyring", indexError = true })
  publish(host, "index", { accounts = {} })
  t.eq(host.findText(host.panelTree, "panel.index_error") ~= nil, true)
  t.eq(findByKey(host, "open-import").props.enabled, false)

  publish(host, "lock", { unlocked = true, mode = "keyring" })
  t.eq(host.findText(host.panelTree, "panel.index_error") == nil, true)
  t.eq(findByKey(host, "open-import").props.enabled, true)
end)

t.test("a weak creation pin shows a dedicated banner", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = false, mode = "vault", vaultMissing = true, error = "weak_pin" })
  t.eq(host.findText(host.panelTree, "panel.weak_pin") ~= nil, true)
  t.eq(host.findText(host.panelTree, "panel.create") ~= nil, true)
  t.eq(host.findText(host.panelTree, "panel.unlock") == nil, true)
end)

t.test("a short numeric creation pin warns without blocking", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = false, mode = "vault", vaultMissing = true, error = nil })
  local inputs = host.findAll(host.panelTree, "input")
  t.eq(host.findText(host.panelTree, "panel.short_numeric_pin") == nil, true)

  inputs[1].props.onChange("12345678")
  t.eq(host.findText(host.panelTree, "panel.short_numeric_pin") ~= nil, true)

  host.findAll(host.panelTree, "input")[1].props.onChange("abcdefgh")
  t.eq(host.findText(host.panelTree, "panel.short_numeric_pin") == nil, true)

  host.findAll(host.panelTree, "input")[1].props.onChange("123456789012345")
  t.eq(host.findText(host.panelTree, "panel.short_numeric_pin") == nil, true)
end)

t.test("the pin screen offers a confirmed vault reset", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = false, mode = "vault", error = nil })
  local reset = findByKey(host, "pin-reset")
  t.eq(reset ~= nil, true)
  t.eq(findByKey(host, "pin-reset-confirm"), nil)

  reset.props.onClick()
  t.eq(host.findText(host.panelTree, "panel.reset_warning") ~= nil, true)
  t.eq(host.findText(host.panelTree, "panel.reset_confirm") ~= nil, true)

  findByKey(host, "pin-reset-cancel").props.onClick()
  t.eq(findByKey(host, "pin-reset") ~= nil, true)
  t.eq(host.state.command.action ~= "reset_vault", true)

  findByKey(host, "pin-reset").props.onClick()
  findByKey(host, "pin-reset-confirm").props.onClick()
  local command = host.state.command
  t.eq(command.action, "reset_vault")

  publish(host, "lock", { unlocked = false, mode = "vault", vaultMissing = true })
  t.eq(host.findText(host.panelTree, "panel.create") ~= nil, true)
  t.eq(findByKey(host, "pin-reset"), nil)
end)

t.test("the unlocked vault offers a pin change screen", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", error = nil })
  publish(host, "index", { accounts = INDEX_ROWS })
  publish(host, "codes", { codes = {} })
  local change = findByKey(host, "open-change-pin")
  t.eq(change ~= nil, true)
  change.props.onClick()

  local inputs = host.findAll(host.panelTree, "input")
  t.eq(#inputs, 3)
  t.eq(inputs[1].props.placeholder, "panel.current_pin_placeholder")
  t.eq(inputs[2].props.placeholder, "panel.new_pin_placeholder")
  t.eq(inputs[3].props.placeholder, "panel.confirm_pin_placeholder")
  t.eq(findByKey(host, "pin-change-submit").props.enabled, false)

  inputs[1].props.onChange("1234")
  host.findAll(host.panelTree, "input")[2].props.onChange("new-pin-1")
  host.findAll(host.panelTree, "input")[3].props.onChange("new-pin-2")
  t.eq(findByKey(host, "pin-change-submit").props.enabled, false)
  host.findAll(host.panelTree, "input")[3].props.onChange("new-pin-1")
  t.eq(findByKey(host, "pin-change-submit").props.enabled, true)
  findByKey(host, "pin-change-submit").props.onClick()

  local command = host.state.command
  t.eq(command.action, "change_pin")
  t.eq(command.current, "1234")
  t.eq(command.next, "new-pin-1")
end)

t.test("a changed pin closes the screen and announces it", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", error = nil })
  publish(host, "index", { accounts = INDEX_ROWS })
  findByKey(host, "open-change-pin").props.onClick()
  t.eq(findByKey(host, "pin-change-submit") ~= nil, true)

  publish(host, "lock", { unlocked = true, mode = "vault", pinChanged = true })
  t.eq(host.findText(host.panelTree, "panel.pin_changed") ~= nil, true)
  t.eq(findByKey(host, "pin-change-submit"), nil)

  publish(host, "lock", { unlocked = true, mode = "vault" })
  t.eq(host.findText(host.panelTree, "panel.pin_changed") == nil, true)
end)

t.test("a wrong current pin shows on the change screen", function()
  local host, runtime = startPanel()
  runtime.call("onOpen")
  publish(host, "lock", { unlocked = true, mode = "vault", error = nil })
  publish(host, "index", { accounts = INDEX_ROWS })
  findByKey(host, "open-change-pin").props.onClick()
  publish(host, "lock", { unlocked = true, mode = "vault", error = "auth_failed" })
  t.eq(host.findText(host.panelTree, "panel.current_wrong") ~= nil, true)
  t.eq(findByKey(host, "pin-change-submit") ~= nil, true)
end)

return {}
