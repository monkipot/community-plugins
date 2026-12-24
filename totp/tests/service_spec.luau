--!nonstrict

local t = require("./support/t")
local hostLib = require("./support/host")
local loader = require("./support/loader")
local sources = require("../_generated/sources")
local fixtures = require("./support/fixtures")

local SEED = "JBSWY3DPEHPK3PXP"
local SALT = string.rep("ab", 16)
local IV = string.rep("cd", 16)
local A1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
local PAYLOAD = '{"' .. A1 .. '":"' .. SEED .. '"}'
local ACCOUNTS_JSON = '{"schema":1,"accounts":[{"id":"' .. A1 .. '","type":"totp","issuer":"Example","label":"alice","algorithm":"sha1","digits":6,"period":30,"storage":"vault"}]}'

local DERIVED_OK = fixtures.hexOf(fixtures.seqBytes(64))
local ARGON2_OK = fixtures.argon2Line(fixtures.seqBytes(64))
local ARGON2_WRONG = fixtures.argon2Line(fixtures.bytes(64, 0xfe))
local KEY2_OK = string.sub(DERIVED_OK, 65, 128)

local function startService(config, files)
  local host = hostLib.new()
  if config then
    for k, v in config do
      host.config[k] = v
    end
  end
  if files then
    for k, v in files do
      host.files[k] = v
    end
  end
  local runtime = loader.entry(sources, host, "service.luau").start()
  return host, runtime
end

local function startUnlocked(host, runtime)
  local vault = runtime.require("lib/vault" .. ".luau")
  host.files["/data/vault.enc"] = vault.buildHeader(SALT, IV, vault.DEFAULT_PARAMS) .. "CIPHERTEXT" .. KEY2_OK
  host.files["/data/accounts.json"] = ACCOUNTS_JSON
  host.command({ action = "unlock", pin = "1234" })
  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("argon2", { exitCode = 0, stdout = ARGON2_OK }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("dgst", function(p)
    return { exitCode = 0, stdout = (host.files[p.argv[6]] or "") .. "\n" }
  end), true)
  t.eq(host.finish("enc -d", { exitCode = 0 }, function(p)
    host.files[p.argv[8]] = PAYLOAD
  end), true)
  t.eq(host.state.lock.unlocked, true)
end

t.test("start publishes an empty index and a locked vault", function()
  local host = startService()
  t.eq(host.state.lock.unlocked, false)
  t.eq(host.state.lock.mode, "vault")
  t.eq(host.state.index.accounts, {})
  t.eq(host.state.codes.codes, {})
end)

t.test("unlock with a wrong PIN publishes auth_failed and stays locked", function()
  local host, runtime = startService()
  local vault = runtime.require("lib/vault" .. ".luau")
  host.files["/data/vault.enc"] = vault.buildHeader(SALT, IV, vault.DEFAULT_PARAMS) .. "CIPHERTEXT" .. KEY2_OK
  host.command({ action = "unlock", pin = "9999" })
  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("argon2", { exitCode = 0, stdout = ARGON2_WRONG }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("dgst", function(p)
    return { exitCode = 0, stdout = (host.files[p.argv[6]] or "") .. "\n" }
  end), true)
  t.eq(host.state.lock.unlocked, false)
  t.eq(host.state.lock.error, "auth_failed")
  local sawDecrypt = false
  for _, process in host.processes do
    if string.find(table.concat(process.argv, " "), "enc -d", 1, true) then
      sawDecrypt = true
    end
  end
  t.eq(sawDecrypt, false)
end)

t.test("a fresh install publishes vault_missing and the first PIN creates the vault", function()
  local host = startService()
  t.eq(host.state.lock.unlocked, false)
  t.eq(host.state.lock.vaultMissing, true)

  host.command({ action = "unlock", pin = "pin-12345678" })
  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("rand", { exitCode = 0, stdout = SALT }), true)
  t.eq(host.finish("rand", { exitCode = 0, stdout = IV }), true)
  t.eq(host.finish("argon2", { exitCode = 0, stdout = ARGON2_OK }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("enc -aes", { exitCode = 0 }, function(p)
    host.files[p.argv[8]] = "CIPHERTEXT"
  end), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("dgst", function(p)
    return { exitCode = 0, stdout = (host.files[p.argv[6]] or "") .. "\n" }
  end), true)
  host.drain("chmod", { exitCode = 0 })

  t.eq(host.state.lock.unlocked, true)
  t.eq(host.state.lock.created, true)
  t.eq(host.state.lock.vaultMissing, false)
  t.eq(host.state.lock.error, nil)
  t.eq(string.sub(host.files["/data/vault.enc"] or "", 1, 6), "NCTOTP")
  t.eq(host.state.index.accounts, {})

  host.command({ action = "add", issuer = "GitHub", label = "perso", type = "totp", seed = SEED })
  t.eq(host.finish("rand", { exitCode = 0, stdout = SALT }), true)
  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("rand", { exitCode = 0, stdout = IV }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("enc -aes", { exitCode = 0 }, function(p)
    host.files[p.argv[8]] = "CIPHERTEXT2"
  end), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("dgst", function(p)
    return { exitCode = 0, stdout = (host.files[p.argv[6]] or "") .. "\n" }
  end), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("argon2", { exitCode = 0, stdout = ARGON2_OK }), false)
  t.eq(#host.state.index.accounts, 1)
  t.eq(host.state.lock.created, true)
end)

t.test("an empty PIN on a missing vault reports missing_pin without spawning processes", function()
  local host = startService()
  host.command({ action = "unlock" })
  t.eq(host.state.lock.unlocked, false)
  t.eq(host.state.lock.error, "missing_pin")
  t.eq(#host.processes, 0)
end)

t.test("a short PIN is refused at vault creation without spawning processes", function()
  local host = startService()
  host.command({ action = "unlock", pin = "1234" })
  t.eq(host.state.lock.unlocked, false)
  t.eq(host.state.lock.error, "weak_pin")
  t.eq(#host.processes, 0)
  t.eq(host.files["/data/vault.enc"], nil)
end)

t.test("repeated PIN failures throttle unlock and a success resets the counter", function()
  local host, runtime = startService(nil, { ["/data/accounts.json"] = ACCOUNTS_JSON })
  local vault = runtime.require("lib/vault" .. ".luau")
  host.files["/data/vault.enc"] = vault.buildHeader(SALT, IV, vault.DEFAULT_PARAMS) .. "CIPHERTEXT" .. KEY2_OK

  local function failOnce(delaySeconds: number)
    host.clock += delaySeconds * 1000
    host.command({ action = "unlock", pin = "9999" })
    host.drain("umask", { exitCode = 0 })
    t.eq(host.finish("argon2", { exitCode = 0, stdout = ARGON2_WRONG }), true)
    host.drain("chmod", { exitCode = 0 })
    t.eq(host.finish("dgst", function(p)
      return { exitCode = 0, stdout = (host.files[p.argv[6]] or "") .. "\n" }
    end), true)
    t.eq(host.state.lock.error, "auth_failed")
  end

  failOnce(0)
  failOnce(3)
  failOnce(5)

  host.command({ action = "unlock", pin = "9999" })
  t.eq(host.state.lock.unlocked, false)
  t.eq(host.state.lock.error, "pin_throttled")
  t.eq(host.state.lock.retryAfter, 8)
  t.eq(#host.processes, 0)

  host.clock += 9_000
  host.command({ action = "unlock", pin = "1234" })
  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("argon2", { exitCode = 0, stdout = ARGON2_OK }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("dgst", function(p)
    return { exitCode = 0, stdout = (host.files[p.argv[6]] or "") .. "\n" }
  end), true)
  t.eq(host.finish("enc -d", { exitCode = 0 }, function(p)
    host.files[p.argv[8]] = PAYLOAD
  end), true)
  t.eq(host.state.lock.unlocked, true)
  t.eq(host.state.lock.error, nil)

  host.command({ action = "lock" })
  failOnce(3)
  host.command({ action = "unlock", pin = "9999" })
  t.eq(host.state.lock.error, "pin_throttled")
  t.eq(host.state.lock.retryAfter, 2)
end)

local function finishSealTail(host, ciphertext)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("enc -aes", { exitCode = 0 }, function(p)
    host.files[p.argv[8]] = ciphertext
  end), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("dgst", function(p)
    return { exitCode = 0, stdout = (host.files[p.argv[6]] or "") .. "\n" }
  end), true)
  host.drain("chmod", { exitCode = 0 })
end

local function finishVaultSave(host, ciphertext)
  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("rand", { exitCode = 0, stdout = IV }), true)
  finishSealTail(host, ciphertext)
end

local function finishUnlockFromBackup(host)
  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("argon2", { exitCode = 0, stdout = ARGON2_OK }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("dgst", function(p)
    return { exitCode = 0, stdout = (host.files[p.argv[6]] or "") .. "\n" }
  end), true)
  t.eq(host.finish("enc -d", { exitCode = 0 }, function(p)
    host.files[p.argv[8]] = PAYLOAD
  end), true)
end

t.test("a vault save requested while another is in flight replays once with fresh state", function()
  local host, runtime = startService(nil, { ["/data/accounts.json"] = ACCOUNTS_JSON })
  startUnlocked(host, runtime)

  host.command({ action = "add", issuer = "A", label = "one", type = "totp", seed = SEED })
  host.command({ action = "add", issuer = "B", label = "two", type = "totp", seed = "GEZDGNBVGY3TQOJQ" })

  t.eq(host.finish("rand", { exitCode = 0, stdout = string.rep("11", 16) }), true)
  host.drain("umask", { exitCode = 0 })
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("rand", { exitCode = 0, stdout = string.rep("22", 16) }), true)
  host.drain("chmod", { exitCode = 0 })
  finishVaultSave(host, "CIPHERTEXT1")

  local pendingEnc = 0
  for _, process in host.processes do
    if string.find(table.concat(process.argv, " "), "enc -aes", 1, true) then
      pendingEnc += 1
    end
  end
  t.eq(pendingEnc, 0)

  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("rand", { exitCode = 0, stdout = IV }), true)
  finishSealTail(host, "CIPHERTEXT2")
  host.drain("umask", { exitCode = 0 })
  host.drain("oathtool", { exitCode = 0, stdout = "123456\n" })

  t.eq(string.find(host.files["/data/vault.enc"] or "", "CIPHERTEXT2", 1, true) ~= nil, true)
  t.eq(host.files["/data/vault.enc.bak"] ~= nil, true)
  t.eq(#host.state.index.accounts, 3)
  t.eq(#host.processes, 0)
end)

t.test("a failed staging write leaves the previous vault intact without renaming", function()
  local host, runtime = startService(nil, { ["/data/accounts.json"] = ACCOUNTS_JSON })
  startUnlocked(host, runtime)
  local before = host.files["/data/vault.enc"]

  host.command({ action = "add", issuer = "GitHub", label = "perso", type = "totp", seed = SEED })
  t.eq(host.finish("rand", { exitCode = 0, stdout = string.rep("11", 16) }), true)
  host.drain("umask", { exitCode = 0 })
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("rand", { exitCode = 0, stdout = IV }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("enc -aes", { exitCode = 0 }, function(p)
    host.files[p.argv[8]] = "CIPHERTEXT1"
  end), true)
  host.drain("chmod", { exitCode = 0 })
  host.writeFailures["/data/vault-new.tmp"] = true
  t.eq(host.finish("dgst", function(p)
    return { exitCode = 0, stdout = (host.files[p.argv[6]] or "") .. "\n" }
  end), true)
  host.drain("oathtool", { exitCode = 0, stdout = "123456\n" })

  t.eq(host.files["/data/vault.enc"], before)
  t.eq(host.files["/data/vault-new.tmp"], nil)
  local vaultRenames = 0
  for _, rename in host.renames do
    if string.find(rename.from, "vault", 1, true) then
      vaultRenames += 1
    end
  end
  t.eq(vaultRenames, 0)
  local sawLog = false
  for _, line in host.logs do
    if string.find(line, "vault save failed", 1, true) then
      sawLog = true
    end
  end
  t.eq(sawLog, true)
end)

t.test("an unreadable vault falls back to the backup generation", function()
  local host, runtime = startService(nil, { ["/data/accounts.json"] = ACCOUNTS_JSON })
  local vault = runtime.require("lib/vault" .. ".luau")
  host.files["/data/vault.enc"] = "GARBAGE"
  host.files["/data/vault.enc.bak"] = vault.buildHeader(SALT, IV, vault.DEFAULT_PARAMS) .. "CIPHERTEXT" .. KEY2_OK

  host.command({ action = "unlock", pin = "1234" })
  finishUnlockFromBackup(host)
  t.eq(host.state.lock.unlocked, true)
  t.eq(host.state.lock.vaultMissing, false)

  local sawRecovered = false
  for _, line in host.logs do
    if string.find(line, "vault.enc.bak", 1, true) then
      sawRecovered = true
    end
  end
  t.eq(sawRecovered, true)
end)

t.test("a vault file lost by a crashed save is recovered from the backup", function()
  local host, runtime = startService(nil, { ["/data/accounts.json"] = ACCOUNTS_JSON })
  local vault = runtime.require("lib/vault" .. ".luau")
  host.files["/data/vault.enc.bak"] = vault.buildHeader(SALT, IV, vault.DEFAULT_PARAMS) .. "CIPHERTEXT" .. KEY2_OK

  host.command({ action = "unlock", pin = "1234" })
  finishUnlockFromBackup(host)
  t.eq(host.state.lock.unlocked, true)
end)

t.test("temp files from a crashed session are swept on start", function()
  local host = startService({ storage_mode = "keyring" }, {
    ["/data/accounts.json"] = ACCOUNTS_JSON,
    ["/data/import-42.tmp"] = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
    ["/data/totp-seed-1.tmp"] = SEED,
    ["/data/vault-pin.tmp"] = "1234",
    ["/data/export-abc.tmp"] = "otpauth://totp/x",
    ["/data/accounts-new.tmp"] = "{}",
  })
  t.eq(host.files["/data/import-42.tmp"], nil)
  t.eq(host.files["/data/totp-seed-1.tmp"], nil)
  t.eq(host.files["/data/vault-pin.tmp"], nil)
  t.eq(host.files["/data/export-abc.tmp"], nil)
  t.eq(host.files["/data/accounts-new.tmp"], nil)
  t.eq(host.files["/data/accounts.json"], ACCOUNTS_JSON)
end)

t.test("closing the panel purges the displayed export", function()
  local host = startService({ storage_mode = "keyring" }, {
    ["/data/accounts.json"] = '{"schema":1,"accounts":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"totp","issuer":"GitHub","label":"alice","algorithm":"sha1","digits":6,"period":30,"storage":"keyring"}]}',
  })

  host.command({ action = "export", id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" })
  t.eq(host.finish("secret-tool lookup", { exitCode = 0, stdout = "JBSWY3DPEHPK3PXP\n" }), true)
  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("qrencode", { exitCode = 0 }, function(process)
    host.files[process.argv[6]] = "PNG"
  end), true)
  t.eq(host.files["/data/export-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.png"], "PNG")

  host.command({ action = "panel", open = false })
  t.eq(host.state.export.cleared, true)
  t.eq(host.files["/data/export-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.png"], nil)
end)

t.test("a failed index load blocks index writes for the session", function()
  local host = startService({ storage_mode = "keyring" }, { ["/data/accounts.json"] = "{broken" })
  local sawLoadFailure = false
  for _, line in host.logs do
    if string.find(line, "index load failed", 1, true) then
      sawLoadFailure = true
    end
  end
  t.eq(sawLoadFailure, true)
  t.eq(host.state.lock.indexError, true)

  host.command({ action = "add", issuer = "GitHub", label = "perso", type = "totp", seed = SEED })
  t.eq(host.finish("rand", { exitCode = 0, stdout = string.rep("11", 16) }), false)
  t.eq(#host.state.index.accounts, 0)
  t.eq(#host.processes, 0)
  t.eq(host.files["/data/accounts.json"], "{broken")
  t.eq(host.files["/data/accounts-new.tmp"], nil)
end)

t.test("unlock with the right PIN unlocks, resolves codes, idle locks, exit purges", function()
  local host, runtime = startService(nil, { ["/data/accounts.json"] = ACCOUNTS_JSON })
  startUnlocked(host, runtime)

  host.command({ action = "generate", ids = { A1 } })
  host.drain("umask", { exitCode = 0 })
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("oathtool", { exitCode = 0, stdout = "123456\n" }), true)
  t.eq(host.state.codes.codes, { [A1] = "123456" })

  t.eq(#host.idleWatches, 1)
  t.eq(host.idleWatches[1].seconds, 300)
  host.idleWatches[1].callback(true)
  t.eq(host.state.lock.unlocked, false)
  t.eq(host.state.codes.codes, {})

  host.files["/data/vault-pin.tmp"] = "leftover"
  runtime.call("onExit", 0, "shutdown")
  t.eq(host.files["/data/vault-pin.tmp"], nil)
end)

t.test("copied schedules an erase that clears only an unchanged clipboard", function()
  local host, runtime = startService({ clipboard_clear_seconds = 10 }, { ["/data/accounts.json"] = ACCOUNTS_JSON })
  startUnlocked(host, runtime)
  host.command({ action = "generate", ids = { A1 } })
  host.drain("umask", { exitCode = 0 })
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("oathtool", { exitCode = 0, stdout = "123456\n" }), true)

  host.command({ action = "copied", id = A1, code = "123456" })
  host.clock += 10_000
  host.clipboard = "something else"
  runtime.call("update")
  t.eq(host.clipboard, "something else")
  host.clipboard = "123456"
  host.command({ action = "copied", id = A1, code = "123456" })
  host.clock += 10_000
  runtime.call("update")
  t.eq(host.clipboard, "")
  t.eq(host.clipboardHistory[1], "")
end)

t.test("keyring mode starts unlocked; add and remove go through secret-tool", function()
  local host = startService({ storage_mode = "keyring" })
  t.eq(host.state.lock.unlocked, true)

  host.command({ action = "add", issuer = "GitHub", label = "perso", type = "totp", seed = SEED })
  t.eq(host.finish("rand", { exitCode = 0, stdout = string.rep("ab", 16) }), true)
  host.drain("umask", { exitCode = 0 })
  host.drain("chmod", { exitCode = 0 })
  local sawStoreScript = false
  for _, process in host.processes do
    if string.find(table.concat(process.argv, " "), "secret-tool store", 1, true) then
      sawStoreScript = true
      t.eq(string.find(table.concat(process.argv, " "), SEED, 1, true), nil)
    end
  end
  t.eq(sawStoreScript, true)
  t.eq(host.files["/data/keyring-seed-abababababababababababababababab.tmp"], SEED)
  t.eq(host.finish("secret-tool store", { exitCode = 0 }), true)
  host.drain("chmod", { exitCode = 0 })

  local idx = host.state.index
  t.eq(#idx.accounts, 1)
  t.eq(idx.accounts[1].issuer, "GitHub")
  local id = idx.accounts[1].id
  t.eq(#id, 32)

  host.command({ action = "remove", id = id })
  t.eq(host.finish("secret-tool clear", { exitCode = 0 }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(#host.state.index.accounts, 0)
end)

t.test("add in vault mode writes the seed into a re-encrypted vault", function()
  local host, runtime = startService(nil, { ["/data/accounts.json"] = ACCOUNTS_JSON })
  startUnlocked(host, runtime)

  host.command({ action = "add", issuer = "GitHub", label = "perso", type = "totp", seed = SEED })
  t.eq(host.finish("rand", { exitCode = 0, stdout = string.rep("cd", 16) }), true)
  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("rand", { exitCode = 0, stdout = IV }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("enc -aes", { exitCode = 0 }, function(p)
    host.files[p.argv[8]] = "CIPHERTEXT2"
  end), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("dgst", function(p)
    return { exitCode = 0, stdout = (host.files[p.argv[6]] or "") .. "\n" }
  end), true)
  host.drain("chmod", { exitCode = 0 })

  local blob = host.files["/data/vault.enc"]
  t.eq(string.sub(blob or "", 1, 6), "NCTOTP")
  local idx = host.state.index
  t.eq(#idx.accounts, 2)
  t.eq(idx.accounts[2].issuer, "GitHub")
end)

t.test("import stages from a data-dir file, previews without secrets, applies on confirm", function()
  local host = startService({ storage_mode = "keyring" })
  host.files["/data/import-1.tmp"] = table.concat({
    "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
    "otpauth://totp/Bad?secret=!!",
  }, "\n")

  host.command({ action = "import", file = "/data/import-1.tmp" })
  host.drain("chmod", { exitCode = 0 })
  local preview = host.state.import_preview
  t.eq(preview ~= nil and preview.batch ~= nil, true)
  t.eq(#preview.accounts, 1)
  t.eq(preview.accounts[1].issuer, "GitHub")
  t.eq(preview.accounts[1].secret, nil)
  t.eq(#preview.rejected, 1)
  t.eq(preview.rejected[1].reason, "invalid_secret")
  t.eq(host.files["/data/import-1.tmp"], nil)

  host.command({ action = "import_confirm", batch = preview.batch })
  host.drain("rand", { exitCode = 0, stdout = string.rep("ef", 16) })
  host.drain("umask", { exitCode = 0 })
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("secret-tool store", { exitCode = 0 }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(#host.state.index.accounts, 1)
  t.eq(host.state.import_preview.done, true)
  t.eq(host.state.index.accounts[1].secret, nil)
end)

t.test("import rejects files outside the data dir and previews duplicates", function()
  local host = startService({ storage_mode = "keyring" }, {
    ["/data/accounts.json"] = '{"schema":1,"accounts":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"totp","issuer":"GitHub","label":"alice","algorithm":"sha1","digits":6,"period":30,"storage":"keyring"}]}',
  })
  host.command({ action = "import", file = "/etc/shadow" })
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.state.import_preview, nil)

  host.files["/data/import-2.tmp"] = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
  host.command({ action = "import", file = "/data/import-2.tmp" })
  host.drain("chmod", { exitCode = 0 })
  local preview = host.state.import_preview
  t.eq(#preview.accounts, 0)
  t.eq(#preview.duplicates, 1)
  t.eq(preview.duplicates[1].issuer, "GitHub")

  host.command({ action = "import_cancel", batch = preview.batch })
  t.eq(host.state.import_preview.cancelled, true)
  t.eq(#host.state.index.accounts, 1)
end)

t.test("export renders a QR from a staged file without the seed in argv or state", function()
  local host, runtime = startService({ storage_mode = "keyring" }, {
    ["/data/accounts.json"] = '{"schema":1,"accounts":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"totp","issuer":"GitHub","label":"alice","algorithm":"sha1","digits":6,"period":30,"storage":"keyring"}]}',
  })

  host.command({ action = "export", id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" })
  t.eq(host.finish("secret-tool lookup", { exitCode = 0, stdout = "JBSWY3DPEHPK3PXP\n" }), true)
  host.drain("umask", { exitCode = 0 })
  local sawSeedInArgv = false
  for _, process in host.processes do
    if string.find(table.concat(process.argv, " "), "JBSWY3DPEHPK3PXP", 1, true) then
      sawSeedInArgv = true
    end
  end
  t.eq(sawSeedInArgv, false)
  t.eq(host.finish("qrencode", { exitCode = 0 }, function(process)
    host.files[process.argv[6]] = "PNG"
  end), true)
  t.eq(host.files["/data/export-data-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.tmp"], nil)
  local snapshot = host.state.export
  t.eq(snapshot.id, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
  t.eq(snapshot.file, "/data/export-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.png")
  t.eq(host.state.export.file, "/data/export-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.png")

  host.command({ action = "export_copy", id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" })
  t.eq(string.sub(host.clipboard or "", 1, 8), "otpauth:")
  t.eq(string.find(host.clipboard or "", "JBSWY3DPEHPK3PXP", 1, true) ~= nil, true)

  host.clock += 30_000
  runtime.call("update")
  t.eq(host.clipboard, "")

  host.command({ action = "export_close" })
  t.eq(host.state.export.cleared, true)
  t.eq(host.files["/data/export-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.png"], nil)
end)

t.test("a second export removes the previous PNG and lock clears everything", function()
  local host = startService({ storage_mode = "keyring" }, {
    ["/data/accounts.json"] = '{"schema":1,"accounts":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"totp","issuer":"GitHub","label":"alice","algorithm":"sha1","digits":6,"period":30,"storage":"keyring"},{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","type":"totp","issuer":"ACME","label":"bob","algorithm":"sha1","digits":6,"period":30,"storage":"keyring"}]}',
  })

  host.command({ action = "export", id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" })
  t.eq(host.finish("secret-tool lookup", { exitCode = 0, stdout = "JBSWY3DPEHPK3PXP\n" }), true)
  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("qrencode", { exitCode = 0 }, function(process)
    host.files[process.argv[6]] = "PNG"
  end), true)
  t.eq(host.files["/data/export-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.png"], "PNG")

  host.command({ action = "export", id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" })
  t.eq(host.finish("secret-tool lookup", { exitCode = 0, stdout = "GEZDGNBVGY3TQOJQ\n" }), true)
  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("qrencode", { exitCode = 0 }, function(process)
    host.files[process.argv[6]] = "PNG"
  end), true)
  t.eq(host.files["/data/export-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.png"], nil)
  t.eq(host.files["/data/export-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.png"], "PNG")
  t.eq(host.state.export.id, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

  host.idleWatches[1].callback(true)
  t.eq(host.state.export.cleared, true)
  t.eq(host.files["/data/export-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.png"], nil)
end)

t.test("lock wipes a pending clipboard job unless the clipboard changed", function()
  local host = startService({ storage_mode = "keyring" }, {
    ["/data/accounts.json"] = '{"schema":1,"accounts":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"totp","issuer":"GitHub","label":"alice","algorithm":"sha1","digits":6,"period":30,"storage":"keyring"}]}',
  })
  local function generateCode()
    host.command({ action = "generate", ids = { "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" } })
    if host.finish("secret-tool lookup", { exitCode = 0, stdout = "JBSWY3DPEHPK3PXP\n" }) then
      host.drain("umask", { exitCode = 0 })
      host.drain("chmod", { exitCode = 0 })
    end
    host.drain("umask", { exitCode = 0 })
    host.drain("chmod", { exitCode = 0 })
    t.eq(host.finish("oathtool", { exitCode = 0, stdout = "123456\n" }), true)
  end

  generateCode()
  host.clipboard = "123456"
  host.command({ action = "copied", id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", code = "123456" })
  host.command({ action = "lock" })
  t.eq(host.clipboard, "")

  generateCode()
  host.clipboard = "123456"
  host.command({ action = "copied", id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", code = "123456" })
  host.clipboard = "something else"
  host.command({ action = "lock" })
  t.eq(host.clipboard, "something else")
end)

t.test("onIpc never lets a payload override the action", function()
  local host, runtime = startService({ storage_mode = "keyring" })
  runtime.call("onIpc", "lock", '{"action":"generate"}')
  t.eq(host.state.lock.unlocked, false)
  runtime.call("onIpc", "generate", '{"action":"lock"}')
  t.eq(host.state.lock.unlocked, false)
end)

t.test("onIpc refuses everything outside the safe allowlist", function()
  local host, runtime = startService()
  runtime.call("onIpc", "unlock", '{"pin":"0000"}')
  runtime.call("onIpc", "add", '{"issuer":"Evil","label":"x","seed":"' .. SEED .. '"}')
  runtime.call("onIpc", "import", '{"file":"/data/import-1.tmp"}')
  runtime.call("onIpc", "import_confirm", '{"batch":1}')
  runtime.call("onIpc", "reset_vault", "{}")

  t.eq(#host.processes, 0)
  t.eq(host.files["/data/vault.enc"], nil)
  t.eq(#host.state.index.accounts, 0)
  local refused = 0
  for _, line in host.logs do
    if string.find(line, "IPC action refused", 1, true) then
      refused += 1
    end
  end
  t.eq(refused, 5)

  runtime.call("onIpc", "panel", '{"open":true}')
  t.eq(host.state.lock ~= nil, true)
  runtime.call("onIpc", "lock", "{}")
  t.eq(host.state.lock.unlocked, false)
end)

t.test("onIpc generate only reaches ids present in the index", function()
  local host, runtime = startService({ storage_mode = "keyring" }, {
    ["/data/accounts.json"] = '{"schema":1,"accounts":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"totp","issuer":"GitHub","label":"alice","algorithm":"sha1","digits":6,"period":30,"storage":"keyring"}]}',
  })
  local parts = {}
  for i = 1, 200 do
    table.insert(parts, `"{string.format("%032d", i)}"`)
  end
  table.insert(parts, '"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"')
  runtime.call("onIpc", "generate", '{"ids":[' .. table.concat(parts, ",") .. "]}")

  local sawIndex = false
  local foreign = 0
  for _, process in host.processes do
    local hay = table.concat(process.argv, " ")
    if string.find(hay, "secret-tool lookup", 1, true) then
      if string.find(hay, "aaaaaaaa", 1, true) then
        sawIndex = true
      else
        foreign += 1
      end
    end
  end
  t.eq(sawIndex, true)
  t.eq(foreign, 0)
end)

t.test("a double import_confirm applies the batch only once", function()
  local host = startService({ storage_mode = "keyring" })
  host.files["/data/import-1.tmp"] = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
  host.command({ action = "import", file = "/data/import-1.tmp" })
  host.drain("chmod", { exitCode = 0 })
  local preview = host.state.import_preview

  host.command({ action = "import_confirm", batch = preview.batch })
  host.command({ action = "import_confirm", batch = preview.batch })
  host.drain("rand", { exitCode = 0, stdout = string.rep("ef", 16) })
  host.drain("umask", { exitCode = 0 })
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("secret-tool store", { exitCode = 0 }), true)
  host.drain("chmod", { exitCode = 0 })

  t.eq(#host.state.index.accounts, 1)
  t.eq(host.state.import_preview.done, true)
end)

t.test("a multi-account import draws all ids in a single openssl call", function()
  local host = startService({ storage_mode = "keyring" })
  host.files["/data/import-3.tmp"] = table.concat({
    "otpauth://totp/One:one?secret=JBSWY3DPEHPK3PXP&issuer=One",
    "otpauth://totp/Two:two?secret=GEZDGNBVGY3TQOJQ&issuer=Two",
  }, "\n")
  host.command({ action = "import", file = "/data/import-3.tmp" })
  host.drain("chmod", { exitCode = 0 })
  local preview = host.state.import_preview
  t.eq(#preview.accounts, 2)

  host.command({ action = "import_confirm", batch = preview.batch })
  local randCalls = 0
  while host.finish("rand", { exitCode = 0, stdout = string.rep("ab", 16) .. string.rep("cd", 16) }) do
    randCalls += 1
  end
  t.eq(randCalls, 1)
  host.drain("umask", { exitCode = 0 })
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("secret-tool store", { exitCode = 0 }), true)
  t.eq(host.finish("secret-tool store", { exitCode = 0 }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(#host.state.index.accounts, 2)
  t.eq(host.state.import_preview.done, true)
end)

t.test("a keyring row keeps generating while the vault mode is selected", function()
  local host, runtime = startService(nil, {
    ["/data/accounts.json"] = '{"schema":1,"accounts":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"totp","issuer":"GitHub","label":"alice","algorithm":"sha1","digits":6,"period":30,"storage":"keyring"}]}',
  })
  local vault = runtime.require("lib/vault" .. ".luau")
  host.files["/data/vault.enc"] = vault.buildHeader(SALT, IV, vault.DEFAULT_PARAMS) .. "CIPHERTEXT" .. KEY2_OK

  host.command({ action = "unlock", pin = "1234" })
  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("argon2", { exitCode = 0, stdout = ARGON2_OK }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("dgst", function(p)
    return { exitCode = 0, stdout = (host.files[p.argv[6]] or "") .. "\n" }
  end), true)
  t.eq(host.finish("enc -d", { exitCode = 0 }, function(p)
    host.files[p.argv[8]] = "{}"
  end), true)
  t.eq(host.state.lock.unlocked, true)
  t.eq(host.state.lock.storageMismatch, true)

  host.command({ action = "generate", ids = { "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" } })
  t.eq(host.finish("secret-tool lookup", { exitCode = 0, stdout = SEED .. "\n" }), true)
  host.drain("umask", { exitCode = 0 })
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("oathtool", { exitCode = 0, stdout = "123456\n" }), true)
  t.eq(host.state.codes.codes["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"], "123456")
  t.eq(host.state.codes.errors["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"], nil)
end)

t.test("a vault row in keyring mode reports a typed error instead of silence", function()
  local host = startService({ storage_mode = "keyring" }, { ["/data/accounts.json"] = ACCOUNTS_JSON })
  host.command({ action = "generate", ids = { A1 } })
  local snapshot = host.state.codes
  t.eq(snapshot.codes[A1], nil)
  t.eq(snapshot.errors[A1], "seed_missing")
  t.eq(#host.processes, 0)
end)

t.test("a keyring row whose item is gone reports a typed error", function()
  local host = startService({ storage_mode = "keyring" }, {
    ["/data/accounts.json"] = '{"schema":1,"accounts":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"totp","issuer":"GitHub","label":"alice","algorithm":"sha1","digits":6,"period":30,"storage":"keyring"}]}',
  })
  host.command({ action = "generate", ids = { "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" } })
  t.eq(host.finish("secret-tool lookup", { exitCode = 0, stdout = "\n" }), true)
  local snapshot = host.state.codes
  t.eq(snapshot.codes["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"], nil)
  t.eq(snapshot.errors["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"], "keyring_missing")
end)

t.test("exporting a vault row without its stored seed logs instead of probing the keyring", function()
  local host = startService({ storage_mode = "keyring" }, { ["/data/accounts.json"] = ACCOUNTS_JSON })
  host.command({ action = "export", id = A1 })
  t.eq(#host.processes, 0)
  local sawLog = false
  for _, line in host.logs do
    if string.find(line, "no stored seed", 1, true) then
      sawLog = true
    end
  end
  t.eq(sawLog, true)
end)

t.test("a failed keyring clear is logged", function()
  local host = startService({ storage_mode = "keyring" }, {
    ["/data/accounts.json"] = '{"schema":1,"accounts":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"totp","issuer":"GitHub","label":"alice","algorithm":"sha1","digits":6,"period":30,"storage":"keyring"}]}',
  })
  host.command({ action = "remove", id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" })
  t.eq(host.finish("secret-tool clear", { exitCode = 1 }), true)
  local sawLog = false
  for _, line in host.logs do
    if string.find(line, "keyring clear failed", 1, true) then
      sawLog = true
    end
  end
  t.eq(sawLog, true)
  t.eq(#host.state.index.accounts, 0)
end)

t.test("copying an HOTP code burns the counter and previews the next one", function()
  local host = startService({ storage_mode = "keyring" }, {
    ["/data/accounts.json"] = '{"schema":1,"accounts":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"hotp","issuer":"GitHub","label":"alice","algorithm":"sha1","digits":6,"period":30,"counter":4,"storage":"keyring"}]}',
  })

  host.command({ action = "generate", ids = { "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" } })
  t.eq(host.finish("secret-tool lookup", { exitCode = 0, stdout = SEED .. "\n" }), true)
  host.drain("umask", { exitCode = 0 })
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("oathtool", function(p)
    t.eq(string.find(table.concat(p.argv, " "), "--counter=4", 1, true) ~= nil, true)
    return { exitCode = 0, stdout = "338314\n" }
  end), true)
  t.eq(host.state.codes.codes["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"], "338314")

  host.clipboard = "338314"
  host.command({ action = "copied", id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", code = "338314" })
  host.command({ action = "copied", id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", code = "338314" })
  host.drain("chmod", { exitCode = 0 })
  host.drain("umask", { exitCode = 0 })
  host.drain("chmod", { exitCode = 0 })
  local hotpArgv = nil
  t.eq(host.finish("oathtool", function(p)
    hotpArgv = table.concat(p.argv, " ")
    return { exitCode = 0, stdout = "987654\n" }
  end), true)
  t.eq(string.find(hotpArgv or "", "--counter=5", 1, true) ~= nil, true)
  t.eq(host.state.codes.codes["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"], "987654")

  host.clipboard = "987654"
  host.command({ action = "copied", id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", code = "987654" })
  host.drain("chmod", { exitCode = 0 })
  host.drain("umask", { exitCode = 0 })
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("oathtool", function(p)
    return { exitCode = 0, stdout = "010101\n" }
  end), true)
  t.eq(host.state.codes.codes["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"], "010101")

  local saved = host.files["/data/accounts.json"]
  t.eq(string.find(saved or "", '"counter":6', 1, true) ~= nil, true)
end)

t.test("add refuses an invalid seed before any side effect", function()
  local host = startService({ storage_mode = "keyring" })
  host.command({ action = "add", issuer = "GitHub", label = "perso", type = "totp", seed = "ABC" })
  t.eq(#host.state.index.accounts, 0)
  t.eq(#host.processes, 0)
  local sawLog = false
  for _, line in host.logs do
    if string.find(line, "invalid seed", 1, true) then
      sawLog = true
    end
  end
  t.eq(sawLog, true)
end)

local function migrationVarint(value: number): string
  local out = {}
  repeat
    local byte = value % 128
    value = math.floor(value / 128)
    if value > 0 then
      byte += 128
    end
    table.insert(out, string.char(byte))
  until value == 0
  return table.concat(out)
end

local function migrationBytes(field: number, value: string): string
  return string.char(field * 8 + 2) .. migrationVarint(#value) .. value
end

local function migrationInt(field: number, value: number): string
  return string.char(field * 8) .. migrationVarint(value)
end

local function migrationUri(entries: { string }, batchSize: number, batchIndex: number): string
  local entry = migrationBytes(1, "0123456789ABCDEF")
    .. migrationBytes(2, "alice")
    .. migrationBytes(3, "GitHub")
    .. migrationInt(4, 1)
    .. migrationInt(5, 1)
    .. migrationInt(7, 6)
  local out = {}
  for _ = 1, entries do
    table.insert(out, migrationBytes(1, entry))
  end
  table.insert(out, migrationInt(2, 1))
  table.insert(out, migrationInt(3, batchSize))
  table.insert(out, migrationInt(4, batchIndex))
  table.insert(out, migrationInt(5, 1234567890))
  local data = string.gsub(string.gsub(string.gsub(fixtures.b64padded(table.concat(out)), "%+", "%%2B"), "/", "%%2F"), "=", "%%3D")
  return `otpauth-migration://offline?data={data}`
end

t.test("a multi-batch migration preview warns and still imports on confirm", function()
  local host = startService({ storage_mode = "keyring" })
  host.files["/data/import-4.tmp"] = migrationUri(1, 3, 0)

  host.command({ action = "import", file = "/data/import-4.tmp" })
  host.drain("chmod", { exitCode = 0 })
  local preview = host.state.import_preview
  t.eq(preview ~= nil and preview.batch ~= nil, true)
  t.eq(preview.partial ~= nil, true)
  t.eq(preview.partial.batchSize, 3)
  t.eq(preview.partial.batchIndex, 0)
  t.eq(#preview.accounts, 1)

  host.command({ action = "import_confirm", batch = preview.batch })
  host.drain("rand", { exitCode = 0, stdout = string.rep("ef", 16) })
  host.drain("umask", { exitCode = 0 })
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("secret-tool store", { exitCode = 0 }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.state.import_preview.done, true)
  t.eq(#host.state.index.accounts, 1)
end)

t.test("a corrupted index is announced and blocks every write action", function()
  local host = startService({ storage_mode = "keyring" }, { ["/data/accounts.json"] = "{broken" })
  t.eq(host.state.lock.indexError, true)

  host.command({ action = "add", issuer = "X", label = "y", type = "totp", seed = SEED })
  t.eq(#host.state.index.accounts, 0)
  t.eq(#host.processes, 0)

  host.files["/data/import-5.tmp"] = "otpauth://totp/GitHub:alice?secret=" .. SEED .. "&issuer=GitHub"
  host.command({ action = "import", file = "/data/import-5.tmp" })
  t.eq(host.state.import_preview, nil)
  t.eq(host.files["/data/import-5.tmp"], "otpauth://totp/GitHub:alice?secret=" .. SEED .. "&issuer=GitHub")

  host.command({ action = "remove", id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" })
  host.command({ action = "move", id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", delta = 1 })
  t.eq(#host.state.index.accounts, 0)

  local refusals = 0
  for _, line in host.logs do
    if string.find(line, "the account index is unreadable", 1, true) then
      refusals += 1
    end
  end
  t.eq(refusals, 4)
end)

t.test("reset_vault deletes both vault files and reopens the creation screen", function()
  local host, runtime = startService(nil, { ["/data/accounts.json"] = ACCOUNTS_JSON })
  startUnlocked(host, runtime)
  host.files["/data/vault.enc.bak"] = "OLD-GENERATION"

  runtime.call("onIpc", "reset_vault", "{}")
  t.eq(host.files["/data/vault.enc"] ~= nil, true)
  t.eq(host.state.lock.unlocked, true)

  host.command({ action = "lock" })
  host.command({ action = "reset_vault" })
  t.eq(host.files["/data/vault.enc"], nil)
  t.eq(host.files["/data/vault.enc.bak"], nil)
  t.eq(host.state.lock.unlocked, false)
  t.eq(host.state.lock.vaultMissing, true)
  t.eq(host.state.codes.codes, {})
end)

t.test("change_pin re-keys the vault and keeps the session unlocked", function()
  local host, runtime = startService(nil, { ["/data/accounts.json"] = ACCOUNTS_JSON })
  startUnlocked(host, runtime)

  host.command({ action = "change_pin", current = "1234", next = "new-pin-456" })
  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("argon2", { exitCode = 0, stdout = ARGON2_OK }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("dgst", function(p)
    return { exitCode = 0, stdout = (host.files[p.argv[6]] or "") .. "\n" }
  end), true)
  t.eq(host.finish("enc -d", { exitCode = 0 }, function(p)
    host.files[p.argv[8]] = PAYLOAD
  end), true)

  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("rand", { exitCode = 0, stdout = SALT }), true)
  t.eq(host.finish("rand", { exitCode = 0, stdout = IV }), true)
  t.eq(host.finish("argon2", { exitCode = 0, stdout = ARGON2_OK }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("enc -aes", { exitCode = 0 }, function(p)
    host.files[p.argv[8]] = "REKEYED"
  end), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("dgst", function(p)
    return { exitCode = 0, stdout = (host.files[p.argv[6]] or "") .. "\n" }
  end), true)
  host.drain("chmod", { exitCode = 0 })

  t.eq(host.state.lock.unlocked, true)
  t.eq(host.state.lock.pinChanged, true)
  t.eq(host.state.lock.error, nil)
end)

t.test("a wrong current pin refuses the change without re-keying", function()
  local host, runtime = startService(nil, { ["/data/accounts.json"] = ACCOUNTS_JSON })
  startUnlocked(host, runtime)

  host.command({ action = "change_pin", current = "9999", next = "new-pin-456" })
  host.drain("umask", { exitCode = 0 })
  t.eq(host.finish("argon2", { exitCode = 0, stdout = ARGON2_WRONG }), true)
  host.drain("chmod", { exitCode = 0 })
  t.eq(host.finish("dgst", function(p)
    return { exitCode = 0, stdout = (host.files[p.argv[6]] or "") .. "\n" }
  end), true)
  t.eq(host.state.lock.error, "auth_failed")
  t.eq(host.state.lock.pinChanged, nil)
end)

t.test("change_pin is refused while a vault save is in flight", function()
  local host, runtime = startService(nil, { ["/data/accounts.json"] = ACCOUNTS_JSON })
  startUnlocked(host, runtime)

  host.command({ action = "add", issuer = "A", label = "b", type = "totp", seed = SEED })
  t.eq(host.finish("rand", { exitCode = 0, stdout = string.rep("11", 16) }), true)
  host.drain("umask", { exitCode = 0 })

  host.command({ action = "change_pin", current = "1234", next = "new-pin-456" })
  local sawBusy = false
  for _, line in host.logs do
    if string.find(line, "vault save is in flight", 1, true) then
      sawBusy = true
    end
  end
  t.eq(sawBusy, true)
  t.eq(host.state.lock.error, "vault_busy")
end)

return {}
