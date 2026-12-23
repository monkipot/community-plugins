--!nonstrict

local t = require("./support/t")
local store = require("../lib/store")

local A1 = string.rep("a", 32)
local A2 = string.rep("b", 32)
local A3 = string.rep("c", 32)
local L1 = string.rep("d", 32)
local E1 = string.rep("e", 32)
local M1 = string.rep("1", 32)
local M2 = string.rep("2", 32)

local function row(fields)
  local r, e = store.makeRow(fields, fields.storage)
  if e then
    error(`fixture row invalid: {e.message}`)
  end
  return r
end

local function alice(fields)
  return row({
    id = A1,
    type = "TOTP",
    issuer = "Example",
    label = "alice",
    algorithm = "SHA1",
    digits = 6,
    period = 30,
  })
end

local function bob(fields)
  return row({
    id = A2,
    type = "TOTP",
    issuer = "Example",
    label = "bob",
    algorithm = "SHA1",
    digits = 6,
    period = 30,
    order = 1,
  })
end

local FIXTURE_TEXT = '{"schema":1,"accounts":[{"id":"' .. A1 .. '","type":"totp","issuer":"Example","label":"alice","algorithm":"sha1","digits":6,"period":30,"storage":"vault"}]}'
local FIXTURE_ENCODED = '{"schema":1,"accounts":[]}'

local function fakeDeps(opts)
  opts = opts or {}
  local d
  d = {
    files = {},
    calls = { writes = {}, removed = {}, argvs = {}, renames = {} },
    dataDir = function()
      if opts.noDataDir then
        return nil
      end
      return "/data"
    end,
    readFile = function(path)
      return d.files[path], nil
    end,
    writeFile = function(path, contents)
      table.insert(d.calls.writes, { path = path, contents = contents })
      d.files[path] = contents
      return opts.writeOk ~= false
    end,
    rename = function(from, to)
      table.insert(d.calls.renames, { from = from, to = to })
      if d.files[from] == nil then
        return false
      end
      d.files[to] = d.files[from]
      d.files[from] = nil
      return true
    end,
    removeFile = function(path)
      table.insert(d.calls.removed, path)
    end,
    runAsync = function(argv, onResult, _timeoutMs)
      table.insert(d.calls.argvs, argv)
      onResult({ exitCode = opts.chmodExit or 0, stdout = "", stderr = "", timedOut = false })
      return true
    end,
    jsonDecode = function(text)
      if text == FIXTURE_TEXT then
        return {
          schema = 1,
          accounts = {
            {
              id = A1,
              type = "totp",
              issuer = "Example",
              label = "alice",
              algorithm = "sha1",
              digits = 6,
              period = 30,
              storage = "vault",
            },
          },
        }, nil
      end
      return nil, "bad json"
    end,
    jsonEncode = function(value)
      if #value.accounts == 0 then
        return FIXTURE_ENCODED, nil
      end
      return nil, "cannot encode"
    end,
  }
  return d
end

t.test("makeRow normalizes crypto fields and keeps metadata, without any secret", function()
  local r, e = store.makeRow({
    id = A1,
    type = "totp",
    issuer = "Example",
    label = "alice",
    algorithm = "sha-256",
    digits = "8",
    period = "60",
    folder = "dev",
    order = 3,
    createdAt = 100,
  }, "keyring")
  t.eq(e, nil)
  t.eq(r, {
    id = A1,
    issuer = "Example",
    label = "alice",
    type = "TOTP",
    algorithm = "SHA256",
    digits = 8,
    period = 60,
    folder = "dev",
    order = 3,
    createdAt = 100,
    storage = "keyring",
  })
end)

t.test("makeRow rejects unknown storage, missing id and invalid accounts", function()
  local _, e1 = store.makeRow({ id = A1, type = "totp", label = "x" }, "paper")
  t.eq(e1.code, "invalid_storage")
  local _, e2 = store.makeRow({ type = "totp", label = "x" }, nil)
  t.eq(e2.code, "missing_id")
  local _, e3 = store.makeRow({ id = A1, type = "totp", label = "x", digits = 7 }, nil)
  t.eq(e3.code, "invalid_param")
  local _, e4 = store.makeRow({ id = A1, type = "hotp", label = "x" }, nil)
  t.eq(e4.code, "missing_counter")
end)

t.test("makeRow rejects ids that are not 32 hexadecimal characters", function()
  local _, e1 = store.makeRow({ id = "../../.bashrc", type = "totp", label = "x" }, nil)
  t.eq(e1.code, "invalid_id")
  local _, e2 = store.makeRow({ id = string.rep("a", 31), type = "totp", label = "x" }, nil)
  t.eq(e2.code, "invalid_id")
  local _, e3 = store.makeRow({ id = string.rep("g", 32), type = "totp", label = "x" }, nil)
  t.eq(e3.code, "invalid_id")
  local r = store.makeRow({ id = string.rep("F", 32), type = "totp", label = "x" }, nil)
  t.eq(r ~= nil, true)
end)

t.test("add appends immutably and rejects duplicate ids and issuer-label pairs", function()
  local index = store.empty()
  local index2, e1 = store.add(index, alice())
  t.eq(e1, nil)
  t.eq(#index2.accounts, 1)
  t.eq(#index.accounts, 0)
  local _, e2 = store.add(index2, alice())
  t.eq(e2.code, "duplicate_id")
  local bobRow = bob()
  local _, e3 = store.add(index2, bobRow)
  t.eq(e3, nil)
  local relabeled = row({ id = A3, type = "TOTP", issuer = "EXAMPLE", label = "ALICE", algorithm = "SHA1", digits = 6, period = 30 })
  local _, e4 = store.add(index2, relabeled)
  t.eq(e4.code, "duplicate_account")
end)

t.test("remove drops one row and reports whether it existed", function()
  local index = store.empty()
  local index2 = store.add(index, alice())
  local index3 = store.add(index2, bob())
  local index4, found = store.remove(index3, A1)
  t.eq(found, true)
  t.eq(#index4.accounts, 1)
  t.eq(index4.accounts[1].id, A2)
  local _, found2 = store.remove(index4, "zz")
  t.eq(found2, false)
end)

t.test("move swaps neighbors and renumbers the manual order", function()
  local index = store.empty()
  local carol = row({ id = A3, type = "TOTP", issuer = "Zeta", label = "c", algorithm = "SHA1", digits = 6, period = 30 })
  local i1 = store.add(index, alice())
  local i2 = store.add(i1, bob())
  local i3 = store.add(i2, carol)
  local moved, found = store.move(i3, A3, -1)
  t.eq(found, true)
  t.eq(moved.accounts[2].id, A3)
  t.eq(moved.accounts[2].order, 2)
  t.eq(moved.accounts[3].id, A2)
  local same, found2 = store.move(moved, A3, -1)
  t.eq(found2, true)
  t.eq(same.accounts[1].id, A3)
  local _, found3 = store.move(i3, "zz", 1)
  t.eq(found3, false)
end)

t.test("move does not mutate the rows of the original index", function()
  local index = store.empty()
  local i1 = store.add(index, alice())
  local i2 = store.add(i1, bob())
  local moved = store.move(i2, A2, -1)
  t.eq(moved.accounts[1].id, A2)
  t.eq(moved.accounts[1].order, 1)
  t.eq(moved.accounts[2].order, 2)
  t.eq(i2.accounts[1].id, A1)
  t.eq(i2.accounts[2].order, 1)
  t.eq(i2.accounts[1].order, nil)
end)

t.test("sortedForDisplay supports issuer, recent and manual modes", function()
  local index = store.empty()
  local late = row({ id = L1, type = "TOTP", issuer = "Zulu", label = "late", algorithm = "SHA1", digits = 6, period = 30, lastUsedAt = 100 })
  local early = row({ id = E1, type = "TOTP", issuer = "Alpha", label = "early", algorithm = "SHA1", digits = 6, period = 30, lastUsedAt = 5 })
  local i1 = store.add(index, late)
  local i2 = store.add(i1, early)
  local byIssuer = store.sortedForDisplay(i2, "issuer")
  t.eq(byIssuer[1].id, E1)
  t.eq(byIssuer[2].id, L1)
  local byRecent = store.sortedForDisplay(i2, "recent")
  t.eq(byRecent[1].id, L1)
  local manualIndex = store.empty()
  local first = row({ id = M1, type = "TOTP", issuer = "Zulu", label = "a", algorithm = "SHA1", digits = 6, period = 30, order = 0 })
  local second = row({ id = M2, type = "TOTP", issuer = "Alpha", label = "b", algorithm = "SHA1", digits = 6, period = 30, order = 1 })
  local m1 = store.add(manualIndex, second)
  local m2 = store.add(m1, first)
  local byManual = store.sortedForDisplay(m2, "manual")
  t.eq(byManual[1].id, M1)
  t.eq(byManual[2].id, M2)
  local fallback = store.sortedForDisplay(i2, nil)
  t.eq(fallback[1].id, E1)
end)

t.test("load returns an empty index when the file is missing", function()
  local deps = fakeDeps()
  local result
  store.load(deps, function(index, e)
    result = { index = index, err = e }
  end)
  t.eq(result.err, nil)
  t.eq(result.index, { schema = 1, accounts = {} })
end)

t.test("load decodes rows through makeRow, drops invalid ones and counts them", function()
  local deps = fakeDeps()
  deps.files["/data/accounts.json"] = FIXTURE_TEXT
  local result
  store.load(deps, function(index, e, dropped)
    result = { index = index, err = e, dropped = dropped }
  end)
  t.eq(result.err, nil)
  t.eq(result.index.schema, 1)
  t.eq(#result.index.accounts, 1)
  t.eq(result.index.accounts[1].algorithm, "SHA1")
  t.eq(result.index.accounts[1].secret, nil)
  t.eq(result.dropped, 0)
end)

t.test("load counts rows it drops", function()
  local deps = fakeDeps()
  deps.jsonDecode = function()
    return {
      schema = 1,
      accounts = {
        { id = A1, type = "totp", issuer = "A", label = "x", algorithm = "sha1", digits = 6, period = 30, storage = "vault" },
        { id = "bad", type = "totp", label = "y", digits = 7, storage = "vault" },
      },
    }, nil
  end
  deps.files["/data/accounts.json"] = FIXTURE_TEXT
  local result
  store.load(deps, function(index, e, dropped)
    result = { index = index, dropped = dropped }
  end)
  t.eq(result.dropped, 1)
  t.eq(#result.index.accounts, 1)
end)

t.test("load drops rows whose id could escape the data dir", function()
  local deps = fakeDeps()
  deps.jsonDecode = function()
    return {
      schema = 1,
      accounts = {
        { id = A1, type = "totp", issuer = "A", label = "x", algorithm = "sha1", digits = 6, period = 30, storage = "vault" },
        { id = "../../.bashrc", type = "totp", issuer = "B", label = "y", algorithm = "sha1", digits = 6, period = 30, storage = "vault" },
      },
    }, nil
  end
  deps.files["/data/accounts.json"] = FIXTURE_TEXT
  local result
  store.load(deps, function(index, e, dropped)
    result = { index = index, dropped = dropped }
  end)
  t.eq(result.dropped, 1)
  t.eq(result.index.accounts[1].id, A1)
end)

t.test("load rejects corrupt JSON, bad structure and future schemas", function()
  local deps = fakeDeps()
  deps.files["/data/accounts.json"] = "not json"
  local result
  store.load(deps, function(index, e)
    result = e
  end)
  t.eq(result.code, "invalid_index")

  local deps2 = fakeDeps()
  deps2.jsonDecode = function()
    return { schema = 1 }, nil
  end
  deps2.files["/data/accounts.json"] = FIXTURE_TEXT
  local result2
  store.load(deps2, function(index, e)
    result2 = e
  end)
  t.eq(result2.code, "invalid_index")

  local deps3 = fakeDeps()
  deps3.jsonDecode = function()
    return { schema = 2, accounts = {} }, nil
  end
  deps3.files["/data/accounts.json"] = FIXTURE_TEXT
  local result3
  store.load(deps3, function(index, e)
    result3 = e
  end)
  t.eq(result3.code, "unsupported_schema")
end)

t.test("save installs the index through a staging file and a rename", function()
  local deps = fakeDeps()
  local result
  store.save(deps, store.empty(), function(e)
    result = e
  end)
  t.eq(result, nil)
  t.eq(deps.files["/data/accounts-new.tmp"], nil)
  t.eq(deps.files["/data/accounts.json"], FIXTURE_ENCODED)
  t.eq(deps.calls.argvs[1], { "chmod", "600", "/data/accounts-new.tmp" })
  t.eq(deps.calls.renames, { { from = "/data/accounts-new.tmp", to = "/data/accounts.json" } })
end)

t.test("save fails closed on encode, write and chmod errors", function()
  local deps = fakeDeps()
  local result
  store.save(deps, { schema = 1, accounts = { alice() } }, function(e)
    result = e
  end)
  t.eq(result.code, "encode_failed")

  local deps2 = fakeDeps({ writeOk = false })
  local result2
  store.save(deps2, store.empty(), function(e)
    result2 = e
  end)
  t.eq(result2.code, "write_failed")
  t.eq(deps2.files["/data/accounts.json"], nil)
  t.eq(#deps2.calls.renames, 0)

  local deps3 = fakeDeps({ chmodExit = 1 })
  deps3.files["/data/accounts.json"] = "PREVIOUS"
  local result3
  store.save(deps3, store.empty(), function(e)
    result3 = e
  end)
  t.eq(result3.code, "write_failed")
  t.eq(deps3.files["/data/accounts.json"], "PREVIOUS")
  t.eq(#deps3.calls.renames, 0)
end)

return {}
