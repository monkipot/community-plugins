--!nonstrict

local import = require("./import.luau")

local M = {}

local TIMEOUT_MS = 2000

function M.new(deps)
  local self = {}
  local state = nil
  local running = false

  function self.stage(file)
    if not deps.unlocked() then
      deps.log("totp: import ignored while locked")
      return
    end
    if type(file) ~= "string" then
      return
    end
    local dir = deps.dataDir()
    if type(dir) ~= "string" or string.sub(file, 1, #dir + 1) ~= dir .. "/" then
      deps.log("totp: import file outside the data dir rejected")
      return
    end
    local base = string.match(file, "[^/]+$")
    if base == nil or string.match(base, "^import%-%d+%.tmp$") == nil then
      deps.log("totp: import file name rejected")
      return
    end
    deps.runAsync({ "chmod", "600", file }, function(result)
      local text = deps.readFile(file)
      deps.removeFile(file)
      if result ~= nil and not result.timedOut and result.exitCode == 0 and text ~= nil then
        self.process(text)
      else
        deps.log("totp: import file could not be read")
      end
    end, TIMEOUT_MS)
  end

  function self.process(text)
    local result, dispatchErr = import.dispatch(text, deps.jsonDecode)
    if dispatchErr ~= nil then
      deps.publish({ error = dispatchErr.code })
      return
    end
    local normalized = import.normalize(result.candidates)
    local merged = import.mergeCandidates(normalized.accounts, deps.indexRows())
    local rejected = {}
    for _, item in result.rejected do
      table.insert(rejected, { reason = item.error.code })
    end
    for _, item in normalized.rejected do
      table.insert(rejected, { reason = item.error.code })
    end
    local batch = deps.nowMs()
    local items = {}
    for _, account in merged.fresh do
      table.insert(items, {
        seed = account.secret,
        fields = {
          type = account.type,
          issuer = account.issuer,
          label = account.label,
          algorithm = account.algorithm,
          digits = account.digits,
          period = account.period,
          counter = account.counter,
        },
      })
    end
    state = { batch = batch, items = items }
    deps.publish({
      batch = batch,
      source = result.source,
      accounts = deps.fieldsOf(merged.fresh),
      duplicates = deps.fieldsOf(merged.duplicates),
      rejected = rejected,
      partial = result.partial,
    })
  end

  function self.confirm(batch)
    if state == nil or running or batch ~= state.batch then
      return
    end
    running = true
    local count = #state.items
    if count == 0 then
      self.finalize(state.batch, {})
      return
    end
    deps.runAsync({ "openssl", "rand", "-hex", tostring(16 * count) }, function(result)
      local hex = string.match(result.stdout or "", "(%x+)%s*$")
      if hex == nil or #hex ~= 32 * count then
        running = false
        deps.log("totp: import id generation failed")
        return
      end
      local ids = {}
      for i = 0, count - 1 do
        table.insert(ids, string.sub(hex, i * 32 + 1, i * 32 + 32))
      end
      self.apply(state.items, ids, state.batch)
    end, TIMEOUT_MS)
  end

  function self.apply(items, ids, batch)
    local newIds = {}
    for pos, item in items do
      local id = deps.applyItem(item.fields, item.seed, ids[pos])
      if id ~= nil then
        table.insert(newIds, id)
      end
    end
    self.finalize(batch, newIds)
  end

  function self.finalize(batch, newIds)
    state = nil
    running = false
    deps.finalize(batch, newIds)
  end

  function self.cancel(batch)
    state = nil
    deps.publish({ batch = batch, cancelled = true })
  end

  function self.reset()
    state = nil
    running = false
  end

  return self
end

return M
