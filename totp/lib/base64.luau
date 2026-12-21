--!nonstrict

local M = {}

local ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

local REVERSE = {}
for i = 1, #ALPHABET do
  REVERSE[string.sub(ALPHABET, i, i)] = i - 1
end

function M.decode(text: any): string?
  if type(text) ~= "string" then
    return nil
  end
  local clean = string.gsub(text, "%s", "")
  clean = string.gsub(clean, "=", "")
  local out = {}
  local acc = 0
  local bits = 0
  for i = 1, #clean do
    local value = REVERSE[string.sub(clean, i, i)]
    if value == nil then
      return nil
    end
    acc = acc * 64 + value
    bits += 6
    if bits >= 8 then
      bits -= 8
      table.insert(out, string.char(math.floor(acc / 2 ^ bits)))
      acc = acc % 2 ^ bits
    end
  end
  return table.concat(out)
end

return M
