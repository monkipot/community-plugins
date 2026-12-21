--!nonstrict

local M = {}

local ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

local REVERSE = {}
for i = 1, #ALPHABET do
  REVERSE[string.sub(ALPHABET, i, i)] = i - 1
end

function M.encode(data: string): string
  local out = {}
  local acc, bits = 0, 0
  for i = 1, #data do
    acc = acc * 256 + string.byte(data, i)
    bits += 8
    while bits >= 5 do
      bits -= 5
      local value = math.floor(acc / 2 ^ bits) % 32
      table.insert(out, string.sub(ALPHABET, value + 1, value + 1))
      acc = acc % 2 ^ bits
    end
  end
  if bits > 0 then
    local value = math.floor(acc * 2 ^ (5 - bits)) % 32
    table.insert(out, string.sub(ALPHABET, value + 1, value + 1))
  end
  return table.concat(out)
end

function M.decode(text: any): string?
  if type(text) ~= "string" then
    return nil
  end
  local clean = string.gsub(text, "%s", "")
  clean = string.gsub(string.gsub(clean, "=", ""), "%l", string.upper)
  local out = {}
  local acc, bits = 0, 0
  for i = 1, #clean do
    local value = REVERSE[string.sub(clean, i, i)]
    if value == nil then
      return nil
    end
    acc = acc * 32 + value
    bits += 5
    if bits >= 8 then
      bits -= 8
      table.insert(out, string.char(math.floor(acc / 2 ^ bits)))
      acc = acc % 2 ^ bits
    end
  end
  return table.concat(out)
end

return M
