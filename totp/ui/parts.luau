--!nonstrict

local M = {}

M.CARD_FILL = "surface_container/0.45"
M.TRACK = "on_surface/0.08"

function M.merge(props, extra)
  if extra then
    for k, v in extra do
      props[k] = v
    end
  end
  return props
end

function M.nodes(...)
  local out = {}
  for i = 1, select("#", ...) do
    local node = select(i, ...)
    if node ~= nil then
      table.insert(out, node)
    end
  end
  return out
end

function M.caption(text: string, color: string?, extra)
  return ui.label(M.merge({ text = text, fontSize = 11, color = color or "on_surface_variant" }, extra))
end

function M.title(text: string, extra)
  return ui.label(M.merge({ text = text, fontSize = 13, fontWeight = "semibold", color = "on_surface" }, extra))
end

function M.card(children, extra)
  return ui.column(M.merge({ gap = 10, padding = 12, radius = 12, fill = M.CARD_FILL }, extra), children)
end

function M.banner(tone: string, glyph: string, titleText: string, body: string?, key: string?)
  local isError = tone == "error"
  local isSuccess = tone == "success"
  return ui.row({
    key = key,
    gap = 8,
    align = "center",
    padding = 10,
    radius = 10,
    fill = if isError then "error_container/0.5" elseif isSuccess then "primary/0.15" else "surface_container/0.45",
  }, M.nodes(
    ui.glyph({
      name = glyph,
      size = 16,
      color = if isError then "error" elseif isSuccess then "primary" else "on_surface_variant",
    }),
    ui.column({ gap = 2, flexGrow = 1 }, M.nodes(
      ui.label({
        text = titleText,
        fontSize = 12,
        fontWeight = "semibold",
        color = if isError then "error" elseif isSuccess then "primary" else "on_surface",
      }),
      if body ~= nil then ui.label({ text = body, fontSize = 11, color = "on_surface_variant" }) else nil
    ))
  ))
end

function M.displayName(row): string
  local issuer = row.issuer or ""
  local label = row.label or ""
  if issuer ~= "" and label ~= "" then
    return `{issuer} · {label}`
  elseif issuer ~= "" then
    return issuer
  end
  return if label ~= "" then label else "?"
end

function M.formatCode(code: string): string
  if #code == 6 then
    return string.sub(code, 1, 3) .. " " .. string.sub(code, 4)
  elseif #code == 8 then
    return string.sub(code, 1, 4) .. " " .. string.sub(code, 5)
  end
  return code
end

return M
