--!nonstrict

local codegen = require("../lib/codegen.luau")
local parts = require("./parts.luau")

local M = {}

M.URGENT_MS = 5000

function M.render(row, env)
  local code = env.code
  local unavailable = env.error ~= nil
  local display = if unavailable
    then env.tr("panel.seed_missing")
    elseif code ~= nil and env.revealCodes then parts.formatCode(code)
    else "••• •••"
  local periodMs = (row.period or 30) * 1000
  local remaining = codegen.remainingMs(env.now, periodMs)
  local fraction = math.clamp(remaining / periodMs, 0, 1)
  local urgent = remaining <= M.URGENT_MS
  return ui.row({
    key = `row-{row.id}`,
    gap = 10,
    align = "center",
    padding = 10,
    radius = 10,
    fill = if env.highlight then "primary/0.15" else "surface_container/0.45",
    onClick = function()
      env.onCopy(row)
      env.onRender()
    end,
    tooltip = env.tr("panel.copy_hint"),
  }, parts.nodes(
    ui.column({ gap = 2, flexGrow = 1 }, parts.nodes(
      ui.label({ text = parts.displayName(row), fontSize = 12, fontWeight = "semibold", color = "on_surface", maxLines = 1 }),
      ui.label({
        text = display,
        fontSize = if unavailable then 12 else 18,
        fontWeight = "semibold",
        color = if unavailable or urgent then "error" else "primary",
      })
    )),
    ui.column({ gap = 4, align = "end" }, parts.nodes(
      ui.row({ gap = 4, align = "center" }, parts.nodes(
        ui.button({
          key = `export-{row.id}`,
          glyph = "qr-code",
          variant = "ghost",
          controlSize = "sm",
          tooltip = env.tr("panel.export_title"),
          onClick = function()
            env.onExport(row)
          end,
        }),
        ui.label({ text = `{math.ceil(remaining / 1000)}s`, fontSize = 11, color = if urgent then "error" else "on_surface_variant" })
      )),
      ui.progress({
        width = 56,
        height = 4,
        progress = fraction,
        fill = if urgent then "error" else "primary",
        track = parts.TRACK,
        radius = 3,
      })
    ))
  ))
end

return M
