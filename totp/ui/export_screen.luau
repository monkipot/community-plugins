--!nonstrict

local parts = require("./parts.luau")

local M = {}

function M.render(ctx, env)
  local snapshot = ctx.exportSnapshot
  local ready = snapshot ~= nil and snapshot.id == ctx.exportId and snapshot.file ~= nil
  local children = {}
  table.insert(children, ui.row({ gap = 8, align = "center" }, parts.nodes(
    ui.button({
      glyph = "arrow-left",
      variant = "ghost",
      tooltip = env.tr("panel.back"),
      onClick = env.onBack,
    }),
    parts.title(env.tr("panel.export_title"), { flexGrow = 1 })
  )))
  if env.row ~= nil then
    table.insert(children, parts.caption(parts.displayName(env.row), "on_surface"))
  end
  table.insert(children, parts.banner("error", "alert-circle", env.tr("panel.export_warning"), nil, "export-warning"))
  if ready then
    table.insert(children, ui.image({
      key = "export-qr",
      path = snapshot.file,
      width = 220,
      height = 220,
      fit = "contain",
    }))
    if ctx.exportConfirm == true then
      table.insert(children, parts.caption(env.tr("panel.export_copy_warning")))
      table.insert(children, ui.row({ gap = 8, align = "center" }, parts.nodes(
        ui.button({
          key = "export-copy-confirm",
          text = env.tr("panel.export_copy_confirm"),
          variant = "primary",
          onClick = function()
            ctx.exportConfirm = nil
            env.onCopy()
            env.onRender()
          end,
        }),
        ui.button({
          key = "export-copy-cancel",
          text = env.tr("panel.cancel"),
          variant = "ghost",
          onClick = function()
            ctx.exportConfirm = nil
            env.onRender()
          end,
        })
      )))
    else
      table.insert(children, ui.button({
        key = "export-copy",
        text = env.tr("panel.export_copy"),
        variant = "primary",
        onClick = env.onConfirm,
      }))
    end
  else
    table.insert(children, parts.caption(env.tr("panel.export_waiting")))
  end
  return parts.card(children, { key = "export", gap = 10, align = "center" })
end

return M
