--!nonstrict

local parts = require("./parts.luau")

local M = {}

function M.render(ctx, env)
  local preview = ctx.importPreview
  local children = {}
  table.insert(children, ui.row({ gap = 8, align = "center" }, parts.nodes(
    ui.button({
      glyph = "arrow-left",
      variant = "ghost",
      tooltip = env.tr("panel.back"),
      onClick = env.onBack,
    }),
    parts.title(env.tr("panel.import_title"), { flexGrow = 1 })
  )))
  if preview ~= nil and preview.error ~= nil then
    table.insert(children, parts.banner("error", "alert-circle", env.tr("panel.import_error"), preview.error, "import-error"))
  end
  table.insert(children, ui.input({
    key = `import-draft-{ctx.importSeed}`,
    multiline = true,
    height = 110,
    placeholder = env.tr("panel.import_placeholder"),
    onChange = env.onDraft,
  }))
  local active = preview ~= nil and preview.batch ~= nil and preview.done ~= true and preview.cancelled ~= true
  if active then
    local count = #(preview.accounts or {})
    table.insert(children, parts.caption(env.tr("panel.import_source", { source = preview.source or "" })))
    if preview.partial ~= nil then
      table.insert(children, parts.caption(env.tr("panel.import_partial", {
        i = (preview.partial.batchIndex or 0) + 1,
        n = preview.partial.batchSize or 0,
      }), "on_surface"))
    end
    table.insert(children, parts.caption(env.tr("panel.import_accounts", { n = count }), "on_surface"))
    table.insert(children, parts.caption(env.tr("panel.import_duplicates", { n = #(preview.duplicates or {}) })))
    table.insert(children, parts.caption(env.tr("panel.import_rejected", { n = #(preview.rejected or {}) })))
    for _, account in preview.accounts or {} do
      table.insert(children, parts.caption(parts.displayName(account), "on_surface"))
    end
    for _, duplicate in preview.duplicates or {} do
      table.insert(children, parts.caption(parts.displayName(duplicate), "on_surface_variant"))
    end
    table.insert(children, ui.row({ gap = 8 }, parts.nodes(
      ui.button({
        key = "import-confirm",
        text = env.tr("panel.import_confirm", { n = count }),
        variant = "primary",
        enabled = count > 0,
        onClick = env.onConfirm,
      }),
      ui.button({
        text = env.tr("panel.cancel"),
        variant = "secondary",
        onClick = env.onCancel,
      })
    )))
  else
    table.insert(children, ui.button({
      key = "import-analyze",
      text = env.tr("panel.import_analyze"),
      variant = "primary",
      enabled = (ctx.importDraft or "") ~= "",
      onClick = env.onAnalyze,
    }))
  end
  return parts.card(children, { key = "import", gap = 10, flexGrow = 1 })
end

return M
