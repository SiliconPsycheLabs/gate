// OpenClaw entry point of the gate plugin. The logic is in gate.js; this file only wires the two hooks.
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";
import { createGate, resolveConfig } from "./gate.js";

export default definePluginEntry({
  id: "splabs-gate",
  name: "Silicon Psyche Labs gate",
  description: "Sends every tool call to a deterministic gate before it runs: it passes, or it is blocked with the rule's fixed reason.",
  register(api) {
    const cfg = resolveConfig(api.pluginConfig, process.env);
    const gate = createGate(cfg, { logger: api.logger });
    api.on("before_tool_call", (event, ctx) => gate.before(event, ctx));
    api.on("after_tool_call", (event, ctx) => gate.after(event, ctx));
    api.logger?.info?.(cfg.local
      ? `splabs-gate: local, decided on this machine with the tables in ${cfg.gateHome} (${cfg.python})`
      : `splabs-gate: ${cfg.mode} mode, table ${cfg.table || "(none)"}, ${cfg.url}`);
  },
});
