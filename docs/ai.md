# AI analysis and MCP

## AI-assisted contextual risk

*Settings > AI*: a list of **profiles**, each an OpenAI-compatible chat API (Ollama, vLLM, LocalAI, OpenAI…): name,
base URL (Ollama: `http://host:11434/v1`), model, optional key (stored encrypted, never returned: an empty key on
save keeps the stored one), timeout, enabled, and a **tier**. **Test** on a profile makes a real round trip
(`POST /ai/test {"profile": "<id>"}`; without a body, the profile serving context validation).

- `simple` tier: a small, cheap model, for **context validation** (contextual risk in the planner/scheduler and the
  "Ask the AI" opinion on a task).
- `complex` tier: a stronger model, for the **Docker upgrade** plan (AI draft of a container migration), and later
  Docker suggestions.

The setting is `{ "profiles": [...], "use": { "context_validation": "<id>", "docker_upgrade": "<id>" } }`. A use-case
without a mapping takes the first enabled profile of its tier, then any enabled profile. A mapping to a profile that
is switched off means no AI for that use; a mapping to a deleted profile falls back as if unmapped. The legacy
single-config setting (`enabled`, `base_url`, `model`, `api_key`) is migrated on read into one profile used for both.

A policy with **AI mode** asks the model for one thing only: the **contextual risk** of a patch batch (how dangerous
it is to leave this machine unpatched), as strict JSON with its reasons. Everything else stays deterministic: the
stability risk, the decision table, waivers, windows, approvals, soak and rollback.

Guardrails:

- the answer must be valid JSON with a known level, or it is ignored;
- the model may **raise** the risk freely but **lower it by one level at most** below the deterministic rules (a small
  model that hallucinates "not exposed" cannot leave an exposed machine unpatched);
- any error, timeout or bad answer falls back to the deterministic engine, and the rationale says so;
- only host attributes (type, environment, criticality, exposure, tags), package names/versions and CVE metadata are
  sent; never hostnames' secrets, keys or logs.

On a task, **Ask the AI** gives a second opinion (advisory; it changes neither the decision nor the task). It is
stored on the task and audited.

### Choosing a model

The feature was tested with a local Ollama model (`qwen2.5:3b`, `temperature 0`, a limited thread count on a shared
CPU, about 30 s per assessment). A 3B model answers in the right format but its reasoning is weak (it contradicted
its input in testing): use a 7B+ model, ideally on a GPU, for real decisions. Ollama has no authentication: keep it
on a management network that only the server can reach.

## MCP server

`POST /api/v1/mcp`, JSON-RPC 2.0 ([Model Context Protocol](https://modelcontextprotocol.io), protocol `2025-06-18`,
streamable HTTP answered with plain JSON). Authenticate with a **personal API token** (*My account > API tokens*,
`Authorization: Bearer cpat_…`). The token acts as its user: the same role, the same permissions, the same audit
trail. Tokens are stored hashed, shown once, expire (1-365 days) and can be revoked.

Tools: `fleet_summary`, `list_hosts`, `get_host`, `list_tasks`, `get_task` (read-only) and `request_patch`, which
always creates a task **awaiting human approval** (`requested_by = mcp:<user>`); an assistant never installs anything
by itself.

Client configuration (Claude Desktop / Claude Code style):

```json
{ "mcpServers": { "croustypatch": { "type": "http", "url": "https://patch.example.org/api/v1/mcp",
  "headers": { "Authorization": "Bearer cpat_…" } } } }
```
