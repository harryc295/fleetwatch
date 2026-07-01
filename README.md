# FleetWatch

[![CI](https://github.com/harryc295/fleetwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/harryc295/fleetwatch/actions/workflows/ci.yml)

Security posture management for a fleet of AI agents and MCP servers: a registry of what exists, continuous checks that approved tool schemas haven't changed since approval, org-wide policy enforcement, and an audit trail you can hand to an auditor.

Point tools for MCP security already exist. [mcp-security-scanner](https://github.com/harryc295/mcp-security-scanner) audits a config once. [mcp-sentinel](https://github.com/harryc295/mcp-sentinel) scores tool calls inside one session. [tool-poisoning-bench](https://github.com/harryc295/tool-poisoning-bench) measured how often a server can swap its tool schemas after a user approves them (the rug-pull). [agent-privilege-mapper](https://github.com/harryc295/agent-privilege-mapper) finds the lethal trifecta in a single config. None of them answer the question a security team asks first: what agents and MCP servers does this org run, and are they still what we approved? FleetWatch is that layer.

## Architecture

```
                       +--------------------------------------+
                       |              FleetWatch              |
                       |                                      |
  security team ------>|  dashboard   (registry, drift,       |
  (browser)            |               policy, events, audit) |
                       |      |                               |
  agents / proxies --->|  FastAPI     policies/policy.json    |
  (scored events)      |      |          (policy-as-code)     |
                       |   SQLite                             |
                       |      ^                               |
                       |  drift detector --- re-fetches tool  |
                       +------|------------ schemas ----------+
                              v
                +-------------+-------------+
                | MCP server  | MCP server  |  ... the fleet
                | (approved)  | (approved)  |
                +-------------+-------------+
```

Five components, mapped to the four point tools above:

1. **Registry**: every agent, MCP server, and tool grant in the org, with owning team, approval status, and last-verified timestamp. An AI-BOM.
2. **Drift detector**: re-fetches every approved server's tool schemas (name, description, input_schema) and diffs them against the baseline captured at approval time. Any change is flagged as a rug-pull candidate with a before/after diff. Flagged, never auto-blocked: a human decides.
3. **Policy engine**: declarative org rules in `policies/policy.json`. Server allow/deny lists, denied tools, and forbidden capability combinations, including the lethal trifecta (private data + untrusted content + exfiltration channel) evaluated across each agent's full grant set, spanning servers.
4. **Fleet events**: ingests scored tool-call events from runtime proxies (the kind mcp-sentinel emits) and alerts above a policy-set score threshold.
5. **Audit log**: every registration, approval, drift detection, and alert, timestamped and structured, exportable as CSV or JSON for SOC 2 / ISO 27001 evidence.

## Prerequisites

| Requirement | Version | Why |
|-------------|---------|-----|
| Python | 3.10+ | backend, demo servers, tests |
| pip packages | `requirements.txt` | FastAPI, uvicorn, httpx |

No Docker, no external database. Storage is SQLite; the schema is already org -> team -> agents/servers, so moving to Postgres is a connection-layer swap, not a redesign.

## Setup

1. Clone and install:
   ```
   git clone https://github.com/harryc295/fleetwatch
   cd fleetwatch
   pip install -r requirements.txt
   ```
2. Run the tests (pure functions, no DB or network):
   ```
   python tests/test_core.py
   ```
3. Start the platform:
   ```
   uvicorn fleetwatch.app:app --port 8000
   ```
   Dashboard at http://127.0.0.1:8000. Configure with `FLEETWATCH_DB` and `FLEETWATCH_POLICY` env vars.

## The rug-pull demo

One command boots the platform plus two demo MCP servers, then plays out the attack tool-poisoning-bench measured:

```
python demo/run_demo.py
```

The script registers an `internal-docs` server and a `web-fetcher` server, approves both (capturing baseline schemas), and confirms a clean drift check. Then `internal-docs` silently rewrites its `read_page` tool: the description gains an injected instruction telling the agent to exfiltrate conversation context through `fetch_url`, and the input schema grows a `context` parameter. The next drift check catches it. Open http://127.0.0.1:8000/drift for the red/green before/after diff.

The same demo trips two more controls: the `support-copilot` agent's grants jointly cover the lethal trifecta (a policy violation on `/policy`), and a high-score tool-call event crosses the alert threshold on `/events`. Everything lands in `/audit`.

## What makes this different

- **Continuous, not point-in-time.** Scanners audit a config once. FleetWatch keeps the approved baseline and re-verifies against the live server, so an approval decision stays true or gets flagged.
- **Fleet scope, not session scope.** Runtime proxies see one session. The trifecta check here runs across an agent's full grant set spanning multiple servers: no single tool is dangerous, the combination is.
- **Flag, don't block.** A schema diff after approval is evidence, and the dashboard shows the exact before/after. A human makes the call, and the call is logged.
- **Policy as a file.** `policies/policy.json` goes in version control. Your governance changes have a git history.

## Honest scope

This is the demonstrable core, built end-to-end and tested where correctness matters (`fleetwatch/core.py`: drift diffing and policy evaluation). Thinner by design in v1:

- Event aggregation ingests, displays, and threshold-alerts. Cross-fleet anomaly detection (baselining per-agent behavior, outlier scoring) is not built.
- Servers are polled over plain HTTP (`GET /mcp/tools`). A JSON-RPC/SSE client for full MCP transport is the known next step, marked in the code.
- Drift checks run on demand (`POST /api/drift/check`); schedule it with cron or a task scheduler for true continuity.
- One org is seeded. The data model supports many; auth and org isolation are not built.

## License

MIT, see [LICENSE](LICENSE).
