# plum

Dynamic validation of static analysis (SAST) findings against live targets.

Plum takes findings from the [neon](https://gitlab.cee.redhat.com/psse-research/neon-dast) SAST scanner and confirms, refutes, or marks each one as inconclusive by probing the running application. It is a [Claude Code plugin](https://docs.anthropic.com/en/docs/claude-code/plugins) that orchestrates multiple AI agents to execute targeted security tests against a live target.

> **plum** /plʌm/ — smooth and fast. In English slang, a *plum* is an excellent, highly desirable discovery.
> *"The tester found a plum — an unauthenticated admin endpoint that bypassed every access control in the application."*

## How it works

```
neon SAST findings ──> plum ──> confirmed vulnerabilities + DAST report
                         │
                         ├── coordinator agent   (orchestration, dispatch)
                         ├── tester agents       (per-finding dynamic validation)
                         ├── validator agent     (quality gate — checks verdicts match evidence)
                         └── reporter agent      (final report + SARIF generation)
```

1. The **coordinator** runs a preflight check (health + auth verification for all credential roles), loads neon findings, checks for previously completed validations, and dispatches a **tester** for each finding (sorted by severity, Critical first). Findings below the confidence threshold (`--min-confidence`) are retested automatically.
2. Each **tester** follows a 4-phase protocol — baseline, probe, confirm, cleanup — crafting HTTP requests based on the finding's hypothesis seeds and exploit hints.
3. The **validator** reviews each tester's output to verify verdicts are supported by dynamic HTTP evidence (not just source code analysis). Findings that fail validation are retested.
4. The **reporter** assembles all results into a human-readable report with reproducible curl commands, plus machine-readable SARIF output.

## Requirements

- Python 3.10+
- [Claude Code CLI](https://docs.anthropic.com/en/docs/claude-code)

## Quick start

```bash
# One-time setup: register the MCP server
claude mcp add plum -s local \
  -- /path/to/plum/env/bin/python /path/to/plum/mcp_server.py

# Run
./run_pipeline.sh \
  --neon-results ./neon-output/abc123 \
  --target-url http://127.0.0.1:5000 \
  --source-repo ./target-app \
  --output ./dast-output
```

## CLI reference

### Required

| Flag | Description |
|------|-------------|
| `--neon-results <path>` | Path to neon output directory (`findings.sarif`, `audit-plan.json`, etc.) |
| `--target-url <url>` | Base URL of the live target |
| `--source-repo <path>` | Path to target source code repository |
| `--output <path>` | Output directory for validation results |

### Credentials

Plum supports three credential roles for cross-user and privilege escalation testing.

| Flag | Role | Purpose |
|------|------|---------|
| `--creds-attacker <creds>` | Low-privilege attacker | Default role for all authenticated requests |
| `--creds-user <creds>` | Normal user (victim) | The "other user" in IDOR and cross-user attacks |
| `--creds-admin <creds>` | Admin | Baseline for privilege escalation testing |

Credential formats: `username:password`, `token:XXX`, `cookie:name=value`, `header:Name=Value`

| Flag | Description |
|------|-------------|
| `--auth-type <type>` | How `username:password` credentials are used (default: `auto`) |

Auth types:
- **`auto`** (default) — tries OIDC (if `PLUM_OIDC_ISSUER` set), then OAuth2 CC (if `PLUM_TOKEN_URL` set), falls back to Basic Auth
- **`basic`** — always sends `Authorization: Basic` header, no token exchange
- **`oauth2-cc`** — OAuth2 client credentials grant; `username:password` is treated as `client_id:client_secret` (requires `PLUM_TOKEN_URL`)
- **`oidc`** — OIDC resource owner password grant with auto-discovery (requires `PLUM_OIDC_ISSUER`)

### Out-of-band (OOB) testing

OOB callbacks detect blind vulnerabilities — SSRF, blind XSS, DNS exfiltration — where the server's response alone doesn't reveal the issue.

| Flag | Description |
|------|-------------|
| `--collaborator-port <port>` | Start the built-in HTTP collaborator on this port (for local/LAN targets) |
| `--collaborator-url <url>` | Override the auto-detected collaborator URL reachable by the target |
| `--interactsh-server <url>` | Interactsh server for OOB testing (default: `oast.me`) |
| `--interactsh-token <token>` | Auth token for private interactsh server |
| `--no-collaborator` | Disable all OOB testing |

**Default behavior**: interactsh via `oast.me` is enabled automatically. Use `--collaborator-port` for local targets where the built-in HTTP server is reachable. Use `--no-collaborator` to disable OOB testing entirely (findings requiring it will be marked inconclusive).

### Execution

| Flag | Description |
|------|-------------|
| `--parallel <N>` | Test N findings concurrently (default: `1` = sequential) |
| `--min-confidence <0-1>` | Retest findings with confidence below this threshold (default: `0.8`) |
| `--retest-inconclusive <N>` | Retest inconclusive findings up to N times (default: `3`, `0` to skip). Findings that are inconclusive due to missing infrastructure (503, service not deployed) are never retested. |
| `--phase <name>` | Phase to run: `validate` (default), `report-only` |

### LLM configuration

| Flag | Description |
|------|-------------|
| `--llm-url <url>` | LLM API endpoint |
| `--llm-key <key>` | LLM API key |
| `--llm-org <org>` | LLM organization |
| `--llm-model-smart <model>` | Smart model (`sonnet`, `opus`, or full model ID) |
| `--llm-model-fast <model>` | Fast model (`haiku` or full model ID) |

## Output

All output is written to the `--output` directory:

```
output/
├── json/
│   ├── validation-AU-0000.json   # Preflight result (health check + auth verification per role)
│   └── validation-AU-XXX.json    # Per-finding structured result (verdict, confidence, evidence)
├── md/
│   └── validation-AU-XXX.md      # Per-finding report with reproducible curl commands
├── logs/
│   └── AU-XXX.log                # Per-finding command log (every curl + raw output)
├── validation_summary.md         # Final assembled report (executive summary + all findings + risk assessment)
├── validation_summary.sarif      # SARIF output containing only dynamically confirmed findings
├── validation_summary.json       # Machine-readable summary (counts, verdicts, metadata)
├── validation-log.txt            # Debug log with timestamped observations
└── collaborator.jsonl            # OOB interaction log (built-in collaborator only)
```

The preflight result (`validation-AU-0000.json`) records whether the target is reachable and whether each credential role (attacker, user, admin) authenticates successfully. If all roles fail, the run aborts before testing any findings.

Each tester writes its own `json/`, `md/`, and `logs/` files immediately after testing — if a run is interrupted, partial results are preserved. The reporter assembles `validation_summary.*` files at the end.

## Architecture

```
plum/
├── run_pipeline.sh              # Entry point (standalone mode)
├── mcp_server.py                # Single MCP server entry point (all 27 tools)
├── common.sh                    # Shell utilities
├── pyproject.toml               # Python dependencies
├── agents/
│   ├── coordinator.md           # Orchestration agent
│   ├── tester.md                # Per-finding validation agent
│   ├── validator.md             # Output quality gate agent
│   └── reporter.md              # Report generation agent
├── src/
│   ├── interactsh.py            # Interactsh OOB client
│   ├── collaborator.py          # Built-in HTTP callback server
│   ├── models/
│   │   └── schemas.py           # Pydantic models (TestTarget, ValidationResult, etc.)
│   └── tools/
│       ├── neon_reader.py       # SARIF parser + TestTarget builder
│       ├── http_client.py       # HTTP client with credential roles
│       ├── source_reader.py     # Source code reader with path traversal protection
│       ├── collaborator.py      # Backend-agnostic collaborator adapter
│       └── results_store.py     # Output persistence + SARIF generation
└── .claude-plugin/
    └── plugin.json              # Claude Code plugin manifest
```

### MCP server

All tools run in a single [MCP](https://modelcontextprotocol.io/) server (`mcp_server.py`), following the same pattern as mango and Scout:

```bash
# Register for co-loaded use with Scout
claude mcp add plum -- python /path/to/plum/mcp_server.py
```

### Standalone MCP usage (manual testing)

Plum can be used as a standalone MCP server for manual security testing without the agent pipeline. Export the environment variables in your shell, then launch Claude:

```bash
export TARGET_URL=https://app.example.com
export PLUM_SCOPE_INCLUDE="*.example.com"
export CREDS_ATTACKER="user:pass"

claude
```

The MCP server inherits the shell environment, so all 27 tools are available in the chat. To change targets, update the exports and restart Claude.

| Variable | Required | Description |
|----------|----------|-------------|
| `TARGET_URL` | For relative paths | Base URL of the target (tools also accept full URLs directly) |
| `PLUM_SCOPE_INCLUDE` | Recommended | Comma-separated hostname patterns to allow (e.g. `*.example.com`) |
| `PLUM_SCOPE_EXCLUDE` | Optional | Comma-separated hostname patterns to block |
| `CREDS_ATTACKER` | Optional | Attacker credentials (`user:pass`, `token:XXX`, or `cookie:name=value`) |
| `CREDS_USER` | Optional | Normal user credentials |
| `CREDS_ADMIN` | Optional | Admin credentials |
| `AUTH_TYPE` | Optional | `auto` (default), `basic`, `oauth2-cc`, or `oidc` |
| `NEON_RESULTS_PATH` | For neon findings | Path to neon output directory |
| `SOURCE_REPO_PATH` | For source reading | Path to target source code |
| `OUTPUT_DIR` | For saving results | Where to write validation output |
| `PLUM_TOKEN_URL` | For oauth2-cc | OAuth2 token endpoint for client credentials grant |
| `PLUM_OIDC_ISSUER` | For oidc | OIDC issuer URL (auto-discovers token endpoint via `.well-known`) |
| `PLUM_OIDC_CLIENT_ID` | Optional | OIDC client ID (default: `plum`) |
| `PLUM_OIDC_CLIENT_SECRET` | Optional | OIDC client secret |
| `PLUM_DRY_RUN` | Optional | Set to `1` to preview requests without sending |

| Tool group | Tools | Purpose |
|------------|-------|---------|
| Neon reader | `tool_list_test_targets`, `tool_get_test_target`, `tool_read_findings_sarif`, ... | Parse and serve neon findings |
| HTTP client | `tool_http_request`, `tool_check_auth`, `tool_check_cors`, ... | Send HTTP requests to the target |
| Source reader | `tool_read_source_file`, `tool_search_source`, `tool_list_source_files` | Read target source code |
| Collaborator | `tool_get_collaborator_url`, `tool_check_interactions`, `tool_clear_interactions` | OOB callback tracking |
| Results store | `tool_write_validation_result`, `tool_write_dast_report`, `tool_write_dast_sarif`, ... | Persist results |

## Security constraints

- All HTTP requests are scoped to the `--target-url` — absolute URLs are rejected at the tool level
- Agents are instructed to never attack infrastructure beyond the target (no cloud metadata, no internal networks, no container APIs)
- SSRF payloads referencing internal IPs are only injected as strings into application fields — plum never makes those requests itself
- Source code access is sandboxed to `--source-repo` with path traversal protection
- Request budget: 20 requests per finding (enforced by the HTTP client)
- Rate limiting: 100ms delay between requests

## Examples

### Local target with built-in collaborator

```bash
./run_pipeline.sh \
  --neon-results ./neon-output/petstore \
  --target-url http://127.0.0.1:5000 \
  --source-repo ./petstore-app \
  --output ./results/petstore \
  --creds-attacker "user1:password1" \
  --creds-user "user2:password2" \
  --creds-admin "admin:admin123" \
  --collaborator-port 9999
```

### Remote target with interactsh

```bash
./run_pipeline.sh \
  --neon-results ./neon-output/webapp \
  --target-url https://staging.example.com \
  --source-repo ./webapp \
  --output ./results/webapp \
  --creds-attacker "token:eyJhbG..." \
  --parallel 3
```

### OpenShift Console with OAuth

```bash
./run_pipeline.sh \
  --neon-results ./neon-output/console \
  --target-url https://console-openshift-console.apps.ci-cluster.example.com \
  --source-repo ./repos/console \
  --output ./results/console \
  --creds-attacker "user1:RedHat123!" \
  --creds-user "user2:RedHat123!" \
  --creds-admin "admin-user:RedHat123!" \
  --auth-type oidc \
  --oidc-issuer https://oauth-openshift.apps.ci-cluster.example.com
```

With `--auth-type oidc`, plum discovers the token endpoint via `.well-known/openid-configuration` and exchanges `username:password` for bearer tokens automatically.

### Headless run (no OOB testing)

```bash
./run_pipeline.sh \
  --neon-results ./neon-output/api \
  --target-url https://api.staging.internal \
  --source-repo ./api-service \
  --output ./results/api \
  --no-collaborator
```

## Resume support

Plum writes per-finding results to disk as each finding is validated. If a run is interrupted, re-running with the same `--output` directory skips already-completed findings automatically.
