#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"
common_init

# ── Defaults ────────────────────────────────────────────────
NEON_RESULTS=""
TARGET_URL=""
SOURCE_REPO=""
OUTPUT_DIR=""
CREDS_ATTACKER=""
CREDS_USER=""
CREDS_ADMIN=""
COLLABORATOR_PORT=""
COLLABORATOR_URL=""
INTERACTSH_SERVER="oast.me"
INTERACTSH_TOKEN=""
NO_COLLABORATOR=""
PARALLEL=1
PHASE="validate"
LLM_URL=""
LLM_KEY=""
LLM_ORG=""
LLM_MODEL_SMART=""
LLM_MODEL_FAST=""
AUTH_TYPE="auto"
MIN_CONFIDENCE="0.8"
RETEST_INCONCLUSIVE="3"
COLLABORATOR_PID=""

# ── Usage ───────────────────────────────────────────────────
usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Dynamic validation of neon SAST findings against a live target.

Required:
  --neon-results <path>     Path to neon output directory (findings.sarif, etc.)
  --target-url <url>        Base URL of live target (e.g., http://127.0.0.1:5000)
  --source-repo <path>      Path to target source code repository
  --output <path>           Output directory for validation results

Optional:
  --creds-attacker <creds>  Attacker user credentials (username:password, token:XXX, cookie:name=value)
  --creds-user <creds>      Normal user credentials (the victim in cross-user attacks)
  --creds-admin <creds>     Admin user credentials (for privilege escalation testing)
  --auth-type <type>        Auth method: auto (default), basic, oauth2-cc, oidc
  --token-url <url>         OAuth2 token endpoint (for oauth2-cc auth type)
  --oidc-issuer <url>       OIDC issuer URL (auto-discovers token endpoint via .well-known)
  --oidc-client-id <id>     OIDC client ID (default: plum)
  --oidc-client-secret <s>  OIDC client secret (optional)
  --collaborator-port <p>   Start built-in collaborator on this port (for local/LAN targets)
  --collaborator-url <url>  Collaborator URL reachable by the target (auto-detected if omitted)
  --interactsh-server <url> Interactsh server for OOB testing (default: oast.me)
  --interactsh-token <tok>  Auth token for private interactsh server
  --no-collaborator         Disable all OOB testing (no collaborator, no interactsh)
  --parallel <N>            Test N findings concurrently (default: 1 = sequential)
  --min-confidence <0-1>    Retest findings with confidence below this threshold (default: 0.8)
  --retest-inconclusive <N> Retest inconclusive findings up to N times (default: 3, 0 to skip)
  --phase <name>            Phase to run: validate (default), report-only
  --llm-url <url>           LLM API endpoint
  --llm-key <key>           LLM API key
  --llm-org <org>           LLM organization
  --llm-model-smart <model> Smart model name (e.g., sonnet, opus, claude-sonnet-4-6)
  --llm-model-fast <model>  Fast model name (e.g., haiku, claude-haiku-4-5-20251001)
  -h, --help                Show this help message

Example:
  $(basename "$0") \\
    --neon-results ./neon-results/abc123 \\
    --target-url http://127.0.0.1:5000 \\
    --source-repo ./target-app \\
    --output ./dast-output
EOF
    exit 0
}

# ── Parse arguments ─────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --neon-results)  NEON_RESULTS="$2"; shift 2 ;;
        --target-url)    TARGET_URL="$2"; shift 2 ;;
        --source-repo)   SOURCE_REPO="$2"; shift 2 ;;
        --output)        OUTPUT_DIR="$2"; shift 2 ;;
        --creds-attacker) CREDS_ATTACKER="$2"; shift 2 ;;
        --creds-user)    CREDS_USER="$2"; shift 2 ;;
        --creds-admin)   CREDS_ADMIN="$2"; shift 2 ;;
        --auth-type)     AUTH_TYPE="$2"; shift 2 ;;
        --token-url)     PLUM_TOKEN_URL="$2"; shift 2 ;;
        --oidc-issuer)   PLUM_OIDC_ISSUER="$2"; shift 2 ;;
        --oidc-client-id) PLUM_OIDC_CLIENT_ID="$2"; shift 2 ;;
        --oidc-client-secret) PLUM_OIDC_CLIENT_SECRET="$2"; shift 2 ;;
        --collaborator-port) COLLABORATOR_PORT="$2"; shift 2 ;;
        --collaborator-url)  COLLABORATOR_URL="$2"; shift 2 ;;
        --interactsh-server) INTERACTSH_SERVER="$2"; shift 2 ;;
        --interactsh-token)  INTERACTSH_TOKEN="$2"; shift 2 ;;
        --no-collaborator)   NO_COLLABORATOR="true"; shift ;;
        --parallel)      PARALLEL="$2"; shift 2 ;;
        --min-confidence) MIN_CONFIDENCE="$2"; shift 2 ;;
        --retest-inconclusive) RETEST_INCONCLUSIVE="$2"; shift 2 ;;
        --phase)         PHASE="$2"; shift 2 ;;
        --llm-url)       LLM_URL="$2"; shift 2 ;;
        --llm-key)       LLM_KEY="$2"; shift 2 ;;
        --llm-org)       LLM_ORG="$2"; shift 2 ;;
        --llm-model-smart) LLM_MODEL_SMART="$2"; shift 2 ;;
        --llm-model-fast)  LLM_MODEL_FAST="$2"; shift 2 ;;
        -h|--help)       usage ;;
        *)               log_error "Unknown option: $1"; usage ;;
    esac
done

# ── Validate required arguments ─────────────────────────────
if [[ -z "$NEON_RESULTS" ]]; then
    log_error "--neon-results is required"
    exit 1
fi
if [[ -z "$TARGET_URL" ]]; then
    log_error "--target-url is required"
    exit 1
fi
if [[ -z "$SOURCE_REPO" ]]; then
    log_error "--source-repo is required"
    exit 1
fi
if [[ -z "$OUTPUT_DIR" ]]; then
    log_error "--output is required"
    exit 1
fi

# ── Resolve paths ───────────────────────────────────────────
NEON_RESULTS="$(cd "$NEON_RESULTS" && pwd)"
SOURCE_REPO="$(cd "$SOURCE_REPO" && pwd)"
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
TARGET_URL="$(normalize_url "$TARGET_URL")"

# ── Validate inputs ────────────────────────────────────────
if [[ ! -f "${NEON_RESULTS}/findings.sarif" ]]; then
    log_error "findings.sarif not found in ${NEON_RESULTS}"
    exit 1
fi

if [[ ! -d "$SOURCE_REPO" ]]; then
    log_error "Source repo not found: ${SOURCE_REPO}"
    exit 1
fi

# ── Setup virtual environment ──────────────────────────────
require_commands python3
if [[ ! -d "${SCRIPT_DIR}/env" ]]; then
    log_info "Creating virtual environment..."
    python3 -m venv "${SCRIPT_DIR}/env"
    "${SCRIPT_DIR}/env/bin/pip" install -q -e "${SCRIPT_DIR}"
    log_ok "Virtual environment created"
elif [[ ! -x "${SCRIPT_DIR}/env/bin/python" ]]; then
    log_warn "Broken virtual environment detected — recreating..."
    rm -rf "${SCRIPT_DIR}/env"
    python3 -m venv "${SCRIPT_DIR}/env"
    "${SCRIPT_DIR}/env/bin/pip" install -q -e "${SCRIPT_DIR}"
    log_ok "Virtual environment recreated"
fi

# ── Start collaborator server ─────────────────────────────
COLLABORATOR_LOG="${OUTPUT_DIR}/collaborator.jsonl"

if [[ -n "$COLLABORATOR_PORT" ]] && [[ -z "$NO_COLLABORATOR" ]]; then
    # Auto-detect the IP address reachable by the target if not provided
    if [[ -z "$COLLABORATOR_URL" ]]; then
        # Extract target host to find the right network interface
        TARGET_HOST="$(echo "$TARGET_URL" | sed -E 's|https?://||; s|:.*||; s|/.*||')"

        if [[ "$TARGET_HOST" == "127.0.0.1" || "$TARGET_HOST" == "localhost" ]]; then
            COLLAB_IP="127.0.0.1"
        else
            # Find the local IP on the same network as the target
            if command -v ip &>/dev/null; then
                COLLAB_IP="$(ip route get "$TARGET_HOST" 2>/dev/null | grep -oP 'src \K[0-9.]+' || true)"
            fi
            if [[ -z "${COLLAB_IP:-}" ]] && command -v ifconfig &>/dev/null; then
                # macOS: get the first non-loopback IPv4 address
                COLLAB_IP="$(ifconfig | grep 'inet ' | grep -v '127.0.0.1' | head -1 | awk '{print $2}')"
            fi
            if [[ -z "${COLLAB_IP:-}" ]]; then
                COLLAB_IP="127.0.0.1"
                log_warn "Could not detect local IP — using 127.0.0.1. Pass --collaborator-url if target is remote."
            fi
        fi
        COLLABORATOR_URL="http://${COLLAB_IP}:${COLLABORATOR_PORT}"
    fi

    log_info "Starting collaborator on port ${COLLABORATOR_PORT}..."
    "${SCRIPT_DIR}/env/bin/python" -m src.collaborator \
        --port "$COLLABORATOR_PORT" \
        --log "$COLLABORATOR_LOG" &
    COLLABORATOR_PID=$!

    # Wait briefly and verify it started
    sleep 0.5
    if ! kill -0 "$COLLABORATOR_PID" 2>/dev/null; then
        log_error "Collaborator failed to start on port ${COLLABORATOR_PORT}"
        exit 1
    fi
    log_ok "Collaborator running at ${COLLABORATOR_URL} (PID ${COLLABORATOR_PID})"

    # Ensure cleanup on exit
    trap 'if [[ -n "${COLLABORATOR_PID:-}" ]]; then kill "$COLLABORATOR_PID" 2>/dev/null || true; log_info "Collaborator stopped"; fi' EXIT
fi

# ── Configure LLM provider ────────────────────────────────
export LLM_URL LLM_KEY LLM_ORG LLM_MODEL_SMART LLM_MODEL_FAST
configure_llm_provider

# ── Export env vars for MCP server ─────────────────────────
export NEON_RESULTS_PATH="$NEON_RESULTS"
export TARGET_URL
export SOURCE_REPO_PATH="$SOURCE_REPO"
export OUTPUT_DIR
export AUTH_TYPE
export CREDS_ATTACKER
export CREDS_USER
export CREDS_ADMIN
export PLUM_TOKEN_URL="${PLUM_TOKEN_URL:-}"
export PLUM_OIDC_ISSUER="${PLUM_OIDC_ISSUER:-}"
export PLUM_OIDC_CLIENT_ID="${PLUM_OIDC_CLIENT_ID:-}"
export PLUM_OIDC_CLIENT_SECRET="${PLUM_OIDC_CLIENT_SECRET:-}"
export COLLABORATOR_URL="${COLLABORATOR_URL:-}"
export COLLABORATOR_LOG="${COLLABORATOR_LOG:-}"

if [[ -n "$NO_COLLABORATOR" ]]; then
    export COLLABORATOR_TYPE=""
    INTERACTSH_SERVER=""
elif [[ -n "$COLLABORATOR_PORT" ]]; then
    export COLLABORATOR_TYPE="http"
else
    export COLLABORATOR_TYPE="interactsh"
    export INTERACTSH_SERVER
    export INTERACTSH_TOKEN="${INTERACTSH_TOKEN:-}"
fi

# ── Build Claude arguments ─────────────────────────────────
# MCP server is defined in plugin.json — env vars inherited from parent.
CLAUDE_ARGS=(
    --plugin-dir "$SCRIPT_DIR"
    --agent plum:coordinator
    --disallowedTools "Bash Edit Write Read WebFetch WebSearch Skill"
    --verbose
)

LLM_EXTRA="$(build_llm_args)"
if [[ -n "$LLM_EXTRA" ]]; then
    read -ra LLM_EXTRA_ARRAY <<< "$LLM_EXTRA"
    CLAUDE_ARGS+=("${LLM_EXTRA_ARRAY[@]}")
fi

# ── Build prompt ───────────────────────────────────────────
PROMPT="Validate neon SAST findings against the live target.

Target URL: ${TARGET_URL}
Neon results: ${NEON_RESULTS}
Source repo: ${SOURCE_REPO}
Output directory: ${OUTPUT_DIR}
Phase: ${PHASE}"

if [[ -n "$CREDS_ATTACKER" ]]; then
    PROMPT+="
Attacker credentials: provided (${CREDS_ATTACKER%%:*}:*** format)"
fi

if [[ -n "$CREDS_USER" ]]; then
    PROMPT+="
Normal user credentials: provided (${CREDS_USER%%:*}:*** format)"
fi

if [[ -n "$CREDS_ADMIN" ]]; then
    PROMPT+="
Admin credentials: provided (${CREDS_ADMIN%%:*}:*** format)"
fi

if [[ -n "$NO_COLLABORATOR" ]]; then
    PROMPT+="
OOB Collaborator: disabled — no out-of-band callback testing available. Use response/error/time-based detection only."
elif [[ -n "${COLLABORATOR_URL:-}" ]]; then
    PROMPT+="
OOB Collaborator: built-in (${COLLABORATOR_URL}) — use tool_get_collaborator_url() to generate callback URLs for SSRF, blind XSS, and OOB tests. After injecting the URL, call tool_check_interactions() to check for callbacks."
elif [[ -n "$INTERACTSH_SERVER" ]]; then
    PROMPT+="
OOB Collaborator: interactsh (${INTERACTSH_SERVER}) — use tool_get_collaborator_url() to generate callback URLs for SSRF, blind XSS, and OOB tests. After injecting the URL, call tool_check_interactions() to check for callbacks."
fi

PROMPT+="
Minimum confidence: ${MIN_CONFIDENCE} (retest findings with confidence below this threshold, except inconclusive verdicts)
Retest inconclusive: ${RETEST_INCONCLUSIVE} (retest inconclusive findings up to ${RETEST_INCONCLUSIVE} times before accepting)"

if [[ "$PARALLEL" -gt 1 ]]; then
    PROMPT+="
Parallel: ${PARALLEL} (test up to ${PARALLEL} findings concurrently)"
fi

PROMPT+="

Load all test targets using tool_list_test_targets(), then validate each finding following the testing protocol. Generate the final report when all findings are tested."

# ── Run ────────────────────────────────────────────────────
log_info "plum starting"
log_info "  Target:       ${TARGET_URL}"
log_info "  Neon results: ${NEON_RESULTS}"
log_info "  Source repo:  ${SOURCE_REPO}"
log_info "  Output:       ${OUTPUT_DIR}"
log_info "  Phase:        ${PHASE}"
log_info "  Parallel:     ${PARALLEL}"
if [[ -n "$NO_COLLABORATOR" ]]; then
    log_info "  Collaborator: disabled"
elif [[ -n "${COLLABORATOR_URL:-}" ]]; then
    log_info "  Collaborator: built-in (${COLLABORATOR_URL})"
elif [[ -n "$INTERACTSH_SERVER" ]]; then
    log_info "  Collaborator: interactsh (${INTERACTSH_SERVER})"
fi
echo ""

claude "${CLAUDE_ARGS[@]}" "$PROMPT"

EXIT_CODE=$?

echo ""
if [[ $EXIT_CODE -eq 0 ]]; then
    log_ok "plum completed successfully"
    log_info "Results written to: ${OUTPUT_DIR}"
    if [[ -f "${OUTPUT_DIR}/validation_summary.json" ]]; then
        echo ""
        log_info "Summary:"
        cat "${OUTPUT_DIR}/validation_summary.json"
    fi
else
    log_error "plum failed with exit code ${EXIT_CODE}"
fi

exit $EXIT_CODE
