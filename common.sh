#!/usr/bin/env bash
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info()  { echo -e "${BLUE}[INFO]${NC} $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }

common_init() {
    if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
        log_error "common.sh must be sourced, not executed directly"
        exit 1
    fi
}

require_env_vars() {
    local missing=()
    for var in "$@"; do
        if [[ -z "${!var:-}" ]]; then
            missing+=("$var")
        fi
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_error "Missing required environment variables: ${missing[*]}"
        return 1
    fi
}

require_commands() {
    local missing=()
    for cmd in "$@"; do
        if ! command -v "$cmd" &>/dev/null; then
            missing+=("$cmd")
        fi
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_error "Missing required commands: ${missing[*]}"
        return 1
    fi
}

normalize_url() {
    local url="$1"
    url="${url%/}"
    echo "$url"
}

validate_safe_string() {
    local value="$1"
    local name="$2"
    if [[ "$value" =~ [^a-zA-Z0-9._:/@-] ]]; then
        log_error "Unsafe characters in ${name}: ${value}"
        return 1
    fi
}

parse_llm_model() {
    local input="$1"
    case "$input" in
        opus)   echo "claude-opus-4-7" ;;
        sonnet) echo "claude-sonnet-4-6" ;;
        haiku)  echo "claude-haiku-4-5-20251001" ;;
        *)      echo "$input" ;;
    esac
}

build_llm_args() {
    local args=""
    if [[ -n "${LLM_URL:-}" ]]; then
        args+=" --llm-url ${LLM_URL}"
    fi
    if [[ -n "${LLM_KEY:-}" ]]; then
        args+=" --llm-key ${LLM_KEY}"
    fi
    if [[ -n "${LLM_ORG:-}" ]]; then
        args+=" --llm-org ${LLM_ORG}"
    fi
    if [[ -n "${LLM_MODEL_SMART:-}" ]]; then
        args+=" --model $(parse_llm_model "${LLM_MODEL_SMART}")"
    fi
    echo "$args"
}

configure_llm_provider() {
    if [[ -n "${LLM_URL:-}" ]]; then
        log_info "Using custom LLM endpoint: ${LLM_URL}"
    fi
    if [[ -n "${LLM_MODEL_SMART:-}" ]]; then
        log_info "Smart model: $(parse_llm_model "${LLM_MODEL_SMART}")"
    fi
    if [[ -n "${LLM_MODEL_FAST:-}" ]]; then
        log_info "Fast model: $(parse_llm_model "${LLM_MODEL_FAST}")"
    fi
}
