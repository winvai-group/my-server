#!/bin/bash
# ==============================================================================
# .agents/scripts/lib/common.sh
# Purpose: Shared logging, formatting, safe execution, and directory helpers.
# ==============================================================================
# shellcheck disable=SC2034,SC2317

# Include guard
if [[ -n "${_AGENTS_LIB_COMMON_LOADED:-}" ]]; then
    return 0 2> /dev/null || exit 0
fi
readonly _AGENTS_LIB_COMMON_LOADED=1

# ANSI Color Codes
if [[ -t 1 ]] && [[ "${TERM:-}" != "dumb" ]]; then
    readonly COLOR_GREEN="\033[0;32m"
    readonly COLOR_RED="\033[0;31m"
    readonly COLOR_YELLOW="\033[0;33m"
    readonly COLOR_CYAN="\033[0;36m"
    readonly COLOR_BOLD="\033[1m"
    readonly COLOR_RESET="\033[0m"
else
    readonly COLOR_GREEN=""
    readonly COLOR_RED=""
    readonly COLOR_YELLOW=""
    readonly COLOR_CYAN=""
    readonly COLOR_BOLD=""
    readonly COLOR_RESET=""
fi

# Standard Exit Codes
readonly EXIT_CODE_SUCCESS=0
readonly EXIT_CODE_ERROR=1
readonly EXIT_CODE_GATE_BLOCKED=2
readonly EXIT_CODE_INVALID_ARGS=3

log_info() {
    echo -e "${COLOR_CYAN}[INFO]${COLOR_RESET} $*"
}

log_success() {
    echo -e "${COLOR_GREEN}[SUCCESS]${COLOR_RESET} $*"
}

log_warn() {
    echo -e "${COLOR_YELLOW}[WARN]${COLOR_RESET} $*" >&2
}

log_error() {
    echo -e "${COLOR_RED}[ERROR]${COLOR_RESET} $*" >&2
}

log_fatal() {
    echo -e "${COLOR_RED}${COLOR_BOLD}[FATAL]${COLOR_RESET} $*" >&2
    exit "${EXIT_CODE_ERROR}"
}

get_repo_root() {
    local dir
    dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
    echo "${dir}"
}
