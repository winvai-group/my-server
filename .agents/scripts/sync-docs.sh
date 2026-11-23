#!/bin/bash
# ==============================================================================
# .agents/scripts/sync-docs.sh
# Purpose: Synchronize configuration parameter documentation between
#          config/server.conf.example and README.md / README_RU.md.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="$(get_repo_root)"
CONF_EXAMPLE="${REPO_ROOT}/config/server.conf.example"
DOC_EN="${REPO_ROOT}/README.md"
DOC_RU="${REPO_ROOT}/README_RU.md"

MODE="check"

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -c, --check    Verify that all parameters from server.conf.example are documented (default)
  -s, --sync     Automatically generate and sync parameters table into README.md & README_RU.md
  -d, --dump     Dump Markdown parameter table to stdout
  -h, --help     Show this help message
EOF
    exit "${exit_code}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -c | --check)
            MODE="check"
            shift 1
            ;;
        -s | --sync)
            MODE="sync"
            shift 1
            ;;
        -d | --dump)
            MODE="dump"
            shift 1
            ;;
        -h | --help)
            usage "${EXIT_CODE_SUCCESS}"
            ;;
        *)
            log_error "Unknown option: $1"
            usage "${EXIT_CODE_INVALID_ARGS}"
            ;;
    esac
done

if [[ ! -f "${CONF_EXAMPLE}" ]]; then
    log_fatal "Template file not found: ${CONF_EXAMPLE}"
fi

python3 - "${REPO_ROOT}" "${CONF_EXAMPLE}" "${DOC_EN}" "${DOC_RU}" "${MODE}" << 'EOF'
import re
import sys

repo_root = sys.argv[1]
conf_example = sys.argv[2]
doc_en = sys.argv[3]
doc_ru = sys.argv[4]
mode = sys.argv[5]

def parse_params(conf_path):
    with open(conf_path, 'r', encoding='utf-8') as f:
        lines = f.readlines()
    params = []
    current_comments = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith('# =') or stripped == '#':
            current_comments = []
            continue
        if stripped.startswith('#'):
            c = stripped.lstrip('#').strip()
            if c:
                current_comments.append(c)
            continue
        m = re.match(r'^([A-Z0-9_]+)=(.*)$', stripped)
        if m:
            name = m.group(1)
            val = m.group(2).strip('\"')
            desc = ' '.join(current_comments)
            params.append((name, val, desc))
            current_comments = []
    return params

def build_table(params, lang):
    hp = 'Параметр' if lang == 'ru' else 'Parameter'
    hd = 'По умолчанию' if lang == 'ru' else 'Default'
    hdesc = 'Описание' if lang == 'ru' else 'Description'
    rows = [
        f'| {hp} | {hd} | {hdesc} |',
        '| :--- | :--- | :--- |'
    ]
    for name, val, desc in params:
        val_disp = f'`{val}`' if val else '*(empty)*'
        desc_clean = desc.replace('|', '\\|')
        rows.append(f'| `{name}` | {val_disp} | {desc_clean} |')
    return '\n'.join(rows)

params = parse_params(conf_example)
var_names = [p[0] for p in params]

if mode == 'dump':
    print(build_table(params, 'en'))
    sys.exit(0)

if mode == 'sync':
    print(f"[INFO] Synchronizing {len(params)} parameters into README.md & README_RU.md...")
    start_marker = '<!-- BEGIN_SERVER_CONF_VARS -->'
    end_marker = '<!-- END_SERVER_CONF_VARS -->'
    pattern = rf'{re.escape(start_marker)}.*?{re.escape(end_marker)}'

    for doc_path, lang in [(doc_en, 'en'), (doc_ru, 'ru')]:
        with open(doc_path, 'r', encoding='utf-8') as f:
            content = f.read()
        table = build_table(params, lang)
        replacement = f'{start_marker}\n\n{table}\n\n{end_marker}'
        if re.search(pattern, content, re.DOTALL):
            new_content = re.sub(pattern, replacement, content, flags=re.DOTALL)
        else:
            # Place after Section 3 header
            sec_pattern = r'(## 3\..*?\n\n)'
            new_content = re.sub(sec_pattern, rf'\1{replacement}\n\n', content, count=1)
        with open(doc_path, 'w', encoding='utf-8') as f:
            f.write(new_content)
    print(f"[SUCCESS] Successfully updated configuration tables in README.md and README_RU.md.")
    sys.exit(0)

# Default: check mode
print(f"[INFO] Checking parameters documentation synchronization...")
with open(doc_en, 'r', encoding='utf-8') as f:
    text_en = f.read()
with open(doc_ru, 'r', encoding='utf-8') as f:
    text_ru = f.read()

missing_en = [v for v in var_names if v not in text_en]
missing_ru = [v for v in var_names if v not in text_ru]

violations = 0
if missing_en:
    print(f"[WARN] README.md missing {len(missing_en)} parameter(s): {', '.join(missing_en)}")
    violations += len(missing_en)
if missing_ru:
    print(f"[WARN] README_RU.md missing {len(missing_ru)} parameter(s): {', '.join(missing_ru)}")
    violations += len(missing_ru)

if violations > 0:
    print(f"[ERROR] Sync check failed. Run: .agents/scripts/sync-docs.sh --sync")
    sys.exit(1)
else:
    print(f"[SUCCESS] All {len(var_names)} configuration parameters are synchronized and documented in README.md and README_RU.md.")
    sys.exit(0)
EOF
