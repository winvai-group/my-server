#!/bin/bash
# ==============================================================================
# .agents/scripts/sync-docs.sh
# Purpose: Synchronize configuration parameter documentation between
#          config/server.conf.example, server-conf-descriptions-ru.json,
#          and README.md / README_RU.md.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.agents/scripts/lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

REPO_ROOT="${SYNC_DOCS_REPO_ROOT:-$(get_repo_root)}"
CONF_EXAMPLE="${REPO_ROOT}/config/server.conf.example"
RU_MAP_FILE="${REPO_ROOT}/.agents/knowledge/server-conf-descriptions-ru.json"
DOC_EN="${REPO_ROOT}/README.md"
DOC_RU="${REPO_ROOT}/README_RU.md"

MODE="check"

usage() {
    local exit_code="${1:-${EXIT_CODE_SUCCESS}}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
  -c, --check    Verify that all parameters from server.conf.example are documented
                 and that README_RU.md has verified Russian translations (default)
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

python3 - "${REPO_ROOT}" "${CONF_EXAMPLE}" "${RU_MAP_FILE}" "${DOC_EN}" "${DOC_RU}" "${MODE}" << 'EOF'
import json
import os
import re
import sys

repo_root, conf_example, ru_map_file, doc_en, doc_ru, mode = sys.argv[1:7]

CYRILLIC_RE = re.compile(r"[А-Яа-яЁё]")
START_MARKER = "<!-- BEGIN_SERVER_CONF_VARS -->"
END_MARKER = "<!-- END_SERVER_CONF_VARS -->"

def parse_params(conf_path):
    with open(conf_path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    params = []
    current_comments = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("# =") or stripped == "#":
            current_comments = []
            continue
        if stripped.startswith("#"):
            c = stripped.lstrip("#").strip()
            if c:
                current_comments.append(c)
            continue
        m = re.match(r"^([A-Z0-9_]+)=(.*)$", stripped)
        if m:
            name = m.group(1)
            rhs = m.group(2).lstrip()
            if rhs.startswith("'"):
                end = rhs.find("'", 1)
                val = rhs[1:end] if end != -1 else rhs[1:]
            elif rhs.startswith('"'):
                out = []
                i = 1
                while i < len(rhs):
                    ch = rhs[i]
                    if ch == "\\" and i + 1 < len(rhs):
                        out.append(rhs[i + 1])
                        i += 2
                    elif ch == '"':
                        break
                    else:
                        out.append(ch)
                        i += 1
                val = "".join(out)
            else:
                val = re.split(r"\s+#", rhs, maxsplit=1)[0].rstrip()
            desc = " ".join(current_comments)
            params.append((name, val, desc))
            current_comments = []
    return params

def load_ru_map(path):
    if not os.path.isfile(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        return {}
    return data

def build_table(params, lang, ru_map):
    hp = "Параметр" if lang == "ru" else "Parameter"
    hd = "По умолчанию" if lang == "ru" else "Default"
    hdesc = "Описание" if lang == "ru" else "Description"
    empty_marker = "*(пусто)*" if lang == "ru" else "*(empty)*"
    rows = [
        f"| {hp} | {hd} | {hdesc} |",
        "| :--- | :--- | :--- |",
    ]
    bt = chr(96)
    for name, val, desc in params:
        val_disp = f"{bt}{val}{bt}" if val else empty_marker
        if lang == "ru":
            ru_desc = ru_map.get(name, "").strip()
            if not ru_desc or not CYRILLIC_RE.search(ru_desc):
                raise ValueError(f"Missing or non-Cyrillic Russian translation for '{name}' in {ru_map_file}")
            desc_clean = ru_desc.replace("|", "\\|")
        else:
            desc_clean = desc.replace("|", "\\|")
        rows.append(f"| {bt}{name}{bt} | {val_disp} | {desc_clean} |")
    return "\n".join(rows)

def extract_server_conf_block(text):
    pattern = rf"{re.escape(START_MARKER)}(.*?){re.escape(END_MARKER)}"
    m = re.search(pattern, text, re.DOTALL)
    return m.group(1) if m else ""

def parse_table_rows(block):
    rows = {}
    duplicates = []
    for line in block.splitlines():
        s = line.strip()
        if not s.startswith("|"):
            continue
        if s.startswith("| Параметр ") or s.startswith("| Parameter ") or s.startswith("| :---"):
            continue
        # Split on unescaped pipes
        parts = re.split(r"(?<!\\)\|", s.strip("|"))
        if len(parts) >= 3:
            pname = parts[0].strip().strip(chr(96))
            pdefault = parts[1].strip()
            pdesc = parts[2].strip()
            if pname in rows:
                duplicates.append(pname)
            rows[pname] = (pdefault, pdesc)
    return rows, duplicates

params = parse_params(conf_example)
var_names = [p[0] for p in params]
en_desc_map = {name: desc.replace("|", "\\|") for name, _val, desc in params}
ru_map = load_ru_map(ru_map_file)

if mode == "dump":
    print(build_table(params, "en", ru_map))
    sys.exit(0)

if mode == "sync":
    print(f"[INFO] Synchronizing {len(params)} parameters into README.md & README_RU.md...")
    try:
        table_en = build_table(params, "en", ru_map)
        table_ru = build_table(params, "ru", ru_map)
    except ValueError as err:
        print(f"[ERROR] {err}", file=sys.stderr)
        sys.exit(1)

    pattern = rf"{re.escape(START_MARKER)}.*?{re.escape(END_MARKER)}"
    for doc_path, table in [(doc_en, table_en), (doc_ru, table_ru)]:
        with open(doc_path, "r", encoding="utf-8") as f:
            content = f.read()
        replacement = f"{START_MARKER}\n\n{table}\n\n{END_MARKER}"
        if re.search(pattern, content, re.DOTALL):
            new_content = re.sub(pattern, lambda _m, rep=replacement: rep, content, flags=re.DOTALL)
        else:
            sec_pattern = r"(## 2\..*?\n\n)"
            new_content = re.sub(sec_pattern, lambda m, rep=replacement: f"{m.group(1)}{rep}\n\n", content, count=1)
        with open(doc_path, "w", encoding="utf-8") as f:
            f.write(new_content)
    print("[SUCCESS] Successfully updated configuration tables in README.md and README_RU.md.")
    sys.exit(0)

# Default: check mode
print("[INFO] Checking parameters documentation synchronization...")
with open(doc_en, "r", encoding="utf-8") as f:
    text_en = f.read()
with open(doc_ru, "r", encoding="utf-8") as f:
    text_ru = f.read()

violations = 0

missing_en = [v for v in var_names if v not in text_en]
missing_ru = [v for v in var_names if v not in text_ru]

if missing_en:
    print(f"[WARN] README.md missing {len(missing_en)} parameter(s): {', '.join(missing_en)}")
    violations += len(missing_en)
if missing_ru:
    print(f"[WARN] README_RU.md missing {len(missing_ru)} parameter(s): {', '.join(missing_ru)}")
    violations += len(missing_ru)

# Validate Russian translation map completeness and Cyrillic presence
if not ru_map:
    print(f"[WARN] Missing or empty Russian translation map: {ru_map_file}")
    violations += 1
else:
    for v in var_names:
        tr = ru_map.get(v, "").strip()
        if not tr:
            print(f"[WARN] Missing Russian translation for '{v}' in {ru_map_file}")
            violations += 1
        elif not CYRILLIC_RE.search(tr):
            print(f"[WARN] Translation for '{v}' in {ru_map_file} contains no Cyrillic characters")
            violations += 1

bt = chr(96)

# Validate Section 2 table in README.md
en_block = extract_server_conf_block(text_en)
if not en_block:
    print("[WARN] README.md is missing BEGIN_SERVER_CONF_VARS / END_SERVER_CONF_VARS markers")
    violations += 1
else:
    if "*(пусто)*" in en_block:
        print("[WARN] README.md Section 2 contains Russian '*(пусто)*' marker(s); expected '*(empty)*'")
        violations += 1
    en_rows, en_dupes = parse_table_rows(en_block)
    for dup in en_dupes:
        print(f"[WARN] README.md Section 2 table contains duplicate row for '{dup}'")
        violations += 1
    en_extra = sorted(set(en_rows) - set(var_names))
    for extra in en_extra:
        print(f"[WARN] README.md Section 2 table contains stale/undocumented row for '{extra}'")
        violations += 1
    expected_defaults_en = {
        name: (f"{bt}{val}{bt}" if val else "*(empty)*") for name, val, _desc in params
    }
    for v in var_names:
        if v not in en_rows:
            print(f"[WARN] README.md Section 2 table is missing row for '{v}'")
            violations += 1
            continue
        default_col, desc_col = en_rows[v]
        if default_col != expected_defaults_en[v]:
            print(f"[WARN] README.md Section 2 default for '{v}' mismatch: expected {expected_defaults_en[v]}, got {default_col}")
            violations += 1
        expected_en_desc = en_desc_map.get(v, "")
        if desc_col != expected_en_desc:
            print(f"[WARN] README.md Section 2 description for '{v}' mismatch with config/server.conf.example")
            violations += 1

# Validate Section 2 table in README_RU.md
ru_block = extract_server_conf_block(text_ru)
if not ru_block:
    print("[WARN] README_RU.md is missing BEGIN_SERVER_CONF_VARS / END_SERVER_CONF_VARS markers")
    violations += 1
else:
    if "*(empty)*" in ru_block:
        print("[WARN] README_RU.md Section 2 still contains untranslated '*(empty)*' marker(s); expected '*(пусто)*'")
        violations += 1
    ru_rows, ru_dupes = parse_table_rows(ru_block)
    for dup in ru_dupes:
        print(f"[WARN] README_RU.md Section 2 table contains duplicate row for '{dup}'")
        violations += 1
    ru_extra = sorted(set(ru_rows) - set(var_names))
    for extra in ru_extra:
        print(f"[WARN] README_RU.md Section 2 table contains stale/undocumented row for '{extra}'")
        violations += 1
    expected_defaults_ru = {
        name: (f"{bt}{val}{bt}" if val else "*(пусто)*") for name, val, _desc in params
    }
    for v in var_names:
        if v not in ru_rows:
            print(f"[WARN] README_RU.md Section 2 table is missing row for '{v}'")
            violations += 1
            continue
        default_col, desc_col = ru_rows[v]
        if default_col != expected_defaults_ru[v]:
            print(f"[WARN] README_RU.md Section 2 default for '{v}' mismatch: expected {expected_defaults_ru[v]}, got {default_col}")
            violations += 1
        if not desc_col or not CYRILLIC_RE.search(desc_col):
            print(f"[WARN] README_RU.md Section 2 description for '{v}' is untranslated or missing Cyrillic")
            violations += 1
        elif desc_col == en_desc_map.get(v, ""):
            print(f"[WARN] README_RU.md Section 2 description for '{v}' matches raw English description")
            violations += 1

if violations > 0:
    print("[ERROR] Sync check failed. Run: .agents/scripts/sync-docs.sh --sync")
    sys.exit(1)

print(f"[SUCCESS] All {len(var_names)} configuration parameters are synchronized and localized in README.md and README_RU.md.")
sys.exit(0)
EOF
