#!/usr/bin/env bash
# fetch-rules.sh - Clone INFOKOM-KI/yara-scan-judol ruleset
# Usage: ./scripts/fetch-rules.sh [destination_dir]
# Default destination: ./rules

set -euo pipefail

DEST_DIR="${1:-rules}"
REPO_URL="https://github.com/INFOKOM-KI/yara-scan-judol.git"
REPO_DIR="${DEST_DIR}/yara-scan-judol"

echo "Fetching YARA rules from ${REPO_URL}..."

# Create destination directory
mkdir -p "${DEST_DIR}"

# Clone or update the repository
if [[ -d "${REPO_DIR}/.git" ]]; then
    echo "Repository exists, updating..."
    git -C "${REPO_DIR}" fetch origin
    git -C "${REPO_DIR}" reset --hard origin/main
else
    echo "Cloning repository..."
    git clone --depth 1 "${REPO_URL}" "${REPO_DIR}"
fi

# Find .yar/.yara files
echo "Locating YARA rule files..."
mapfile -t RULE_FILES < <(find "${REPO_DIR}" -type f \( -name "*.yar" -o -name "*.yara" \) | sort)

if [[ ${#RULE_FILES[@]} -eq 0 ]]; then
    echo "ERROR: No .yar or .yara files found in ${REPO_DIR}" >&2
    exit 1
fi

echo "Found ${#RULE_FILES[@]} rule files"

# Create a combined rules directory with all .yar files
COMBINED_DIR="${DEST_DIR}/combined"
rm -rf "${COMBINED_DIR}"
mkdir -p "${COMBINED_DIR}"

# Copy all rule files to combined directory, preserving directory structure
for file in "${RULE_FILES[@]}"; do
    # Get relative path from repo root
    rel_path="${file#${REPO_DIR}/}"
    dest_file="${COMBINED_DIR}/${rel_path}"
    mkdir -p "$(dirname "${dest_file}")"
    cp "${file}" "${dest_file}"
done

# Count total rules
TOTAL_RULES=0
for file in "${COMBINED_DIR}"/**/*.yar "${COMBINED_DIR}"/**/*.yara; do
    [[ -f "$file" ]] || continue
    count=$(grep -c "^rule " "$file" 2>/dev/null || echo 0)
    TOTAL_RULES=$((TOTAL_RULES + count))
done

echo "Total rules: ${TOTAL_RULES}"
echo "Rules available at: ${COMBINED_DIR}"
echo ""
echo "To use with judolHAMA:"
echo "  judolHAMA -i domains.txt -r ${COMBINED_DIR} -o results.jsonl"