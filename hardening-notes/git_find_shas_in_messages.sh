#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <start_sha> <end_sha>"
  exit 1
fi

START_SHA="$1"
END_SHA="$2"
RANGE="${START_SHA}..${END_SHA}"

# Verify that the range resolves in the current git repository
git rev-parse --verify "${START_SHA}^{commit}" >/dev/null
git rev-parse --verify "${END_SHA}^{commit}" >/dev/null

# Iterate over every commit in the range using NUL-delimited records (%x00)
# and record separator (%x1e) so multi-line commit bodies are handled safely.
git log --format="%H%x00%B%x1e" "$RANGE" | while IFS= read -r -d $'\x1e' record; do
  # Strip leading/trailing whitespace
  record="${record#"${record%%[![:space:]]*}"}"
  record="${record%"${record##*[![:space:]]}"}"
  [ -z "$record" ] && continue

  commit_sha="${record%%$'\x00'*}"
  commit_msg="${record#*$'\x00'}"

  local_matches=()
  external_candidates=()

  while IFS= read -r token; do
    [ -z "$token" ] && continue

    # Skip pure decimal numbers (e.g., 12345678)
    if [[ "$token" =~ ^[0-9]+$ ]]; then
      continue
    fi

    # Require at least one hex letter (a-f or A-F) to reduce false positives
    # on numbers/identifiers when the commit is not in the local repo.
    if [[ ! "$token" =~ [a-fA-F] ]]; then
      continue
    fi

    if obj_type="$(git cat-file -t "$token" 2>/dev/null)" && [ "$obj_type" = "commit" ]; then
      resolved="$(git rev-parse "$token")"
      local_matches+=("${token} (local commit -> ${resolved})")
    else
      external_candidates+=("${token} (unverified / external SHA)")
    fi
  done < <(printf '%s\n' "$commit_msg" | grep -oE '\b[0-9a-fA-F]{7,40}\b' | sort -u)

  total_found=$(( ${#local_matches[@]} + ${#external_candidates[@]} ))
  if [ "$total_found" -gt 0 ]; then
    subject="$(printf '%s\n' "$commit_msg" | head -n 1)"
    echo "Commit: ${commit_sha} (${subject})"
    for entry in "${local_matches[@]}"; do
      echo "  -> ${entry}"
    done
    for entry in "${external_candidates[@]}"; do
      echo "  -> ${entry}"
    done
    echo "---"
  fi
done
