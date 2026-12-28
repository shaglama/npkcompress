#!/usr/bin/env bash
# scripts/verify_nikos.sh [program.npk | program.ll] [entry-point]
# Defaults to the manifest entry and its nikos_proof_harness. Only paths
# reachable from the selected entry are checked. Nitpick trap obligations
# are separate from NIKOS (see AT-CMP-22).
set -euo pipefail
die() { echo "[verify_nikos] FAIL: $*" >&2; exit 1; }
scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="${LLVM_BIN:-/usr/lib/llvm-20/bin}:$PATH:$HOME/.local/bin"
pp="${IKOS_PP:-ikos-pp}"
analyzer="${IKOS_ANALYZER:-ikos-analyzer}"
command -v "$pp" >/dev/null || die "ikos-pp not found (set IKOS_PP)"
command -v "$analyzer" >/dev/null || die "ikos-analyzer not found (set IKOS_ANALYZER)"

# verify_seed.sh additionally needs the original Phase-0 counts for the
# npkgui roadmap generator. The blueprint's passes fold some of those checks.
baseline=0
if [[ "${1:-}" == --seed ]]; then baseline=1; shift; fi
(( $# <= 2 )) || die "usage: scripts/verify_nikos.sh [program.npk | program.ll] [entry-point]"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
case "${1:-}" in
  *.ll) ir="$1" ;;
  *) ir="$("$scripts/build.sh" --ir-only -o "$work" "${@:1:1}").ll" ;;
esac
[[ -f "$ir" ]] || die "$ir not found"
name="$(basename "$ir" .ll)"
entry="${2:-}"
if [[ -z "$entry" ]]; then
  mapfile -t entries < <(sed -nE 's/^define .*@"?(([A-Za-z0-9_$.:]+\.)?nikos_proof_harness)"?\(.*/\1/p' "$ir")
  (( ${#entries[@]} == 1 )) || die "$name needs exactly one nikos_proof_harness or an explicit entry point"
  entry="${entries[0]}"
fi
read -r domain llvm < <(python3 -I - "$scripts/../nitpick.toml" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as f:
    manifest = tomllib.load(f)
print(manifest["verify"]["nikos"]["domain"], manifest["toolchain"]["llvm"])
PY
)
version="$(opt --version)"
[[ " ${version%%$'\n'*} " == *" $llvm "* ]] || die "opt must be LLVM $llvm (set LLVM_BIN)"

analyze() {
  local profile="$1" passes="$2" out="$work/$1" ok unreachable bad
  opt --passes="$passes" "$ir" -o "$out.bc"
  "$pp" -opt=basic "$out.bc" -o "$out.pp.bc"
  "$analyzer" -d="$domain" -a=boa -a=dbz -a=nullity -a=prover \
    --display-checks=fail --entry-points="$entry" "$out.pp.bc" -o "$out.db" >"$out.log" 2>&1 \
    || { tail -n 20 "$out.log" >&2; die "ikos-analyzer failed on $name ($profile)"; }

  # checks.status: 0 ok, 1 warning, 2 error, 3 unreachable. Reject unknown
  # statuses and empty or wholly unreachable analyses as well.
  read -r ok unreachable bad < <(python3 -I - "$out.db" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
counts = dict(db.execute("SELECT status, COUNT(*) FROM checks GROUP BY status"))
print(counts.pop(0, 0), counts.pop(3, 0), sum(counts.values()))
PY
)
  if (( bad != 0 || ok == 0 )); then
    tail -n 20 "$out.log" >&2
    die "$name ($profile): $bad warnings or errors, $ok ok"
  fi
  local summary="$((ok + unreachable)) checks, $ok ok, $unreachable unreachable, 0 warnings, 0 errors"
  if [[ "$profile" == seed ]]; then
    echo "[verify_seed] $name: NIKOS safe on the harness: $summary"
  else
    echo "[verify_nikos] $entry: The program is SAFE on this entry point: $summary"
  fi
}

analyze blueprint 'function(sroa,instcombine<no-verify-fixpoint>,early-cse,instcombine<no-verify-fixpoint>,simplifycfg,lower-switch),dce'
if (( baseline )); then
  analyze seed 'sroa,early-cse,correlated-propagation'
fi
