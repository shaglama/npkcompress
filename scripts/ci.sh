#!/usr/bin/env bash
# scripts/ci.sh [all|suites|corpora|fuzz|z3] — npkcompress CI gate driver.
# NIKOS static analysis and dedicated throughput benchmarking (tests/bench_throughput.py) stay local;
# set NPKCOMPRESS_ALLOW_NO_NIKOS=1 on hosted runners where IKOS/NIKOS is not installed.
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"

mode="${1:-all}"
allow_no_nikos="${NPKCOMPRESS_ALLOW_NO_NIKOS:-0}"
has_nikos=0
if command -v "${IKOS_PP:-ikos-pp}" >/dev/null 2>&1 && command -v "${IKOS_ANALYZER:-ikos-analyzer}" >/dev/null 2>&1; then
    has_nikos=1
fi
if (( ! has_nikos )) && [[ "$allow_no_nikos" != "1" ]]; then
    echo "[ci] FAIL: ikos-pp / ikos-analyzer not found (set NPKCOMPRESS_ALLOW_NO_NIKOS=1 on hosted runners)" >&2
    exit 1
fi

run_suites() {
    echo "=== [suites] Static IR/source checks (AT-CMP-22 code) ==="
    python3 -B tests/wp25_proofs.py --only code
    echo "=== [suites] All WP drivers, plan check, and Phase-0 seed ==="
    # Use --jobs 2 (1 driver at a time) so inline 0.25x ratio checks in wp16/20/21/22/23 run quietly.
    python3 -B tests/differential_corpus_oracle.py --only suites --jobs 2
}

run_corpora() {
    echo "=== [corpora] Canterbury round-trip (-O0 and -O2) ==="
    python3 -B tests/differential_corpus_oracle.py --only canterbury
    echo "=== [corpora] Silesia 9.7 GB streaming round-trip ==="
    python3 -B tests/differential_corpus_oracle.py --only silesia
}

run_fuzz() {
    echo "=== [fuzz] 100k damaged streams/codec, 46 zip bombs, 6 CVE classes (AT-CMP-21) ==="
    python3 -B tests/cve_zipbomb_fuzzer.py
}

run_z3() {
    echo "=== [z3] 5,146 compiler proof obligations with Z3 4.16.0 (AT-CMP-22 z3) ==="
    python3 -B tests/wp25_proofs.py --only z3
}

case "$mode" in
    suites)  run_suites ;;
    corpora) run_corpora ;;
    fuzz)    run_fuzz ;;
    z3)      run_z3 ;;
    all)
        run_suites
        run_corpora
        run_fuzz
        run_z3
        if (( has_nikos )); then
            echo "=== [nikos] Full 56-entry NIKOS + reachability check (AT-CMP-22 nikos) ==="
            python3 -B tests/wp25_proofs.py --only nikos
            echo "[ci] 5/5 GATES GREEN"
        else
            echo "=== [nikos] SKIPPED (NPKCOMPRESS_ALLOW_NO_NIKOS=1) ==="
            echo "[ci] 4/5 GATES GREEN (1 SKIPPED: NIKOS; bench_throughput.py stays local)"
        fi
        ;;
    *) echo "usage: scripts/ci.sh [all|suites|corpora|fuzz|z3]" >&2; exit 1 ;;
esac
