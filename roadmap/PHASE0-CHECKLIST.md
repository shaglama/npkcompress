Model: Neon
Date: 2026-12-27

# `shaglama/npkcompress` Phase-0 Bootstrap Checklist

- **Upstream Repository**: `https://github.com/shaglama/npkcompress` (skeleton commit `e934f11183b3607cf9dbd0e9a4787675e396b600`)
- **Ecosystem Build Tier**: `Tier 0` (Linux-only)
- **Scope**: `26` Work Packages | `11` Frozen Interface Ports | `22` Acceptance Gates

## Included Blueprints
- `research/NPKCOMPRESS-MASTER-BLUEPRINT.md`

## Phase-0 Seeds

Each seed compiles with `npkc --extra-picky=no-wildx`, links and exits `0` at `-O0` and `-O2`. A NIKOS pass covers the calls the seed's harness makes with its fixed arguments; it does not cover every input or Nitpick's own traps (`IntOverflow`, `ShiftRange`, ...). See the header of `scripts/verify_seed.sh`.

- `src/seed/npkcompress_seed.npk`: NIKOS `0` errors, `0` warnings (`69` checks: `44` `Ok`, `25` `Unreachable`)

## Quick Verification Command
```bash
./scripts/verify_seed.sh                  # skips NIKOS, out loud, when it is not installed
./scripts/verify_seed.sh --require-nikos  # CI and before landing
```
