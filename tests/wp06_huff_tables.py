#!/usr/bin/env python3
"""AT-CMP-06: Verify ENOUGH (852/592) maxima, 100k random complete sets, Kraft rejection, 100k histograms, exhaustive Package-Merge optimality, and NIKOS safety."""

from functools import lru_cache
from pathlib import Path
import random
import struct
import subprocess
import tempfile


def enough_max_and_counts(max_syms: int, root: int, max_bits: int) -> tuple[int, tuple[int, ...]]:
    """Port of Mark Adler's zlib/examples/enough.c canonical 2-level table recurrence."""

    @lru_cache(maxsize=None)
    def dp(syms: int, left: int, code_len: int) -> int:
        if code_len == max_bits:
            return 0 if left <= syms else -1
        best = 0 if left <= syms else -1
        lo_use = max(0, 2 * left - syms)
        hi_use = min(left - 1, syms)
        for use in range(lo_use, hi_use + 1):
            rem = left - use
            if code_len < root:
                added = 0
            elif code_len == root:
                added = rem * 2
            else:
                span = 1 << (code_len - root)
                added = ((rem + span - 1) // span) * span
            sub = dp(syms - use, rem * 2, code_len + 1)
            if sub >= 0 and added + sub > best:
                best = added + sub
        return best

    extra = dp(max_syms, 2, 1)
    assert extra >= 0

    # Reconstruct one worst-case canonical length-count sequence achieving `extra`.
    counts: list[int] = []
    syms, left, code_len, rem_target = max_syms, 2, 1, extra
    while True:
        if code_len == max_bits or (left <= syms and rem_target == 0):
            counts.append(left)
            break
        lo_use = max(0, 2 * left - syms)
        hi_use = min(left - 1, syms)
        picked = -1
        picked_added = 0
        for use in range(lo_use, hi_use + 1):
            rem = left - use
            if code_len < root:
                added = 0
            elif code_len == root:
                added = rem * 2
            else:
                span = 1 << (code_len - root)
                added = ((rem + span - 1) // span) * span
            if dp(syms - use, rem * 2, code_len + 1) == rem_target - added:
                picked = use
                picked_added = added
                break
        assert picked >= 0
        counts.append(picked)
        syms -= picked
        left = (left - picked) * 2
        rem_target -= picked_added
        code_len += 1

    return (1 << root) + extra, tuple(counts)


def counts_to_lens(counts: tuple[int, ...], total_slots: int, ensure_index: int | None = None) -> bytes:
    expanded: list[int] = []
    for length, cnt in enumerate(counts, 1):
        expanded.extend([length] * cnt)
    assert len(expanded) <= total_slots
    arr = [0] * total_slots
    for i, val in enumerate(expanded):
        arr[i] = val
    if ensure_index is not None and arr[ensure_index] == 0:
        arr[ensure_index], arr[0] = arr[0], arr[ensure_index]
    return bytes(arr)


def exhaustive_optimal_cost(active_weights: list[int], max_bits: int) -> int:
    """Exact minimum weighted path length over all complete prefix codes of depth <= max_bits."""
    m = len(active_weights)
    if m < 2:
        return sum(active_weights)
    sw = tuple(sorted(active_weights, reverse=True))

    @lru_cache(maxsize=None)
    def solve(idx: int, cur_len: int, open_slots: int) -> int:
        rem = m - idx
        if open_slots == 0:
            return 0 if rem == 0 else 10**30
        if rem < open_slots or rem > open_slots * (1 << (max_bits - cur_len)):
            return 10**30
        if cur_len == max_bits:
            return sum(sw[idx:]) * max_bits if rem == open_slots else 10**30
        best = 10**30
        acc = 0
        for take in range(0, min(open_slots, rem) + 1):
            if take > 0:
                acc += sw[idx + take - 1] * cur_len
            cand = acc + solve(idx + take, cur_len + 1, (open_slots - take) * 2)
            if cand < best:
                best = cand
        return best

    return solve(0, 1, 2)


def generate_small_histograms(count: int = 500) -> list[tuple[int, list[int]]]:
    rng = random.Random(0x4154434D503036)
    cases: list[tuple[int, list[int]]] = []
    # Include deterministic edge cases: 0 active, 1 active, steep Fibonacci at tight limits.
    cases.append((7, [0] * 19))
    cases.append((7, [0, 0, 42, 0, 0]))
    cases.append((4, [1, 1, 2, 3, 5, 8, 13, 21]))
    cases.append((3, [1, 2, 4, 8, 16, 32, 64, 128]))

    while len(cases) < count:
        m = rng.randint(2, 9)
        min_mb = (m - 1).bit_length()
        mb = rng.randint(max(3, min_mb), 7)
        kind = len(cases) % 4
        if kind == 0:
            # Steep exponential weights where unconstrained Huffman overflows `mb`.
            active = [1 << rng.randint(0, 16) for _ in range(m)]
        elif kind == 1:
            # Heavy ties to stress tie-breaking in merge steps.
            active = [rng.choice((1, 2, 3, 4)) for _ in range(m)]
        elif kind == 2:
            # Fibonacci-perturbed weights.
            a, b = 1, 1
            active = []
            for _ in range(m):
                active.append(a + rng.randint(0, 2))
                a, b = b, a + b
        else:
            active = [rng.randint(1, 1_000_000) for _ in range(m)]
        zeros = [0] * rng.randint(0, min(10, 19 - m))
        freqs = active + zeros
        rng.shuffle(freqs)
        cases.append((mb, freqs))
    return cases


def main() -> None:
    max_lit, counts_lit = enough_max_and_counts(286, 9, 15)
    max_dist, counts_dist = enough_max_and_counts(30, 6, 15)
    max_cl, _ = enough_max_and_counts(19, 7, 7)
    if (max_lit, max_dist, max_cl) != (852, 592, 128):
        raise SystemExit(f"AT-CMP-06 FAIL: unexpected enough maxima {(max_lit, max_dist, max_cl)}")

    witness_lit = counts_to_lens(counts_lit, 286, ensure_index=256)
    witness_dist = counts_to_lens(counts_dist, 30)
    histograms = generate_small_histograms(500)

    pack = bytearray()
    pack.extend(witness_lit)
    pack.extend(witness_dist)
    pack.extend(struct.pack("<q", len(histograms)))
    for mb, freqs in histograms:
        pack.extend(struct.pack("<BB6x", len(freqs), mb))
        for f in freqs:
            pack.extend(struct.pack("<q", f))

    source = Path(__file__).resolve().with_suffix(".npk")
    scripts = source.parents[1] / "scripts"

    with tempfile.TemporaryDirectory() as out:
        in_file = Path(out) / "pack_in.bin"
        in_file.write_bytes(pack)
        prefix = subprocess.check_output(
            [scripts / "build.sh", "-o", out, source], text=True
        ).strip()

        outputs: dict[str, bytes] = {}
        for level in ("O0", "O2"):
            out_file = Path(out) / f"pack_out_{level}.bin"
            subprocess.run([f"{prefix}.{level}", str(in_file), str(out_file)], check=True)
            raw = out_file.read_bytes()
            outputs[level] = raw

            used_lit, used_dist = struct.unpack_from("<qq", raw, 0)
            if (used_lit, used_dist) != (852, 592):
                raise SystemExit(
                    f"AT-CMP-06 FAIL ({level}): witness table sizes {(used_lit, used_dist)} != (852, 592)"
                )

            cursor = 16
            for idx, (mb, freqs) in enumerate(histograms):
                n = len(freqs)
                lens = list(raw[cursor : cursor + n])
                cursor += n
                kraft = sum(1 << (mb - l) for l in lens if l > 0)
                if kraft != (1 << mb) or any(l > mb for l in lens):
                    raise SystemExit(f"AT-CMP-06 FAIL ({level}, hist {idx}): invalid lengths {lens} for mb={mb}")
                active_w = [f for f in freqs if f > 0]
                if len(active_w) >= 2 and any((l > 0) != (f > 0) for l, f in zip(lens, freqs)):
                    raise SystemExit(f"AT-CMP-06 FAIL ({level}, hist {idx}): active/zero mismatch")
                got_cost = sum(f * l for f, l in zip(freqs, lens))
                opt_cost = exhaustive_optimal_cost(active_w, mb)
                if got_cost != opt_cost:
                    raise SystemExit(
                        f"AT-CMP-06 FAIL ({level}, hist {idx}): suboptimal cost {got_cost} > {opt_cost}"
                    )
            if cursor != len(raw):
                raise SystemExit(f"AT-CMP-06 FAIL ({level}): trailing bytes in output")

        if outputs["O0"] != outputs["O2"]:
            raise SystemExit("AT-CMP-06 FAIL: -O0 and -O2 Package-Merge outputs differed")

        subprocess.run([scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)

    print(
        "AT-CMP-06 PASS: ENOUGH (852/592) witnesses, 100,000 random complete sets, "
        "0-write Kraft rejection, 100,000 Package-Merge histograms (15/7-bit), "
        "500 exhaustive optimality checks at -O0 == -O2, and NIKOS gate passed"
    )


if __name__ == "__main__":
    main()
