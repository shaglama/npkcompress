#!/usr/bin/env python3
"""WP-22 (the Block half of AT-CMP-18, and the LZ4 Block rows of AT-CMP-23).

Round trips against C liblz4 in both directions from 0 B to 16 MiB. The encoder's
output has to equal LZ4_compress_default's byte for byte. Damaged blocks are judged
by a decoder written here from the format description, which predicts status, error
and both counts, and by liblz4. The two may differ in two ways only: liblz4 refuses
a block that breaks the encoder-side end rules, and it accepts offset 0, which the
format calls invalid.

--bench N times N terminal pages (AT-CMP-23 uses 10,000).
"""

from concurrent.futures import ThreadPoolExecutor
import argparse
import ctypes
from pathlib import Path
import random
import struct
import subprocess
import tempfile
import time

from wp18_fse_huf import load_corpora

DONE, FAILED = 0, 1
OK, TRUNCATED, OUTPUT, OFFSET, INPUT = range(5)
KIB64 = 1 << 16
SEED = 0x4C5A3422
ROOT = Path(__file__).resolve().parents[1]


class Lz4:
    """The reference: C liblz4 1.9.4 or later, which has the CVE-2021-3520 fix."""

    def __init__(self) -> None:
        self.lib = ctypes.CDLL("liblz4.so.1")
        self.lib.LZ4_versionString.restype = ctypes.c_char_p
        self.version = self.lib.LZ4_versionString().decode()
        assert tuple(map(int, self.version.split("."))) >= (1, 9, 4), f"liblz4 {self.version} is too old"

    def pack(self, data: bytes, how: str = "default") -> bytes:
        cap = self.lib.LZ4_compressBound(len(data))
        out = ctypes.create_string_buffer(cap)
        if how == "default":
            n = self.lib.LZ4_compress_default(data, out, len(data), cap)
        elif how == "hc":
            n = self.lib.LZ4_compress_HC(data, out, len(data), cap, 9)
        else:
            n = self.lib.LZ4_compress_fast(data, out, len(data), cap, 17)
        assert n > 0
        return out.raw[:n]

    def unpack(self, block: bytes, cap: int) -> bytes | None:
        out = ctypes.create_string_buffer(max(cap, 1))
        n = self.lib.LZ4_decompress_safe(block, out, len(block), cap)
        return out.raw[:n] if n >= 0 else None


class Model:
    """The Block format, one byte at a time, with this library's order of checks."""

    def __init__(self, block: bytes, cap: int) -> None:
        self.out = bytearray()
        self.read = 0
        self.tail = 0             # literals in the last sequence
        self.last_match = None    # output position of the last match
        self.zero_offset = False
        self.marks = [(0, 0)]     # input and output position after each complete sequence
        self.error = self.walk(block, cap)

    def walk(self, block: bytes, cap: int) -> int:
        out, ip = self.out, 0

        def length(at: int, room: int) -> tuple[int, int, int]:
            value = 15
            while True:
                if at == len(block):
                    return TRUNCATED, 0, at
                if value > room:
                    return OUTPUT, 0, at
                byte = block[at]
                value, at = value + byte, at + 1
                if byte != 255:
                    return (OUTPUT if value > room else OK), value, at

        while ip < len(block):
            start = len(out)
            literals, match = block[ip] >> 4, block[ip] & 15
            at = ip + 1
            if literals == 15:
                error, literals, at = length(at, cap - start)
                if error:
                    return error
            if literals > cap - start:
                return OUTPUT
            if literals > len(block) - at:
                return TRUNCATED
            run = block[at:at + literals]
            at += literals
            if at == len(block):
                out += run
                self.read, self.tail = at, literals
                return OK
            if len(block) - at < 2:
                return TRUNCATED
            offset = block[at] | block[at + 1] << 8
            at += 2
            here = start + literals
            if offset == 0 or offset > here:
                self.zero_offset = offset == 0
                return OFFSET
            if match == 15:
                error, match, at = length(at, cap - here - 4)
                if error:
                    return error
            if match + 4 > cap - here:
                return OUTPUT
            out += run
            for _ in range(match + 4):
                out.append(out[-offset])
            self.last_match = here
            self.read = ip = at
            self.marks.append((at, len(out)))
        return TRUNCATED

    @property
    def follows_end_rules(self) -> bool:
        return self.last_match is None or (self.tail >= 5 and len(self.out) - self.last_match >= 12)


class Suite:
    def __init__(self) -> None:
        self.cases: list[tuple[str, bool, bytes, int, object]] = []

    def decode(self, name: str, block: bytes, cap: int, want: object = None) -> None:
        self.cases.append((name, False, block, cap, want))

    def encode(self, name: str, data: bytes, cap: int, want: object = None) -> None:
        self.cases.append((name, True, data, cap, want))

    def pack(self) -> bytes:
        parts = [struct.pack("<I", len(self.cases))]
        for _, encode, data, cap, _ in self.cases:
            parts += (struct.pack("<III", encode, cap, len(data)), data)
        return b"".join(parts)

    def parse(self, raw: bytes) -> list[tuple[int, int, int, bytes]]:
        got, at = [], 0
        for name, *_ in self.cases:
            status, error, good, _, read, wrote = struct.unpack_from("<BBBBII", raw, at)
            assert good, f"{name}: counts or our own round trip are wrong"
            at += 12
            got.append((status, error, read, raw[at:at + wrote]))
            at += wrote
        assert at == len(raw)
        return got


def terminal_pages(count: int) -> list[bytes]:
    """64 x 80 cells of 16 bytes: code point, foreground, background, attributes."""
    lines = [line for path in sorted((ROOT / "src").rglob("*.npk")) if path.name != "static_dict.npk"
             for line in path.read_text().splitlines()]
    colours = (0xFFD0D0D0, 0xFF7FB4CA, 0xFF98BB6C, 0xFFE6C384)
    pages = []
    for p in range(count):
        page = bytearray()
        for row in range(64):
            line = lines[(p * 64 + row) % len(lines)]
            colour = colours[len(line.split("//")[0].strip()) % 4]
            for ch in line[:80].ljust(80):
                page += struct.pack("<IIII", ord(ch), colour if ch != " " else colours[0], 0xFF1F1F28, 0)
        pages.append(bytes(page))
    return pages


def make_inputs(rng: random.Random) -> list[tuple[str, bytes]]:
    text = b"".join(data for _, data in load_corpora())
    text = text * ((1 << 24) // len(text) + 1)
    words = [bytes(rng.choices(b"abcdefgh", k=rng.randrange(1, 9))) for _ in range(300)]
    prose = b" ".join(rng.choices(words, k=40_000))
    inputs = [(f"text {n}", text[n * 7:n * 8]) for n in range(200)]
    inputs += [(f"zeros {n}", bytes(n)) for n in (*range(1, 40), 255, 269, 270, 271, 272, 273, 274, 275, 524, 529, 5000)]
    inputs += [(f"random {n}", rng.randbytes(n)) for n in (1, 12, 13, 14, 15, 269, 270, 271, 4096, KIB64 - 1, KIB64, 300_000)]
    for period in (*range(1, 34), 63, 64, 65, 4095, 65534, 65535, 65536, 65537):
        unit = rng.randbytes(period)
        inputs.append((f"period {period}", (unit * (700 // period + 3))[:max(700, period * 2 + 40)]))
    for n in (3000, 20_000, KIB64 - 12, KIB64 - 1, KIB64, KIB64 + 1, KIB64 + 10, KIB64 + 11, KIB64 + 12, 200_000):
        inputs.append((f"prose {n}", prose[:n]))
    inputs += [(f"page {i}", page) for i, page in enumerate(terminal_pages(3))]
    inputs += [("text 1 MiB", text[:1 << 20]), ("text 16 MiB", text[:1 << 24]), ("zeros 16 MiB", bytes(1 << 24)),
               ("random 4 MiB", rng.randbytes(1 << 22))]
    return inputs


def add_round_trips(s: Suite, lz4: Lz4, inputs: list[tuple[str, bytes]]) -> None:
    for name, data in inputs:
        s.encode(f"encode {name}", data, len(data) + len(data) // 255 + 16, data)
        for how in ("default", "hc", "fast"):
            s.decode(f"decode {how} {name}", lz4.pack(data, how), len(data), data)


def add_damage(s: Suite, lz4: Lz4, inputs: list[tuple[str, bytes]], rng: random.Random, count: int) -> None:
    def chain(n: int, last: int = 0) -> bytes:
        return b"\xff" * n + bytes([last])

    long = bytes(300)
    for name, block, cap in (
        ("empty block", b"", 100), ("empty block, no room", b"", 0),
        ("empty output", b"\0", 0), ("empty output, room", b"\0", 9),
        ("empty output, stray match length", b"\x0f", 9),
        ("one byte too many", b"\x10A\0", 100), ("offset 0", b"\x10A\0\0\0", 100),
        ("offset before the output", b"\x10A\2\0\0", 100), ("offset 65535", b"\x10A\xff\xff\0", 100),
        ("match before any literal", b"\0\1\0\0", 100), ("ends after a match", b"\x10A\1\0", 100),
        ("short tail", b"\x10A\1\0\x10B", 100), ("no tail", b"\x10A\1\0\0", 100),
        ("literal chain cut", b"\xf0" + b"\xff" * 5, 1 << 20), ("literal chain cut at once", b"\xf0", 1 << 20),
        ("match chain cut", b"\x1fA\1\0\xff\xff", 1 << 20), ("match chain cut at once", b"\x1fA\1\0", 1 << 20),
        ("literals past the input", b"\xf0" + chain(2, 7) + long, 1 << 20),
        ("literals past the output", b"\xf0" + chain(1, 7) + long, 276),
        ("literals fill the output", b"\xf0" + chain(1, 15) + long[:285], 285),
        ("match past the output", b"\x1fA\1\0" + chain(3, 1) + b"\0", 784),
        ("match fills the output", b"\x1fA\1\0" + chain(3, 1) + b"\0", 786),
        # CVE-2021-3520: a chain whose sum passes 2^31, for literals and for a match.
        ("literal chain past 2^31", b"\xf0" + chain(8_500_000), 1 << 20),
        ("match chain past 2^31", b"\x1fA\1\0" + chain(8_500_000), 1 << 20),
    ):
        s.decode(name, block, cap)

    seeds = [(name, data, lz4.pack(data, how)) for name, data in inputs if 13 <= len(data) <= 3000
             for how in ("default", "hc")]
    for name, data, block in rng.sample(seeds, 12):
        for cut in range(min(len(block), 400)):
            s.decode(f"{name} cut at {cut}", block[:cut], len(data) + 64)
        for cap in range(max(0, len(data) - 40), len(data)):
            s.decode(f"{name} with room for {cap}", block, cap)
    for i in range(count):
        name, data, block = rng.choice(seeds)
        bad = bytearray(block)
        for _ in range(rng.choice((1, 1, 1, 2, 4))):
            at, action = rng.randrange(len(bad)), rng.random()
            if action < 0.5:
                bad[at] ^= 1 << rng.randrange(8)
            elif action < 0.8:
                bad[at] = rng.choice((0, 1, 0x0F, 0xF0, 0xFF, rng.randrange(256)))
            elif action < 0.9 and len(bad) > 1:
                del bad[at]
            else:
                bad.insert(at, rng.randrange(256))
        s.decode(f"mutation {i} of {name}", bytes(bad), rng.choice((len(data), len(data) + 64, 1 << 13)))


def judge(s: Suite, lz4: Lz4, got: list[tuple[int, int, int, bytes]]) -> tuple[Suite, dict[str, int]]:
    """Checks every result and returns encoder cases with a tight `dst` for a second run."""
    n = dict.fromkeys(("same", "accepted", "rejected", "end rules", "zero offset"), 0)
    fits = Suite()
    for (name, encode, data, cap, want), (status, error, read, out) in zip(s.cases, got):
        if encode:
            assert (status, error, read) == (DONE, OK, len(data)), f"{name}: {status} {error} {read}"
            # Exact capacity: liblz4 then holds the block to the end rules.
            assert lz4.unpack(out, len(data)) == data, f"{name}: liblz4 cannot read it back"
            theirs = lz4.pack(data)
            assert out == theirs, f"{name}: {len(out)} bytes, liblz4 {len(theirs)}, or different content"
            n["same"] += 1
            if len(data) <= 300_000:
                fits.encode(name, data, len(out), out)
                marks = Model(out, len(data)).marks
                # Short blocks get every smaller room, so some end inside each field.
                for cap in range(len(out)) if len(out) <= 120 else (len(out) - 1,):
                    fits.encode(name, data, cap, max(mark for mark in marks if mark[0] <= cap))
        elif want is not None:
            assert (status, error, read, out) == (DONE, OK, len(data), want), f"{name}: {status} {error}"
        else:
            model = Model(data, cap)
            expected = (DONE if model.error == OK else FAILED, model.error, model.read, bytes(model.out))
            assert (status, error, read) == expected[:3] and out == expected[3], (
                f"{name} {data[:40].hex()}: got {(status, error, read, len(out))}, "
                f"expected {(*expected[:3], len(expected[3]))}")
            # Room to spare, so liblz4 cannot refuse a block for the space at its end.
            theirs = lz4.unpack(data, len(out) + 64 if status == DONE else cap)
            if status == DONE:
                n["accepted"] += 1
                if theirs is None:
                    assert not model.follows_end_rules or not data, f"{name}: liblz4 refuses {data[:40].hex()}"
                    n["end rules"] += 1
                else:
                    assert theirs == out, f"{name}: liblz4 decodes other bytes"
            else:
                n["rejected"] += 1
                if theirs is not None:
                    assert model.zero_offset, f"{name}: liblz4 accepts {data[:40].hex()}"
                    n["zero offset"] += 1
    return fits, n


def judge_fits(fits: Suite, got: list[tuple[int, int, int, bytes]]) -> None:
    block = b""
    for (name, _, _, cap, want), (status, error, read, out) in zip(fits.cases, got):
        if isinstance(want, bytes):
            block = want
            assert (status, out) == (DONE, want), f"{name}: does not fit in {cap} bytes"
        else:
            # Stops before the sequence that does not fit, with the ones before it written.
            wrote, taken = want
            assert (status, error, read, out) == (FAILED, OUTPUT, taken, block[:wrote]), (
                f"{name} into {cap} bytes: got {(status, error, read, len(out))}, expected {(taken, wrote)}")


def run(prefix: str, level: str, folder: Path, name: str, cases: bytes) -> bytes:
    source, target = folder / f"{name}.{level}.in", folder / f"{name}.{level}.out"
    source.write_bytes(cases)
    result = subprocess.run([f"{prefix}.{level}", source, target])
    assert result.returncode == 0, f"{name} -{level}: exit {result.returncode}"
    return target.read_bytes()


def bench(prefix: str, folder: Path, lz4: Lz4, count: int) -> dict[str, tuple[float, float]]:
    """MB/s of uncompressed data, ours and liblz4's, best of 5, one thread."""
    pages = terminal_pages(count)
    size, total = len(pages[0]), len(pages) * len(pages[0])
    file = folder / "bench"
    rounds = max(5, 600_000_000 // total)   # enough to outweigh loading the pages
    results = {}

    def timed(mode: int, rounds: int) -> float:
        file.write_bytes(struct.pack("<IIII", mode, rounds, len(pages), size) + b"".join(pages))
        best = 1e9
        for _ in range(5):
            start = time.perf_counter()
            subprocess.run([f"{prefix}.O2", file], check=True)
            best = min(best, time.perf_counter() - start)
        return best

    cap = lz4.lib.LZ4_compressBound(size)
    out, back = ctypes.create_string_buffer(cap), ctypes.create_string_buffer(size)
    blocks = [lz4.pack(page) for page in pages]
    calls = {"encode": lambda: [lz4.lib.LZ4_compress_default(p, out, size, cap) for p in pages],
             "decode": lambda: [lz4.lib.LZ4_decompress_safe(b, back, len(b), size) for b in blocks]}
    for mode, (name, call) in enumerate(calls.items()):
        ours = timed(mode, rounds) - timed(mode, 0)
        best = 1e9
        for _ in range(5):
            start = time.perf_counter()
            for _ in range(rounds):
                call()
            best = min(best, time.perf_counter() - start)
        results[name] = (rounds * total / 1e6 / ours, rounds * total / 1e6 / best)
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bench", type=int, metavar="N", help="only time N terminal pages")
    args = parser.parse_args()
    lz4 = Lz4()
    scripts = ROOT / "scripts"
    source = Path(__file__).resolve().with_suffix(".npk")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        prefix = subprocess.check_output([scripts / "build.sh", "-o", tmp, source], text=True).strip()
        # Timed first, while nothing else runs.
        speed = bench(prefix, folder, lz4, args.bench or 200)
        rows = ", ".join(f"{name} {ours:,.0f} MB/s ({ours / theirs:.2f}x liblz4's {theirs:,.0f})"
                         for name, (ours, theirs) in speed.items())
        assert all(ours >= 0.25 * theirs for ours, theirs in speed.values()), f"below the 0.25x floor: {rows}"
        if args.bench:
            print(f"LZ4 Block on {args.bench:,} terminal pages, liblz4 {lz4.version}: {rows}")
            return

        rng = random.Random(SEED)
        inputs = make_inputs(rng)
        suite = Suite()
        add_round_trips(suite, lz4, inputs)
        add_damage(suite, lz4, inputs, rng, 20_000)
        cases = suite.pack()
        with ThreadPoolExecutor() as pool:
            nikos = pool.submit(subprocess.run, [scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)
            o0 = pool.submit(run, prefix, "O0", folder, "main", cases)
            result = run(prefix, "O2", folder, "main", cases)
            fits, n = judge(suite, lz4, suite.parse(result))
            second = fits.pack()
            fitted = run(prefix, "O2", folder, "fits", second)
            assert run(prefix, "O0", folder, "fits", second) == fitted, "-O0 and -O2 differ"
            judge_fits(fits, fits.parse(fitted))
            assert o0.result() == result, "-O0 and -O2 differ"
            nikos.result()

    print(
        f"WP-22 PASS against liblz4 {lz4.version}: {len(inputs)} inputs from 0 B to 16 MiB in both directions, "
        f"all {n['same']} encoded byte for byte as by LZ4_compress_default; {len(fits.cases):,} encoded "
        f"into an exact or a too small output; {n['accepted'] + n['rejected']} hand-made, cut and mutated blocks as the format model predicts "
        f"({n['accepted']} accepted, {n['end rules']} of them refused by liblz4 for its end rules; {n['rejected']} "
        f"rejected, {n['zero offset']} of them accepted by liblz4 with offset 0); -O0 == -O2; NIKOS gate passed; {rows}")


if __name__ == "__main__":
    main()
