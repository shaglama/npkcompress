#!/usr/bin/env python3
"""WP-21 (AT-CMP-17): the Zstd encoder, and the Zstd encode row of AT-CMP-23.

  wp21_zstd_enc.py           run the gate
  wp21_zstd_enc.py --bench   only time the encoder

Small inputs run at all nine levels in one shot and as a stream, cut and flushed in
many ways, at -O0 and -O2. The program under test decodes each frame with our own
decoder, and here libzstd (one-shot and streaming) and the `Model` of WP-20 do. The
model is a strict decoder written from the format document: it also refuses what
libzstd 1.5.7 lets through, and it counts what the frames use, so that a kind of
block, table or offset code no input reaches fails the gate.

Silesia and Canterbury run whole at all levels. There the second run is a stream,
which has to give the blocks of the one-shot run.
"""

from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
import argparse
import ctypes
from pathlib import Path
import random
import struct
import subprocess
import tempfile
import time

from wp19_zstd_dec import MIB16, window_size
from wp20_zstd_seq import CORPORA, Model, oracle

DONE, FAILED = 0, 1
OK, OUTPUT, WINDOW, TICKS = range(4)
ONE_SHOT, STREAM = 0, 1
# Chunk shapes, input/output: 1/1, 7/5, 4096/1000, 65536/65536, 333/all. The last one learns of the end late.
DRIPS, SMALL, PAGES, HALVES, ODD = 1, 2, 4, 8, 16
LEVELS = range(1, 10)
WINDOW_LOG = dict(zip(LEVELS, (19, 20, 21, 21, 21, 21, 21, 22, 22)))
BLOCK = 1 << 17
SEED = 0x5A535445
LIT, OFF, LEN = "literal lengths", "offsets", "match lengths"


def bound(n: int) -> int:
    return n + (n // BLOCK + 1) * 3 + 18


class Counted(Model):
    """The model, counting what a frame uses."""

    def __init__(self, data: bytes, cap: int, dictionary: bytes = b"") -> None:
        self.seen: Counter = Counter()
        self.furthest = 0
        self.too_far = self.no_gain = False
        super().__init__(data, cap, MIB16, dictionary)

    def block(self) -> int:
        head = int.from_bytes(self.data[self.pos : self.pos + 3], "little")
        self.seen["block " + ("raw", "rle", "compressed")[head >> 1 & 3]] += 1
        return super().block()

    def compressed(self, body: bytes) -> None:
        kind, form = body[0] & 3, body[0] >> 2 & 3
        self.seen["literals " + ("raw", "rle", "huffman")[kind] + f" {(1, 2, 1, 3)[form] if kind < 2 else form}"] += 1
        wide = (1, 2, 1, 3)[form] if kind < 2 else (3, 3, 4, 5)[form]
        sizes = int.from_bytes(body[:wide], "little") >> (3 if wide == 1 else 4)
        at = wide + (sizes if kind == 0 else 1 if kind == 1 else sizes >> (10, 10, 14, 18)[form])
        count = body[at]
        self.seen["sequences " + ("none" if count == 0 else "1 byte" if count < 128 else "2 bytes" if count < 255 else "3 bytes")] += 1
        if count:
            modes = body[at + (1 if count < 128 else 2 if count < 255 else 3)]
            for name, shift in ((LIT, 6), (OFF, 4), (LEN, 2)):
                self.seen[f"{name} {('predefined', 'rle', 'fse', 'repeat')[modes >> shift & 3]}"] += 1
        self.lowest = start = len(self.out)
        super().compressed(body)
        self.no_gain |= len(body) >= len(self.out) - start
        # The encoder's own rule, stricter than the format: once more than the window is out at the
        # end of a block, its matches start at most a window before that end.
        self.too_far |= len(self.out) > self.window and self.lowest < len(self.out) - self.window

    def offset(self, value: int, run: int) -> int:
        self.seen[f"offset code {min(value, 4)}{' without literals' if run == 0 else ''}"] += 1
        distance = super().offset(value, run)
        self.furthest = max(self.furthest, distance)
        if distance > len(self.out) + run:
            self.seen["match in the dictionary"] += 1
        self.seen["literals 65536 or more"] += run >= 65536
        return distance

    def match(self, offset: int, length: int, done: int) -> None:
        self.seen["match 65539 or more"] += length >= 65539
        self.lowest = min(self.lowest, done - offset)
        super().match(offset, length, done)


# Every one of these has to turn up.
WANTED = (
    *(f"block {k}" for k in ("raw", "rle", "compressed")),
    "literals raw 1", "literals raw 2", "literals raw 3", "literals rle 1", "literals rle 2",
    "literals huffman 0", "literals huffman 2", "literals huffman 3",
    *(f"sequences {k}" for k in ("none", "1 byte", "2 bytes", "3 bytes")),
    *(f"{name} {k}" for name in (LIT, OFF, LEN) for k in ("predefined", "rle", "fse", "repeat")),
    *(f"offset code {k}{s}" for k in range(1, 5) for s in ("", " without literals")),
    "literals 65536 or more", "match 65539 or more", "match in the dictionary")


class Suite:
    """The cases of one level."""

    def __init__(self, level: int) -> None:
        self.level = level
        self.cases: list[tuple] = []

    def add(self, name: str, data: bytes, kind: int, *, want: tuple[int, int] = (DONE, OK), out: bytes | None = None,
            shapes: int = 0, sync: int = 0, cap: int | None = None, window: int = 1 << 27, ticks: int = 0,
            dictionary: bytes = b"") -> None:
        if cap is None:
            cap = bound(len(data)) + (4 * (len(data) // sync + 2) if sync else 0)
        self.cases.append((f"level {self.level}, {name}", data, kind, want, out, shapes, sync, cap, window, ticks, dictionary))

    def pack(self) -> bytes:
        blob = [struct.pack("<I", len(self.cases))]
        for _, data, kind, _, _, shapes, sync, cap, window, ticks, dictionary in self.cases:
            blob += (struct.pack("<9I", kind, self.level, shapes, cap, window, ticks, sync, len(dictionary), len(data)), dictionary, data)
        return b"".join(blob)

    def check(self, result: bytes) -> list[bytes]:
        at, outputs = 0, []
        for name, data, kind, want, out, *_ in self.cases:
            status, err, held, _, n_in, n_out = struct.unpack_from("<4B2I", result, at)
            got = result[at + 12 : at + 12 + n_out]
            at += 12 + n_out
            assert (status, err) == want, f"{name}: status {status}, error {err}, wanted {want}"
            assert held == 1, f"{name}: rule {held} broken (0 counts, 2 to 6 chunk shape, 7 our decoder)"
            assert status != DONE or n_in == len(data), f"{name}: read {n_in} of {len(data)}"
            assert out is None or got == out, f"{name}: other bytes than in the first run"
            outputs.append(got)
        assert at == len(result)
        return outputs


def run_suite(suite: Suite, prefix: str, opt: str, folder: Path, tag: str) -> bytes:
    source, target = folder / f"{tag}.{suite.level}.in", folder / f"{tag}.{suite.level}.{opt}.out"
    if not source.exists():
        source.write_bytes(suite.pack())
    result = subprocess.run([f"{prefix}.{opt}", source, target])
    assert result.returncode == 0, f"level {suite.level} -{opt}: exit {result.returncode}"
    return target.read_bytes()


def make_inputs(rng: random.Random) -> list[tuple[str, bytes]]:
    """Inputs that every level gets."""
    names = ("silesia/dickens", "silesia/mozilla", "silesia/xml", "silesia/sao", "canterbury/kennedy.xls", "canterbury/ptt5")
    files = {n: (CORPORA / n).read_bytes()[:600_000] for n in names}
    text = files["silesia/dickens"]
    inputs = [(f"text {n}", text[n : 2 * n]) for n in (*range(0, 26), 40, 63, 64, 100, 255, 256, 257, 400, 1000, 3000)]
    inputs += [(f"zeros {n}", bytes(n)) for n in (1, 2, 3, 5, 31, 32, 300, 5000, BLOCK, BLOCK + 1, 3 * BLOCK)]
    inputs += [(f"random {n}", rng.randbytes(n)) for n in (1, 2, 9, 255, 256, 1000, 65791, 65792, BLOCK, BLOCK + 9)]
    # No matches: the sizes at which a literals section changes its form.
    for n in (5, 6, 7, 31, 32, 33, 1022, 1023, 1024, 1025, 4095, 4096, 16383, 16384, 16385, BLOCK - 1, BLOCK, BLOCK + 1):
        inputs.append((f"sixty letters {n}", bytes(rng.choices(range(64, 124), k=n))))
    inputs.append(("letters of 1 to 11 bits", bytes(rng.choices(range(200), [2.0 ** -min(i, 17) for i in range(200)], k=70_000))))
    for period in (1, 2, 3, 4, 5, 7, 8, 9, 31, 1000, 70_000):
        unit = rng.randbytes(period)
        inputs.append((f"period {period}", (unit * (900 // period + 3))[: max(900, period * 2 + 40)]))
    unit = rng.randbytes(BLOCK)
    # One changed byte every 50: all sequences alike. Then the same byte alone between matches.
    edited = bytearray(unit * 4)
    for i in range(BLOCK, 4 * BLOCK, 50):
        edited[i] ^= 1 + i % 255
    inputs.append(("edits at one distance", bytes(edited)))
    for step, name in ((5000, "very few"), (50, "few"), (13, "many")):
        inputs.append((f"one letter between matches, {name}", unit + b"".join(
            unit[i : i + step - 3] + b"z" for i in rng.sample(range(0, BLOCK - step, step), BLOCK // step - 1))))
    inputs.append(("a run of literals longer than 65,535", unit[:70_000] + unit[:300] + unit[70_000:BLOCK]))
    inputs.append(("a match longer than 65,538", unit[:20_000] + unit[:20_000] + unit + unit[:BLOCK]))
    inputs.append(("shortest matches", shortest_matches(rng)))
    inputs += [(f"{n} raw literals", unit[: n - 1] + bytes(300)) for n in (31, 32, 33, 4095, 4096, 4097)]
    # A fresh table names position 0, where the run starts, and a used one the end of the run before.
    inputs += [("one letter", b"q" * (BLOCK - 1) + b"x"), ("one letter again", b"q" * BLOCK + unit[:100] + b"q" * 40 + unit[100:200])]
    inputs.append(("a stored block with matches", stored_with_matches(rng)))
    inputs.append(("sequences of 64 bits and more", wide_sequences(rng)))
    inputs += [(name, data[: 2 * BLOCK + 777]) for name, data in files.items()]
    inputs.append(("changing content", b"".join(files[n][:40_000] for n in names) + unit[:50_000] + bytes(300_000) + text[:90_000]))
    return inputs


def shortest_matches(rng: random.Random) -> bytes:
    """A block that is nothing but matches of 4 bytes, at two distances in turn: with 32,766
    sequences it nearly fills the encoder's list. Two matches of 8 introduce the distances."""
    far, near = 2 * BLOCK, BLOCK + 65_532
    history = bytearray(rng.randbytes(2 * BLOCK))
    out = history + bytearray(BLOCK)
    # The distances differ by 4 modulo 8, so the byte after each match is used by no other.
    pieces = [(2 * BLOCK, far, 8), (2 * BLOCK + 8, near, 8)]
    pieces += [(at, near if turn % 2 else far, 4) for turn, at in enumerate(range(2 * BLOCK + 16, 3 * BLOCK, 4))]
    for at, distance, n in pieces:
        out[at : at + n] = out[at - distance : at - distance + n]
    for at, distance, n in pieces[:-1]:
        if out[at + n - distance] == out[at + n]:
            out[at + n - distance] ^= 0x55
    return bytes(out)


def stored_with_matches(rng: random.Random) -> bytes:
    """The second block holds two matches of 6 bytes, which save less than they cost, so it is stored.
    A decoder learns neither their offsets nor their tables, and the third block would like both."""
    blocks = [bytearray(rng.randbytes(BLOCK)) for _ in range(3)]
    blocks[1][2:8] = blocks[0][1:7]
    blocks[1][11:17] = blocks[0][8:14]  # 131,075 back
    blocks[2][23:43] = blocks[1][20:40]  # and again
    blocks[2][46:66] = blocks[1][42:62]
    return b"".join(blocks)


def wide_sequences(rng: random.Random) -> bytes:
    """Long runs of literals and long far matches between many short sequences. The rare codes take the
    most bits from their tables too, so that one sequence can fill the encoder's bit buffer."""
    history = rng.randbytes(1_100_000)
    out = bytearray(history)
    for turn in range(48):
        for _ in range(rng.randrange(180, 260)):
            back = rng.randrange(20, 60)
            out += rng.randbytes(rng.randrange(1, 4))
            out += out[-back:][: rng.randrange(6, 12)]
        out += rng.randbytes(rng.randrange(1100, 4400))
        at = rng.randrange(0, 40_000)
        out += history[at : at + rng.randrange(1100, 8400)]
    return bytes(out)


def add_inputs(s: Suite, inputs: list[tuple[str, bytes]]) -> None:
    for i, (name, data) in enumerate(inputs):
        n = len(data)
        s.add(f"{name}, one shot", data, ONE_SHOT)
        turn = (i + s.level) % 3
        if n <= 40 and s.level > 5 and turn:
            continue  # clearing the large tables for each stream is most of the time at -O0
        if n <= 40:
            shapes = DRIPS | SMALL | ODD
        elif n <= 5000:
            shapes = (DRIPS, SMALL | ODD, PAGES | ODD)[turn]
        else:
            shapes = (PAGES, HALVES, ODD)[turn]
        s.add(f"{name}, stream", data, STREAM, shapes=shapes)
        for sync in (1, 9, 100, 4096, BLOCK, BLOCK + 1):
            if n / 400 < sync < n and (n < 5000 or (i + s.level + sync) % 3 == 0):
                s.add(f"{name}, flushed every {sync}", data, STREAM, sync=sync, shapes=shapes)


def add_dictionaries(s: Suite, inputs: dict[str, bytes], rng: random.Random) -> None:
    text = inputs["silesia/dickens"]
    window = 1 << WINDOW_LOG[s.level]
    for name, dictionary, data in (
        ("1 byte", b"q", text[:500]), ("7 bytes", text[:7], text[:500]), ("8 bytes", text[:8], text[:500]),
        ("9 bytes", text[:9], text[:500]), ("the input itself", text[:3000], text[:3000]), ("all after its first byte", text[:3000], text[1:3000]),
        ("its end", text[:5000], text[4900:5000] + text[:200]), ("its start only", text[:9000], text[:60]),
        ("no input", text[:100], b""), ("runs", bytes(100), bytes(200) + b"x" + bytes(20)),
        ("two blocks", text[:90_000], text[50_000:250_000]),
    ):
        s.add(f"dictionary, {name}, one shot", data, ONE_SHOT, dictionary=dictionary)
        s.add(f"dictionary, {name}, stream", data, STREAM, dictionary=dictionary, shapes=SMALL if len(data) < 5000 else HALVES)
    # Longer than the window, and content longer than the window behind it, so that the one-shot
    # encoder moves its history too. Matches reach back almost as far as they may.
    if s.level in (1, 2, 4, 9):
        noise = rng.randbytes(window + 200_000)
        body = noise[-window + 1000 :][:200_000] + rng.randbytes(window - 150_000) + noise[-90_000:] + noise[-window:][:3000]
        for kind, how in ((ONE_SHOT, "one shot"), (STREAM, "stream")):
            s.add(f"dictionary longer than the window, {how}", body, kind, dictionary=noise)


def add_window_edges(s: Suite, rng: random.Random) -> None:
    """One copy at each distance around the largest that a block may use, which counts from its end.
    Zeros lie between, since they take no room in the encoder's tables."""
    window = 1 << WINDOW_LOG[s.level]
    noise = rng.randbytes(40_000)
    for name, distance in (("inside", window - 40_000), ("half outside", window - 20_000), ("outside", window), ("beyond", window + 1)):
        data = bytearray(window + 2 * BLOCK)
        for at in (len(data) - 40_000 - distance, len(data) - 40_000):
            data[at : at + 40_000] = noise
        data = bytes(data)
        for kind, how in ((ONE_SHOT, "one shot"), (STREAM, "stream")):
            s.add(f"copy from {name} the window, {how}", data, kind)
    # A copy that runs on into the last block, from a place that only the block before may use.
    # There the recent offsets still name it: the last one, and after a near match the one before.
    data, distance, edge = bytearray(window + 2 * BLOCK), window - 60_000, window + BLOCK
    data[BLOCK + 40_000 : BLOCK + 70_000] = noise[:30_000]
    for at, back, n in ((edge - 20_000, distance, 20_040), (edge + 60, 20_060, 100), (edge + 160, distance, 500), (edge + 680, distance, 500)):
        data[at : at + n] = data[at - back : at - back + n]
    for at in (edge + 40, edge + 660):
        data[at : at + 20] = rng.randbytes(20)
    for kind, how in ((ONE_SHOT, "one shot"), (STREAM, "stream")):
        s.add(f"recent offsets that leave the window, {how}", bytes(data), kind)


    # The last bytes of history once the streaming encoder has moved it to the front: an offset of 16
    # is still in use, and the block starts with the 16 bytes that lay there before the move.
    moved = window + max(window // 4, BLOCK)
    data = bytearray(moved + BLOCK)
    data[window - 16 : window] = data[moved : moved + 16] = noise[:16]
    data[moved - 1600 : moved] = noise[16:32] * 100
    data[moved + 16 : moved + 100] = noise[32:116]
    for kind, how in ((ONE_SHOT, "one shot"), (STREAM, "stream")):
        s.add(f"the block after a move of the window, {how}", bytes(data), kind)


def add_limits(s: Suite, first: list[tuple[str, bytes, bytes, bytes]]) -> None:
    """Room for exactly the frame, or a byte less, and the same with ticks."""
    for name, data, dictionary, frame in first:
        kw = {"dictionary": dictionary}
        s.add(f"{name}, exact room", data, ONE_SHOT, out=frame, cap=len(frame), **kw)
        s.add(f"{name}, a byte short", data, ONE_SHOT, want=(FAILED, OUTPUT), cap=len(frame) - 1, **kw)
        s.add(f"{name}, exact ticks", data, ONE_SHOT, out=frame, ticks=len(data) + len(frame), **kw)
        s.add(f"{name}, a tick short", data, ONE_SHOT, want=(FAILED, TICKS), ticks=len(data) + len(frame) - 1, **kw)
        s.add(f"{name}, stream, few ticks", data, STREAM, want=(FAILED, TICKS), ticks=len(data) + 5, **kw)


def judge(case: tuple) -> tuple[Counter, int]:
    """One frame through libzstd's two decoders and the model, and its header."""
    name, data, kind, level, dictionary, frame = case
    lib = oracle()
    assert lib.one_shot(frame, len(data), dictionary) == data, f"{name}: libzstd decodes it to something else"
    assert lib.streaming(frame, len(data), dictionary) == data, f"{name}: libzstd's streaming decoder differs"
    m = Counted(frame, len(data), dictionary)
    assert not m.codes and m.out == data and m.pos == len(frame), f"{name}: the model gives {m.codes}, {len(m.out)} bytes"
    assert not m.too_far, f"{name}: a match from more than a window before the end of its block"
    assert not m.no_gain or not data, f"{name}: a compressed block that is no smaller than its content"
    size, descriptor = 1 << WINDOW_LOG[level], frame[4]
    assert descriptor & 4 and not descriptor & 3, f"{name}: descriptor {descriptor:#x}"
    if kind == ONE_SHOT:
        assert m.size == len(data) and m.window == min(size, len(data)), f"{name}: size {m.size}, window {m.window}"
        assert descriptor >> 6 == (len(data) >= 256) + (len(data) >= 65792), f"{name}: a longer size field than needed"
        assert len(frame) <= bound(len(data)), f"{name}: {len(frame)} bytes, above the bound"
    else:
        assert descriptor == 4 and window_size(frame[5]) == size, f"{name}: header {frame[:6].hex()}"
    return m.seen, m.furthest


def corpus_job(prefix: str, folder: Path, level: int, path: Path) -> tuple[int, int, int]:
    """Bytes at this level, ours and libzstd's, for one whole file."""
    out = folder / f"{path.name}.{level}"
    result = subprocess.run([f"{prefix}.O2", str(level), path, out])
    assert result.returncode == 0, f"{path.name}, level {level}: exit {result.returncode}"
    data, frame, lib = path.read_bytes(), out.read_bytes(), oracle().lib
    out.unlink()
    back = ctypes.create_string_buffer(max(len(data), 1))
    n = lib.ZSTD_decompress(back, len(data), frame, len(frame))
    assert n == len(data) and memoryview(back).cast("B")[:n] == data, f"{path.name}, level {level}: libzstd differs"
    packed = ctypes.create_string_buffer(lib.ZSTD_compressBound(len(data)))
    return level, len(frame), lib.ZSTD_compress(packed, len(packed), data, len(data), level)


def far_job(prefix: str, folder: Path, level: int, data: bytes) -> None:
    """Content that crosses 4 GiB. The streaming decoder of libzstd reads it."""
    source, target = folder / f"far.{level}.in", folder / f"far.{level}"
    source.write_bytes(data)
    subprocess.run([f"{prefix}.O2", str(level), source, target, "far"], check=True)
    result = subprocess.Popen(["zstd", "-dc", target], stdout=subprocess.PIPE)
    left = (1 << 32) - 200_000
    zeros = bytes(1 << 20)
    while left:
        piece = result.stdout.read(min(left, 1 << 20))
        assert piece and piece == zeros[: len(piece)], f"level {level}: the zeros before 4 GiB differ"
        left -= len(piece)
    assert result.stdout.read() == data and result.wait() == 0, f"level {level}: content across 4 GiB differs"


def bench(prefix: str, folder: Path) -> tuple[str, float]:
    """MB/s of content on Silesia files, best of 3, one thread, and the gated ratio of level 3."""
    data = b"".join((CORPORA / "silesia" / name).read_bytes()[: 4 << 20] for name in ("dickens", "mozilla", "nci", "samba"))
    lib = oracle().lib
    packed = ctypes.create_string_buffer(lib.ZSTD_compressBound(len(data)))

    def best(call) -> float:
        times = []
        for _ in range(3):
            start = time.perf_counter()
            call()
            times.append(time.perf_counter() - start)
        return min(times)

    rows, gated = [], 0.0
    for name, mode, level, rounds in (("level 3", 0, 3, 4), ("level 3 in 64 KiB steps", 1, 3, 4), ("level 1", 0, 1, 4), ("level 9", 0, 9, 1)):
        file, times = folder / "bench", []
        for count in (0, rounds):
            file.write_bytes(struct.pack("<III", mode, level, count) + data)
            times.append(best(lambda: subprocess.run([f"{prefix}.O2", file], check=True)))
        ours = rounds * len(data) / 1e6 / (times[1] - times[0])
        theirs = len(data) / 1e6 / best(lambda: lib.ZSTD_compress(packed, len(packed), data, len(data), level))
        rows.append(f"{name} {ours:,.0f} MB/s ({ours / theirs:.2f}x libzstd's {theirs:,.0f})")
        gated = gated or ours / theirs
    return ", ".join(rows), gated


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bench", action="store_true", help="only time the encoder")
    args = parser.parse_args()
    here = Path(__file__).resolve()
    scripts = here.parents[1] / "scripts"
    lib = oracle().lib
    lib.ZSTD_compressBound.restype = lib.ZSTD_compress.restype = lib.ZSTD_decompress.restype = ctypes.c_size_t
    lib.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
    lib.ZSTD_compress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
    lib.ZSTD_decompress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]

    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        prefix = subprocess.check_output([scripts / "build.sh", "-o", tmp, here.with_suffix(".npk")], text=True).strip()
        rows, ratio = bench(prefix, folder)  # before anything else runs
        assert ratio >= 0.25, f"below the 0.25x floor: {rows}"
        if args.bench:
            print(rows)
            return

        rng = random.Random(SEED)
        inputs = make_inputs(rng)
        suites = {}
        for level in LEVELS:
            s = suites[level] = Suite(level)
            add_inputs(s, inputs)
            add_dictionaries(s, dict(inputs), random.Random(SEED + level))
            add_window_edges(s, random.Random(SEED - level))

        # The unit checks, the static analysis, the batches and the corpora do not depend on each other.
        with ThreadPoolExecutor(6) as pool, ThreadPoolExecutor(1) as aside, ProcessPoolExecutor(4) as judges:
            nikos = aside.submit(subprocess.run, [scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)
            units = [pool.submit(subprocess.run, [f"{prefix}.{opt}"], check=True) for opt in ("O0", "O2")]
            runs = {(level, opt): pool.submit(run_suite, suites[level], prefix, opt, folder, "main")
                    for opt in ("O2", "O0") for level in reversed(LEVELS)}
            corpora = {name: sorted((CORPORA / name).iterdir()) for name in ("silesia", "canterbury")}
            files = {name: [pool.submit(corpus_job, prefix, folder, level, path) for level in reversed(LEVELS) for path in paths]
                     for name, paths in corpora.items()}
            crossing = (CORPORA / "silesia/samba").read_bytes()[:800_000]
            far = [pool.submit(far_job, prefix, folder, level, crossing) for level in (1, 6)]

            frames, limits = [], {}
            for level, s in suites.items():
                outputs = s.check(runs[level, "O2"].result())
                frames += [(c[0], c[1], c[2], level, c[10], out) for c, out in zip(s.cases, outputs)]
                t = limits[level] = Suite(level)
                chosen = [(c[0], c[1], c[10], out) for c, out in zip(s.cases, outputs)
                          if c[2] == ONE_SHOT and any(k in c[0] for k in ("text 1000", "text 3000", "two blocks", "xml", "random 1000", "zeros 300,", "letter again"))]
                add_limits(t, chosen)
            seen, furthest = Counter(), 0
            for counts, distance in judges.map(judge, frames, chunksize=8):
                seen += counts
                furthest = max(furthest, distance)
            missing = [w for w in WANTED if not seen[w]]
            assert not missing, f"no input reaches: {missing}"
            assert furthest >= (1 << 22) - 1000, f"the furthest match is {furthest} back"
            length = {name: len(frame) for name, *_, frame in frames}
            for level, how in ((level, how) for level in LEVELS for how in ("one shot", "stream")):
                known = length[f"level {level}, dictionary, all after its first byte, {how}"]
                assert known < 40, f"level {level}, {how}: {known} bytes for content that the dictionary holds"
                whole, half, none, beyond = (length[f"level {level}, copy from {k} the window, {how}"]
                                             for k in ("inside", "half outside", "outside", "beyond"))
                assert whole + 19_900 < half < none - 19_900 and none <= beyond <= none + 1, (level, how, whole, half, none, beyond)

            for level, t in limits.items():
                result = run_suite(t, prefix, "O2", folder, "limits")
                t.check(result)
                assert run_suite(t, prefix, "O0", folder, "limits") == result, f"level {level}: -O0 and -O2 differ at the limits"
            for level in LEVELS:
                assert runs[level, "O0"].result() == runs[level, "O2"].result(), f"level {level}: -O0 and -O2 differ"
            totals = {name: {level: [0, 0] for level in LEVELS} for name in files}
            for name, jobs in files.items():
                for job in jobs:
                    level, ours, theirs = job.result()
                    totals[name][level][0] += ours
                    totals[name][level][1] += theirs
            for job in units + far:
                job.result()
            nikos.result()

    size = {level: ours / theirs - 1 for level, (ours, theirs) in totals["silesia"].items()}
    table = ", ".join(f"{level}: {ours / 1e6:.1f} MB ({size[level]:+.1%})" for level, (ours, _) in totals["silesia"].items())
    assert size[3] <= 0.25, f"level 3 is more than 25% larger than zstd -3: {table}"
    # Ours alone: every level near the reference, and better than the one before. Both sides are
    # deterministic, so there is little slack. It is there to notice a search that misses matches.
    assert all(size[level] < (0.05 if level == 3 else 0.01) for level in LEVELS), f"a level strays from the reference: {table}"
    sums = [ours for ours, _ in totals["silesia"].values()]
    assert sums == sorted(sums, reverse=True), f"a level is worse than the one before: {table}"
    cases = sum(len(s.cases) for s in (*suites.values(), *limits.values()))
    print(f"AT-CMP-17 (WP-21) PASS: {cases:,} batch cases at 9 levels, whole, cut, flushed and with dictionaries; {len(frames):,} "
          f"frames read by our decoder, by libzstd {oracle().version} and by the format model, which met {len(WANTED)} of {len(WANTED)} "
          f"features; Silesia and Canterbury whole, one shot and stream alike; content across 4 GiB; -O0 == -O2; NIKOS gate "
          f"passed. Silesia against libzstd, by level: {table}. {rows}")


if __name__ == "__main__":
    main()
