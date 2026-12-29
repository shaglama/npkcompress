#!/usr/bin/env python3
"""WP-20 (AT-CMP-16): Zstd sequences, repeat offsets and raw-content dictionaries,
and the Zstd decode row of AT-CMP-23.

  wp20_zstd_seq.py                       run the gate
  wp20_zstd_seq.py --bench               only time the decoder
  wp20_zstd_seq.py --make-corpus SOURCE  fill the cache from a checkout of facebook/zstd

Frames come from four places: this script's own sequence encoder, libzstd with
many parameters and dictionaries, facebook/zstd's decodecorpus (the seeds are in
CORPUS_SETS) and its golden files. Every frame runs whole, in chunks and one-shot
at -O0 and -O2 through the runner of WP-19. What each must give comes from
`Model`, a slow second decoder written from the format document, and from libzstd.

Formatted dictionaries (0xEC30A437) are deferred, and so are the decodecorpus
frames that use one.
"""

import argparse
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
import ctypes
from compression import zstd
import hashlib
from itertools import product
from pathlib import Path
import random
import shutil
import struct
import subprocess
import tempfile
import time

from wp18_fse_huf import (
    LL_BASE, LL_DEFAULT_NORM, LL_EXTRA, ML_BASE, ML_DEFAULT_NORM, ML_EXTRA, OF_DEFAULT_NORM,
    load_corpora, ref_build_fse_dtable, ref_read_ncount)
from wp19_zstd_dec import (
    BACKWARD, BEFORE_START, BIG, BLOCK_SIZE, BLOCK_TYPE, BOMB, C1, C4096, C7, C65536, CHECKSUM, CONTENT_SIZE, DICTIONARY,
    DONE, FAILED, FINISH, FSE_TABLE, HEADER, MAGIC, MAX_BLOCK, MEMBERS, MIB16, OK, ONESHOT, OUTPUT, OVERSUBSCRIBED,
    REP_ZERO, TICKS, TRUNCATED, UNSUPPORTED, WINDOW,
    ALL, Oracle, Suite, block, comp_block, frame, one_bit_literals, plain_literals, raw_block, rle_block, skippable,
    window_size)

SEED = 0x5A535132
CORPORA = Path.home() / ".cache/npkcompress/corpora"

# decodecorpus of facebook/zstd 9943ea1f (2026-12-21): seed, frames, options.
CORPUS_SETS = ((20, 300, "--max-content-size-log=17"), (21, 60, ""), (22, 600, "--max-content-size-log=12"))
CORPUS_SHA = "576341f71f9efbff3fb08e44fa16923bb68347d324a02861e77d32f46b5a6623"
GOLDEN_GOOD = {"block-128k", "empty-block", "rle-first-block", "zeroSeq_2B"}
GOLDEN_BAD = {
    "huf_weights_symbol12": FSE_TABLE, "huf_weights_symbol20": FSE_TABLE, "off0.bin": REP_ZERO,
    "truncated_fse_huffman_weights": FSE_TABLE, "truncated_fse_sequence_table": FSE_TABLE,
    "truncated_huff_state": BACKWARD, "zeroSeq_extraneous": HEADER}

LL, OF, ML = range(3)
KINDS = ((LL_DEFAULT_NORM, 6, 35, 9), (OF_DEFAULT_NORM, 5, 31, 8), (ML_DEFAULT_NORM, 6, 52, 9))
REF_KIND = (0, 1, 2)
DICT_MAGIC = b"\x37\xa4\x30\xec"


class Bad(Exception):
    """`codes`: the errors our decoder may give. `lenient`: libzstd 1.5.7 may
    accept this, because of a limit of ours or a rule it does not enforce."""

    def __init__(self, *codes: int, lenient: bool = False) -> None:
        super().__init__(codes)
        self.codes, self.lenient = codes, lenient


HUF_ERRORS = (HEADER, BACKWARD, OVERSUBSCRIBED, FSE_TABLE)


class Bits:
    """A backward bitstream: the last byte's highest set bit starts it."""

    def __init__(self, data: bytes) -> None:
        if not data or not data[-1]:
            raise Bad(BACKWARD)
        self.text = bin(int.from_bytes(data, "little"))[3:]
        self.at = 0

    def read(self, n: int) -> int:
        if self.at + n > len(self.text):
            raise Bad(BACKWARD)
        self.at += n
        return int(self.text[self.at - n : self.at] or "0", 2)

    def left(self) -> int:
        return len(self.text) - self.at


def read_table(kind: int, data: bytes, max_symbol: int, max_log: int) -> tuple[list, int, int]:
    """An FSE table description: (table, accuracy log, bytes used)."""
    try:
        log, norm, used = ref_read_ncount(data, max_symbol, max_log)
    except AssertionError:
        raise Bad(FSE_TABLE, lenient=True) from None
    if used > len(data):
        raise Bad(FSE_TABLE, lenient=True)
    return ref_build_fse_dtable(kind, log, norm), log, used


class Model:
    """Decodes a stream of frames as the format document describes it."""

    def __init__(self, data: bytes, cap: int, win: int = MIB16, dictionary: bytes = b"") -> None:
        self.data, self.cap, self.win, self.dictionary = data, cap, win, dictionary
        self.pos, self.out, self.err = 0, bytearray(), OK
        self.codes: tuple[int, ...] = ()
        self.lenient = False
        self.edge = False  # a match read the dictionary when exactly Window_Size bytes were out
        try:
            self.frame()
            while self.more():
                self.frame()
        except Bad as e:
            self.codes, self.lenient = e.codes, e.lenient

    def more(self) -> bool:
        magic = self.data[self.pos : self.pos + 4]
        return magic == MAGIC or (len(magic) == 4 and magic[0] >> 4 == 5 and magic[1:] == b"\x2a\x4d\x18")

    def take(self, n: int) -> bytes:
        if n > len(self.data) - self.pos:
            raise Bad(TRUNCATED)
        self.pos += n
        return self.data[self.pos - n : self.pos]

    def number(self, n: int) -> int:
        return int.from_bytes(self.take(n), "little")

    def frame(self) -> None:
        skip = self.more() and self.data[self.pos : self.pos + 4] != MAGIC
        if not self.more() and len(self.data) - self.pos >= 4:
            raise Bad(HEADER)
        self.take(4)
        if skip:
            self.take(self.number(4))
            return
        d = self.number(1)
        single = d >> 5 & 1
        rest = self.take((1 - single) + (0, 1, 2, 4)[d & 3] + (single if d >> 6 == 0 else 1 << (d >> 6)))
        if d & 8:
            raise Bad(HEADER)
        self.window = 0 if single else window_size(rest[0])
        rest = rest[1 - single :]
        ident, size = rest[: (0, 1, 2, 4)[d & 3]], rest[(0, 1, 2, 4)[d & 3] :]
        self.size = int.from_bytes(size, "little") + (256 if len(size) == 2 else 0) if size else None
        if single:
            self.window = self.size
        if self.window > self.win:
            raise Bad(WINDOW, lenient=True)
        if any(ident):
            raise Bad(DICTIONARY)
        if self.dictionary[:4] == DICT_MAGIC and len(self.dictionary) >= 8:
            raise Bad(UNSUPPORTED, lenient=True)
        if self.size is not None and self.size > self.cap - len(self.out):
            raise Bad(OUTPUT, lenient=True)
        self.start = len(self.out)
        self.block_max = min(self.window, MAX_BLOCK)
        self.tree: tuple[int, list] | None = None
        self.tables: list = [None] * 3
        self.reps = [1, 4, 8]
        while not self.block():
            pass
        if self.size is not None and len(self.out) - self.start != self.size:
            raise Bad(CONTENT_SIZE)
        if d & 4 and self.take(4) != oracle().checksum(bytes(self.out[self.start :])):
            raise Bad(CHECKSUM)

    def room(self) -> tuple[int, int]:
        """Bytes the current block may still write, and the error for one more."""
        room, err = self.block_max - (len(self.out) - self.block_start), BLOCK_SIZE
        if self.size is not None and self.size - (len(self.out) - self.start) < room:
            room, err = self.size - (len(self.out) - self.start), CONTENT_SIZE
        if self.cap - len(self.out) < room:
            room, err = self.cap - len(self.out), OUTPUT
        return room, err

    def need(self, n: int) -> None:
        # One run can break several limits. The decoder names the first of these.
        if n > self.block_max - (len(self.out) - self.block_start):
            raise Bad(BLOCK_SIZE)
        if self.size is not None and n > self.size - (len(self.out) - self.start):
            raise Bad(CONTENT_SIZE)
        if n > self.cap - len(self.out):
            raise Bad(OUTPUT, lenient=True)

    def block(self) -> int:
        head = self.number(3)
        last, kind, size = head & 1, head >> 1 & 3, head >> 3
        self.block_start = len(self.out)
        if size > self.block_max:
            raise Bad(BLOCK_SIZE)
        if kind == 3:
            raise Bad(BLOCK_TYPE)
        if kind == 2:
            self.compressed(self.take(size))
            return last
        self.need(size)
        if kind == 1:
            self.out += self.take(1) * size
        else:
            self.out += self.data[self.pos : self.pos + size]
            self.take(size)
        return last

    def compressed(self, body: bytes) -> None:
        if not body:
            raise Bad(HEADER, lenient=True)  # libzstd's streaming decoder passes over an empty block
        kind, form = body[0] & 3, body[0] >> 2 & 3
        if kind < 2:
            wide = (1, 2, 1, 3)[form]
            regen = int.from_bytes(body[:wide], "little") >> (3 if wide == 1 else 4)
            stored = regen if kind == 0 else 1
        else:
            wide, width = ((3, 10), (3, 10), (4, 14), (5, 18))[form]
            sizes = int.from_bytes(body[:wide], "little") >> 4
            regen, stored = sizes & (1 << width) - 1, sizes >> width
        if wide + stored > len(body):
            raise Bad(HEADER)
        self.need(regen)
        part, rest = body[wide : wide + stored], body[wide + stored :]
        if kind == 0:
            literals = part
        elif kind == 1:
            literals = part * regen
        else:
            literals = self.huffman(part, regen, form != 0, kind == 3)

        # Sequences_Section
        if not rest:
            raise Bad(HEADER)
        count, pos = rest[0], 1
        if count >= 128:
            wide = 2 if count < 255 else 3
            if len(rest) < wide:
                raise Bad(HEADER)
            count = (count - 128 << 8) + rest[1] if wide == 2 else int.from_bytes(rest[1:3], "little") + 0x7F00
            pos = wide
        if count == 0:
            if pos != len(rest):
                raise Bad(HEADER)
            self.out += literals
            return
        if pos == len(rest) or rest[pos] & 3:
            raise Bad(HEADER)
        modes = [rest[pos] >> shift & 3 for shift in (6, 4, 2)]
        pos += 1
        if any(mode == 3 and table is None for mode, table in zip(modes, self.tables)):
            raise Bad(FSE_TABLE)
        for field, mode in enumerate(modes):
            norm, log, max_symbol, max_log = KINDS[field]
            if mode == 0:
                self.tables[field] = ref_build_fse_dtable(REF_KIND[field], log, norm), log
            elif mode == 1:
                if pos >= len(rest) or rest[pos] > max_symbol:
                    raise Bad(FSE_TABLE)
                self.tables[field] = [rle_entry(field, rest[pos])], 0
                pos += 1
            elif mode == 2:
                table, log, used = read_table(REF_KIND[field], rest[pos:], max_symbol, max_log)
                self.tables[field] = table, log
                pos += used
        bits = Bits(rest[pos:])
        states = [bits.read(log) for _, log in self.tables]
        taken = 0
        room, room_err = self.room()
        room -= len(literals)
        for i in range(count, 0, -1):
            ll, of, ml = (table[state] for (table, _), state in zip(self.tables, states))
            value = of[3] + bits.read(of[4])
            length = ml[3] + bits.read(ml[4])
            run = ll[3] + bits.read(ll[4])
            if i > 1:
                states[LL] = ll[0] + bits.read(ll[2])
                states[ML] = ml[0] + bits.read(ml[2])
                states[OF] = of[0] + bits.read(of[2])
            elif bits.left():
                raise Bad(BACKWARD)
            offset = self.offset(value, run)
            if run > len(literals) - taken:
                raise Bad(HEADER)
            if length > room:
                raise Bad(room_err, lenient=room_err == OUTPUT)
            room -= length
            done = len(self.out) - self.start + run
            if offset > done + len(self.dictionary):
                raise Bad(BEFORE_START)
            if offset > self.window and (done > self.window or offset <= done):
                raise Bad(BEFORE_START, lenient=True)
            self.edge |= offset > done == self.window
            self.out += literals[taken : taken + run]
            taken += run
            self.match(offset, length, done)
        self.out += literals[taken:]

    def offset(self, value: int, run: int) -> int:
        """Offset_Value to offset, updating the repeat offsets."""
        a, b, c = self.reps
        if value > 3:
            self.reps = [value - 3, a, b]
        else:
            which = value + (run == 0)
            if which == 2:
                self.reps = [b, a, c]
            elif which > 2:
                self.reps = [c if which == 3 else a - 1, a, b]
                if self.reps[0] == 0:
                    raise Bad(REP_ZERO)
        return self.reps[0]

    def match(self, offset: int, length: int, done: int) -> None:
        early = min(max(offset - done, 0), length)
        if early:
            at = len(self.dictionary) - (offset - done)
            self.out += self.dictionary[at : at + early]
            length -= early
        while length:
            piece = self.out[len(self.out) - offset :][:length]
            self.out += piece
            length -= len(piece)

    def huffman(self, part: bytes, regen: int, four: bool, treeless: bool) -> bytes:
        if treeless:
            if self.tree is None:
                raise Bad(HEADER)
        else:
            self.tree, used = huffman_tree(part)
            part = part[used:]
        deep, codes = self.tree
        streams, sizes = [part], [regen]
        if four:
            if len(part) < 10:
                raise Bad(BACKWARD)
            if regen < 6:
                raise Bad(HEADER)
            cuts = [6]
            for i in range(3):
                cuts.append(cuts[-1] + int.from_bytes(part[2 * i : 2 * i + 2], "little"))
            if cuts[-1] >= len(part):
                raise Bad(BACKWARD)
            streams = [part[a:b] for a, b in zip(cuts, cuts[1:] + [len(part)])]
            each = (regen + 3) // 4
            sizes = [each] * 3 + [regen - 3 * each]
        out = bytearray()
        for stream, size in zip(streams, sizes):
            # libzstd 1.5.7 does not check how each of four streams ends, and it decodes symbols in
            # pairs and lets the last pair of a single stream end anywhere. Later versions check both.
            if not stream or not stream[-1]:
                raise Bad(BACKWARD, lenient=four)
            bits = Bits(stream)
            text, at, i = bits.text + "0" * deep, 0, 0
            for i in range(size):
                if at > len(bits.text):
                    break
                symbol, width = codes[int(text[at : at + deep], 2)]
                out.append(symbol)
                at += width
            if at != len(bits.text):
                raise Bad(BACKWARD, lenient=four or i >= size - 2 and len(bits.text) - at < deep)
        return bytes(out)


def rle_entry(field: int, symbol: int) -> tuple[int, int, int, int, int]:
    base = (LL_BASE, None, ML_BASE)[field]
    extra = (LL_EXTRA, None, ML_EXTRA)[field]
    return (0, symbol, 0, 1 << symbol, symbol) if field == OF else (0, symbol, 0, base[symbol], extra[symbol])


def huffman_tree(part: bytes) -> tuple[tuple[int, list], int]:
    """Huffman_Tree_Description: (code length limit, lookup by the next bits) and its size."""
    if not part:
        raise Bad(*HUF_ERRORS)
    head = part[0]
    weights: list[int] = []
    if head >= 128:
        used = 1 + (head - 127 + 1) // 2
        if used > len(part):
            raise Bad(*HUF_ERRORS)
        for b in part[1:used]:
            weights += (b >> 4, b & 15)
        weights = weights[: head - 127]
    else:
        used = 1 + head
        if used > len(part):
            raise Bad(*HUF_ERRORS)
        try:
            table, log, at = read_table(3, part[1:used], 11, 6)
        except Bad:
            raise Bad(*HUF_ERRORS, lenient=True) from None
        try:
            bits = Bits(part[1 + at : used])
            states = [bits.read(log), bits.read(log)]
        except Bad:
            raise Bad(*HUF_ERRORS) from None
        # Two states take turns until one of them would need bits that are not there.
        while True:
            base, symbol, width, _, _ = table[states[0]]
            weights.append(symbol)
            if width > bits.left():
                weights.append(table[states[1]][1])
                break
            states = [states[1], base + bits.read(width)]
            if len(weights) > 255:
                break
        if len(weights) > 255:
            raise Bad(OVERSUBSCRIBED)
    total = sum(1 << w >> 1 for w in weights)
    if max(weights) > 11 or total == 0 or total.bit_length() > 11:
        raise Bad(OVERSUBSCRIBED)
    deep = total.bit_length()
    rest = (1 << deep) - total
    if rest & rest - 1:
        raise Bad(OVERSUBSCRIBED)
    weights.append(rest.bit_length())
    if weights.count(1) < 2:
        raise Bad(OVERSUBSCRIBED)
    codes: list[tuple[int, int]] = []
    for w in range(1, deep + 1):
        for symbol, weight in enumerate(weights):
            if weight == w:
                codes += [(symbol, deep + 1 - w)] * (1 << w - 1)
    return (deep, codes), used


_ORACLE: list[Oracle] = []


def oracle() -> Oracle:
    if not _ORACLE:
        _ORACLE.append(Oracle())
    return _ORACLE[0]


# ---- A sequence encoder, for frames that no real encoder would write. ----

def write_ncount(norm: list[int], log: int) -> bytes:
    """An FSE table description."""
    text, size = log - 5, 4

    def put(value: int, n: int) -> None:
        nonlocal text, size
        text |= value << size
        size += n

    left, half, width, i, zero = (1 << log) + 1, 1 << log, log + 1, 0, False
    while left > 1:
        if zero:
            first = i
            while norm[i] == 0:
                i += 1
            for _ in range((i - first) // 3):
                put(3, 2)
            put((i - first) % 3, 2)
        count, small = norm[i] + 1, 2 * half - 1 - left
        zero = norm[i] == 0
        left -= abs(norm[i])
        i += 1
        if count < small:
            put(count, width - 1)
        else:
            put(count + small if count >= half else count, width)
        while left < half and half > 1:
            half >>= 1
            width -= 1
    return text.to_bytes((size + 7) // 8, "little")


def make_norm(rng: random.Random, used: set[int], log: int) -> list[int]:
    """Random probabilities that give every symbol in `used` at least one state."""
    used = used if len(used) > 1 else used | {min(used) + 1 if min(used) < 31 else 0}  # a table needs two
    norm = [0] * (max(used) + 1)
    for s in used:
        norm[s] = rng.choice((-1, 1))
    for s in range(len(norm)):
        if not norm[s] and rng.random() < 0.1 and sum(map(abs, norm)) < 1 << log:
            norm[s] = -1
    spare = (1 << log) - sum(map(abs, norm))
    assert spare >= 0
    while spare:
        n = rng.randint(1, spare)
        s = rng.choice(sorted(used))
        norm[s] = abs(norm[s]) + n
        spare -= n
    return norm


def code(field: int, value: int) -> tuple[int, int, int]:
    """(symbol, extra bits value, extra bits)."""
    if field == OF:
        n = value.bit_length() - 1
        return n, value - (1 << n), n
    base, extra = (LL_BASE, LL_EXTRA) if field == LL else (ML_BASE, ML_EXTRA)
    symbol = max(s for s, b in enumerate(base) if b <= value)
    return symbol, value - base[symbol], extra[symbol]


class Sequences:
    """Writes the Sequences_Sections of one frame. A sequence is
    (literals, Offset_Value, match length), and Offset_Value 1..3 repeats."""

    def __init__(self) -> None:
        self.tables: list = [None] * 3

    def section(self, seqs: list[tuple[int, int, int]], modes=("pre", "pre", "pre"), *, count_form: int = 0,
                bits=lambda text: text, reserved: int = 0) -> bytes:
        n = len(seqs)
        form = count_form or (1 if n < 128 else 2 if n < 0x7F00 else 3)
        head = bytes([n]) if form == 1 else bytes([128 + (n >> 8), n & 255]) if form == 2 \
            else b"\xff" + (n - 0x7F00).to_bytes(2, "little")
        codes = [[code(field, seq[field]) for seq in seqs] for field in range(3)]
        numbers, tables = [], b""
        for field, mode in enumerate(modes):
            norm, log, _, _ = KINDS[field]
            if mode == "pre":
                self.tables[field] = ref_build_fse_dtable(REF_KIND[field], log, norm), log
            elif mode == "rle":
                symbol = codes[field][0][0]
                assert all(c[0] == symbol for c in codes[field])
                self.tables[field] = [rle_entry(field, symbol)], 0
                tables += bytes([symbol])
            elif mode != "rep":
                norm, log = mode
                self.tables[field] = ref_build_fse_dtable(REF_KIND[field], log, norm), log
                tables += write_ncount(norm, log)
            numbers.append({"pre": 0, "rle": 1, "rep": 3}.get(mode, 2) if isinstance(mode, str) else 2)
        # Backward from the last sequence: each state must lead to the next one.
        states = [[next(s for s, e in enumerate(self.tables[f][0]) if e[1] == codes[f][-1][0])] for f in range(3)]
        moves: list[list[tuple[int, int]]] = [[], [], []]
        for f in range(3):
            by_symbol: dict[int, list[int]] = {}
            for s, e in enumerate(self.tables[f][0]):
                by_symbol.setdefault(e[1], []).append(s)
            for i in range(n - 2, -1, -1):
                after = states[f][-1]
                for s in by_symbol[codes[f][i][0]]:
                    base, _, width, _, _ = self.tables[f][0][s]
                    if base <= after < base + (1 << width):
                        states[f].append(s)
                        moves[f].append((after - base, width))
                        break
                else:
                    raise AssertionError("no state")
        for f in range(3):
            states[f].reverse()
            moves[f].reverse()
        text = [(states[f][0], self.tables[f][1]) for f in range(3)]
        for i in range(n):
            text += [codes[f][i][1:] for f in (OF, ML, LL)]
            if i < n - 1:
                text += [moves[f][i] for f in (LL, ML, OF)]
        stream = bits("".join(format(value, f"0{width}b") for value, width in text if width))
        packed = int("1" + stream, 2).to_bytes(len(stream) // 8 + 1, "little")
        return head + bytes([numbers[LL] << 6 | numbers[OF] << 4 | numbers[ML] << 2 | reserved]) + tables + packed

    def block(self, literals: bytes, seqs: list[tuple[int, int, int]], *args, last: bool = False, **kw) -> bytes:
        return comp_block(pack_literals(literals) + self.section(seqs, *args, **kw), last)


def pack_literals(data: bytes) -> bytes:
    return plain_literals(0, len(data), data, 0 if len(data) < 32 else 1 if len(data) < 4096 else 3)


class Maker:
    """Adds hand-made streams. The model and libzstd have to agree on each."""

    def __init__(self, suite: Suite) -> None:
        self.s = suite
        self.rng = random.Random(SEED)
        self.seeds: list[tuple[bytes, bytes]] = []
        self.refused: dict[int, int] = {}

    def ok(self, name: str, stream: bytes, *, dictionary: bytes = b"", keep: bool = False, flags: int | None = None,
           **kw) -> bytes:
        m = Model(stream, 1 << 24, dictionary=dictionary)
        assert not m.codes and m.pos == len(stream), f"{name}: the model gives {m.codes}"
        out = bytes(m.out)
        if flags is None:
            flags = ALL if len(out) <= 8192 else BIG
        if m.edge:
            # RFC 8878 section 5 allows this ("less than or equal to Window_Size"), and so do we.
            # The format document has said "less than" since 0.4.6: libzstd 1.5.7 refuses such a
            # match in its streaming decoder, later versions in both.
            assert oracle().one_shot(stream, len(out) + 64, dictionary) in (out, None), name
            self.s.add(name, stream, DONE, OK, out, used=len(stream), dictionary=dictionary, flags=flags, **kw)
        else:
            self.s.good(name, stream, out, dictionary=dictionary, flags=flags, **kw)
        if keep:
            self.seeds.append((stream, dictionary))
        return out

    def no(self, name: str, stream: bytes, err: int, *, dictionary: bytes = b"", cap: int = 1 << 20, own: bool = False) -> None:
        """`own`: a limit of ours, or a rule that libzstd 1.5.7 does not enforce."""
        m = Model(stream, cap, dictionary=dictionary)
        assert m.codes == (err,) and m.lenient == own, f"{name}: the model gives {m.codes}, lenient {m.lenient}"
        add = self.s.limit if own else self.s.bad
        add(name, stream, err, out=bytes(m.out), dictionary=dictionary, cap=cap, flags=ALL if len(m.out) <= 8192 else BIG)
        self.refused[err] = self.refused.get(err, 0) + 1

    def either(self, name: str, stream: bytes, dictionary: bytes = b"") -> None:
        m = Model(stream, 1 << 20, dictionary=dictionary)
        if m.codes:
            self.no(name, stream, m.codes[0], dictionary=dictionary, own=m.lenient)
        else:
            self.ok(name, stream, dictionary=dictionary)


def add_repeats(m: Maker) -> None:
    """Every chain of three offsets, with and without literals, over blocks that
    must leave the repeat offsets alone."""
    choices = [(value, lits) for value in (1, 2, 3, 23) for lits in (0, 2)]
    for a in choices:
        for b in choices:
            for c in choices:
                q = Sequences()
                chain = [(lits, value, 3 + i) for i, (value, lits) in enumerate((a, b, c))]
                start = raw_block(m.rng.randbytes(40))
                text = m.rng.randbytes(8)
                m.either(f"repeats {chain}", frame(start + q.block(text, chain, last=True)))
    # The same chain cut into blocks, with others between them.
    between = (raw_block(b"raw"), rle_block(7, 9), comp_block(pack_literals(b"text") + b"\0"), raw_block(b""), rle_block(1, 0))
    for turn in range(40):
        q = Sequences()
        body = raw_block(m.rng.randbytes(60))
        for step in range(6):
            lits = m.rng.choice((0, 0, 1, 5))
            body += q.block(m.rng.randbytes(lits), [(lits, m.rng.choice((1, 2, 3, 3, m.rng.randint(4, 50))), m.rng.randint(3, 9))])
            body += m.rng.choice(between)
        m.either(f"repeats over blocks {turn}", frame(body + raw_block(b"", True)))
    # Both frames of a stream start at 1, 4, 8.
    first = frame(raw_block(b"0123456789") + Sequences().block(b"ab", [(2, 9, 4)], last=True))
    m.ok("repeats start again in the next frame", first + frame(raw_block(b"abcdefghij") + Sequences().block(
        b"xy", [(1, 3, 4), (1, 3, 4)], last=True)), keep=True)


def add_tables(m: Maker) -> None:
    rng, q = m.rng, Sequences()
    start = raw_block(rng.randbytes(100))
    seqs = [(rng.randint(0, 40), rng.randint(1, 80), rng.randint(3, 90)) for _ in range(30)]
    text = rng.randbytes(sum(s[0] for s in seqs) + 5)
    used = [{code(f, s[f])[0] for s in seqs} for f in range(3)]

    def norms(logs: tuple[int, int, int]) -> tuple:
        return tuple((make_norm(rng, used[f], logs[f]), logs[f]) for f in range(3))

    for logs in ((5, 5, 5), (6, 6, 6), (9, 8, 9), (7, 5, 8)):
        q = Sequences()
        body = start + q.block(text, seqs, norms(logs)) + q.block(text, seqs, ("rep", "rep", "rep"))
        body += comp_block(pack_literals(b"no sequences") + b"\0") + raw_block(b"raw") + rle_block(3, 3)
        body += q.block(text, seqs, ("rep", "pre", "rep")) + q.block(text, seqs, ("rep",) * 3, last=True)
        m.ok(f"tables of {logs} states, then repeated", frame(body), keep=True)
    q = Sequences()
    same = [(4, 40, 5)] * 7
    m.ok("RLE tables, then repeated", frame(
        start + q.block(bytes(30), same, ("rle",) * 3) + q.block(bytes(28), same, ("rep",) * 3) +
        q.block(bytes(28), same, ("pre", "rep", "rle")) + q.block(bytes(28), same, ("rep",) * 3, last=True)), keep=True)

    # Repeat_Mode without a table to repeat: in a first block, after a block
    # without sequences, and in a new frame.
    ready = Sequences()
    good = ready.block(text, seqs)
    for f in range(3):
        modes = tuple("rep" if f == k else "pre" for k in range(3))
        again = ready.block(text, seqs, modes, last=True)
        m.no(f"repeated table {f} in the first block", frame(start + again), FSE_TABLE)
        m.no(f"repeated table {f} after literals", frame(start + comp_block(pack_literals(b"x") + b"\0") + again), FSE_TABLE)
        m.no(f"repeated table {f} of another frame", frame(start + good + raw_block(b"", True)) + frame(start + again), FSE_TABLE)

    # RLE symbols up to the largest of each kind.
    big = Sequences()
    m.ok("literals length code 35", frame(big.block(bytes(65536 + 9), [(65536 + 9, 4, 3)], ("rle", "rle", "rle"), last=True)))
    m.ok("literals length code 34", frame(big.block(bytes(65535), [(65535, 4, 3)], ("rle", "pre", "pre"), last=True)))
    m.ok("match length code 52", frame(big.block(b"ab", [(2, 4, 65539 + 4321)], ("rle", "rle", "rle"), last=True)))
    m.ok("match length of a whole block", frame(big.block(b"a", [(1, 4, MAX_BLOCK - 1)], last=True)))
    m.no("match length code 52, all bits set", frame(big.block(b"a", [(1, 4, 65539 + 65535)], ("rle", "rle", "rle"), last=True)), BLOCK_SIZE)
    m.no("offset code 31", frame(big.block(b"a", [(1, (1 << 32) - 1, 3)], ("pre", "rle", "pre"), last=True)), BEFORE_START)
    lit = pack_literals(b"abcd")
    for f, top in ((LL, 35), (OF, 31), (ML, 52)):
        modes = bytes([1 << (6, 4, 2)[f]])
        m.no(f"RLE symbol {top + 1} for table {f}", frame(comp_block(lit + b"\1" + modes + bytes([top + 1]) + b"\xff" * 9, True)), FSE_TABLE)
        m.no(f"RLE symbol missing for table {f}", frame(comp_block(lit + b"\1" + modes, True)), FSE_TABLE)
        # A description may not exceed its log or its alphabet, or run past the block.
        modes = bytes([2 << (6, 4, 2)[f]])
        log = KINDS[f][3] + 1
        m.no(f"table {f} of log {log}", frame(comp_block(lit + b"\1" + modes + write_ncount([1 << log - 1] * 2, log) + b"\xff" * 9, True)),
             FSE_TABLE, own=True)
        wide = write_ncount([0] * (top + 1) + [31, 1], 5)
        m.no(f"table {f} names symbol {top + 1}", frame(comp_block(lit + b"\1" + modes + wide + b"\xff" * 9, True)), FSE_TABLE, own=True)
        # Everything else is sound here, and libzstd 1.5.7 decodes it: RLE_Mode is the way to write one symbol.
        one: list = ["pre"] * 3
        one[f] = [0] * {LL: 4, OF: 2, ML: 0}[f] + [32], 5
        m.no(f"table {f} of a single symbol", frame(Sequences().block(b"abcdefghijkl", [(4, 4, 3), (4, 5, 3), (4, 6, 3)], one, last=True)),
             FSE_TABLE, own=True)
        fine = write_ncount([0] * (top - 1) + [31, 1], 5)
        for cut in range(len(fine)):
            m.no(f"table {f} cut at {cut}", frame(comp_block(lit + b"\1" + modes + fine[:cut], True)), FSE_TABLE, own=True)


def add_trees(m: Maker) -> None:
    """Every Huffman tree description of up to four weights from 0 to 4, stored directly."""
    for n in range(1, 5):
        for weights in product(range(5), repeat=n):
            tree = bytes([127 + n]) + bytes((weights + (0,))[i] << 4 | (weights + (0,))[i + 1] for i in range(0, n, 2))
            text, regen = "0110", 3
            try:
                (deep, codes), _ = huffman_tree(tree)
                shown = sorted({symbol for symbol, _ in codes})
                at = {symbol: codes.index((symbol, width)) for symbol, width in codes}
                text = "".join(format(at[s], f"0{deep}b")[: dict(codes)[s]] for s in shown)
                regen = len(shown)
            except Bad:
                pass
            body = tree + int("1" + text, 2).to_bytes(len(text) // 8 + 1, "little")
            head = (2 | regen << 4 | len(body) << 14).to_bytes(3, "little")
            m.either(f"tree of weights {weights}", frame(comp_block(head + body + b"\0", True)))


def add_streams(m: Maker) -> None:
    """Where Huffman streams end. Two symbols of one bit each, so a bit is a literal."""
    tree = b"\x80\x10"

    def made(sizes: list[int], regen: int, bit: str = "0") -> bytes:
        parts = [int("1" + bit * n, 2).to_bytes(n // 8 + 1, "little") for n in sizes]
        jump = b"".join(len(p).to_bytes(2, "little") for p in parts[:-1])
        body = tree + jump + b"".join(parts)
        head = (2 | (2 if len(sizes) > 1 else 0) << 2 | regen << 4 | len(body) << (18 if len(sizes) > 1 else 14))
        return frame(comp_block(head.to_bytes(4 if len(sizes) > 1 else 3, "little") + body + b"\0", True))

    for regen in (1, 2, 5, 7, 8, 64, 66, 300, 1000):
        for change in (0, 1, 7, 8, 9, 64, -1, -2, -9):
            if regen + change >= 0:
                m.either(f"one stream of {regen} symbols, {change} bits more", made([regen + change], regen, "01"[change & 1]))
    for regen in (4, 5, 6, 7, 8, 9, 300, 1001, 5000):
        each = (regen + 3) // 4
        sizes = [each] * 3 + [max(regen - 3 * each, 0)]
        m.either(f"four streams of {regen} symbols", made(sizes, regen))
        for i in range(4):
            for change in (1, 8, 70, -1):
                changed = sizes[:i] + [max(sizes[i] + change, 0)] + sizes[i + 1 :]
                m.either(f"four streams of {regen} symbols, {change} bits more in stream {i}", made(changed, regen, "1"))


def add_wide(m: Maker) -> None:
    """Sequences that need more bits than one load of the bitstream gives (57): far
    offsets, long runs and matches, and table states that take the full log to leave."""
    rng = m.rng

    def rare(used: set[int], log: int) -> tuple[list[int], int]:
        norm = [0] * (max(used | {1}) + 1)
        for s in used:
            norm[s] = -1
        other = next(s for s in range(len(norm)) if s not in used)
        norm[other] = (1 << log) - len(used)
        return norm, log

    pairs = [(a, b) for a in (0, 4, 8, 9, 10, 11, 12, 13) for b in (0, 5, 7, 8, 9, 10, 11)] * 3
    rng.shuffle(pairs)
    body, q, widths = raw_block(rng.randbytes(MAX_BLOCK)) * 3, Sequences(), set()
    while pairs:
        seqs, size = [], 0
        while pairs and size < 100_000 and len(seqs) < 40:
            a, b = pairs.pop()
            lits = LL_BASE[LL_EXTRA.index(a)] + rng.randrange(1 << a)
            length = ML_BASE[ML_EXTRA.index(b)] + rng.randrange(1 << b)
            offset = rng.choice((rng.randint(1 << 17, (1 << 18) - 4), rng.randint(1 << 18, 390_000)))
            seqs.append((lits, offset + 3, length))
            size += lits + length
            widths.add(a + b + code(OF, offset + 3)[2] + 26)
        used = [{code(f, s[f])[0] for s in seqs} for f in range(3)]
        body += q.block(rng.randbytes(sum(s[0] for s in seqs)), seqs, tuple(rare(used[f], KINDS[f][3]) for f in range(3)))
    assert set(range(54, 66)) <= widths and max(widths) == 68, widths
    m.ok("sequences of up to 68 bits", frame(body + raw_block(b"", True), window=0x50))


def add_bitstreams(m: Maker) -> None:
    start = raw_block(m.rng.randbytes(100))
    seqs = [(3, 20, 7), (0, 3, 9), (12, 71, 40), (2, 1, 5)]
    text = m.rng.randbytes(20)

    def made(**kw) -> bytes:
        return frame(start + Sequences().block(text, seqs, last=True, **kw))

    m.ok("four sequences", made(), keep=True)
    for form in (2,):
        m.ok("four sequences, two-byte count", made(count_form=form), keep=True)
    whole = len(Sequences().section(seqs))
    for extra in (1, 2, 7, 8, 9, 64, 200):
        for bit in "01":
            m.no(f"{extra} spare bits of {bit}", made(bits=lambda t: t + bit * extra), BACKWARD)
    for less in range(1, 60):
        m.no(f"{less} bits missing", made(bits=lambda t: t[:-less]), BACKWARD)
    body = pack_literals(text) + Sequences().section(seqs)
    m.no("last byte zero", frame(start + comp_block(body[:-1] + b"\0", True)), BACKWARD)
    m.no("no bitstream", frame(start + comp_block(body[: len(body) - whole + 2], True)), BACKWARD)
    m.no("no modes byte", frame(start + comp_block(body[: len(body) - whole + 1], True)), HEADER)
    for reserved in (1, 2, 3):
        m.no(f"reserved mode bits {reserved}", made(reserved=reserved), HEADER)
    m.no("one literal too few", frame(start + Sequences().block(text[:16], seqs, last=True)), HEADER)
    m.ok("just enough literals", frame(start + Sequences().block(text[:17], seqs, last=True)))

    # The number of sequences in one, two and three bytes, up to the most a block can hold.
    for n in (1, 127, 128, 255, 256, 0x7EFF, 0x7F00, 0x7F01, 0x7FFF, 43690):
        m.ok(f"{n} sequences", frame(raw_block(b"012345678") + Sequences().block(b"", [(0, 2, 3)] * n, ("rle",) * 3, last=True)),
             flags=FINISH | C4096 | C65536 | ONESHOT)


def add_copies(m: Maker) -> None:
    """Match and literal lengths around the 16-byte pieces, at every small distance."""
    rng = m.rng
    for distance in list(range(1, 41)) + [63, 64, 65]:
        seqs = [(1, distance + 3, n) for n in list(range(3, 41)) + [47, 48, 49, 64, 65, 100, 300]]
        q = Sequences()
        m.ok(f"distance {distance}", frame(raw_block(rng.randbytes(70)) + q.block(rng.randbytes(50), seqs, last=True)),
             keep=distance in (1, 7, 16))
    lits = list(range(19)) + [31, 32, 33, 34, 63, 64, 65]
    seqs = [(a, rng.randint(1, 60) + 3, b) for a in lits for b in (3, 15, 16, 17, 31, 32, 33, 34)]
    m.ok("literal runs against match lengths", frame(raw_block(rng.randbytes(70)) + Sequences().block(
        rng.randbytes(sum(s[0] for s in seqs)), seqs, last=True)))


def add_rooms(m: Maker) -> None:
    """Block_Maximum_Size, Frame_Content_Size and the output cap, exactly and one over."""
    def made(size: int, tail: int = 0, **kw) -> bytes:
        # 20 literals, a match and `tail` literals after it.
        return frame(Sequences().block(bytes(20 + tail), [(20, 4, size - 20 - tail)], last=True), **kw)

    one_kib = {"window": 0x00}
    for tail in (0, 9):
        m.ok(f"block of the window's size, {tail} literals last", made(1024, tail, **one_kib))
        m.no(f"block one over the window, {tail} literals last", made(1025, tail, **one_kib), BLOCK_SIZE)
        m.ok(f"block of 128 KiB, {tail} literals last", made(MAX_BLOCK, tail))
        m.no(f"block one over 128 KiB, {tail} literals last", made(MAX_BLOCK + 1, tail), BLOCK_SIZE)
        m.ok(f"content size met, {tail} literals last", made(500, tail, fcs=500))
        m.no(f"content size passed, {tail} literals last", made(500, tail, fcs=499), CONTENT_SIZE)
        m.no(f"content size not met, {tail} literals last", made(500, tail, fcs=501), CONTENT_SIZE)
        m.ok(f"output cap met, {tail} literals last", made(500, tail), cap=500)
        m.no(f"output cap passed, {tail} literals last", made(500, tail), OUTPUT, cap=499, own=True)
    # A second block starts its own count, and the frame's goes on.
    two = Sequences().block(bytes(20), [(20, 4, 1004)]) + Sequences().block(b"", [(0, 1023, 1024)], last=True)
    m.ok("two full blocks", frame(two, window=0x00))
    pair = [(20, 4, 400), (0, 21, 604)]
    m.ok("two matches that fill a block", frame(Sequences().block(bytes(20), pair, last=True), **one_kib))
    pair[1] = (0, 21, 605)
    m.no("two matches one over the block", frame(Sequences().block(bytes(20), pair, last=True), **one_kib), BLOCK_SIZE)
    two = raw_block(bytes(300)) + Sequences().block(b"", [(0, 4, 200)], last=True)
    m.ok("content size over two blocks", frame(two, window=None, fcs=500))
    m.no("content size over two blocks, passed", frame(two, window=None, fcs=499), CONTENT_SIZE)

    stream = made(400)
    out = Model(stream, 1 << 20).out
    cost = len(stream) + len(out) + 64 + 32 + 64  # bytes in, bytes out and table entries
    m.s.add("work budget met", stream, DONE, OK, bytes(out), ticks=cost)
    m.s.limit("work budget short by one", stream, TICKS, ticks=cost - 1)
    bomb = frame(Sequences().block(b"a", [(1, 4, MAX_BLOCK - 1)]) * 7 + Sequences().block(b"a", [(1, 4, MAX_BLOCK - 1)], last=True))
    m.s.limit("a bomb of long matches", bomb, BOMB, ratio=1000, cap=1 << 20, flags=BIG)
    m.ok("same frame, ratio off", bomb)


def add_offsets(m: Maker) -> None:
    """The reach of an offset: output, Window_Size, dictionary, and one past each."""
    rng = m.rng

    def made(before: int, offset: int, length: int = 5, window: int = 0x00, lits: int = 0) -> bytes:
        data = rng.randbytes(before)
        parts = b"".join(raw_block(data[i : i + 1024]) for i in range(0, before, 1024))
        return frame(parts + Sequences().block(rng.randbytes(lits), [(lits, offset + 3, length)], last=True), window=window)

    for lits in (0, 4):
        m.ok(f"offset to the first byte, {lits} literals", made(50, 50 + lits, lits=lits))
        m.no(f"offset before the first byte, {lits} literals", made(50, 51 + lits, lits=lits), BEFORE_START)
        for before in (1023, 1024, 1025, 3000):
            m.ok(f"offset of the window after {before}, {lits} literals", made(before + 1, 1024, 60, lits=lits))
            m.no(f"offset one over the window after {before}, {lits} literals", made(before + 2, 1025, 60, lits=lits),
                 BEFORE_START, own=True)
    m.ok("offset of a window of 1,152 bytes", made(2000, 1152, 200, window=0x01))
    m.no("offset one over 1,152 bytes", made(2000, 1153, 200, window=0x01), BEFORE_START, own=True)
    m.no("offset into the frame before", frame(raw_block(bytes(99), True)) + made(5, 6), BEFORE_START)
    # A repeat offset can fall out of reach as well.
    far = frame(raw_block(b"0123456789") + Sequences().block(b"ab", [(0, 3, 5)], last=True))
    m.ok("third repeat offset without literals is rep1 - 1 of 1", frame(raw_block(bytes(9)) + Sequences().block(b"", [(0, 2, 3)], last=True)))
    m.no("first offset minus one is zero", far, REP_ZERO)
    m.no("rep3 of 8 after 7 bytes", frame(raw_block(b"1234567") + Sequences().block(b"", [(0, 2, 5)], last=True)), BEFORE_START)

    for size in (1, 7, 8, 100, 1024, 5000):
        extra = rng.randbytes(size)
        note = f"dictionary of {size}"
        kw = {"dictionary": extra}
        m.ok(f"{note}, first byte", made(0, size), **kw, keep=True)
        m.no(f"{note}, one before", made(0, size + 1), BEFORE_START, **kw)
        m.ok(f"{note}, last byte, over and over", made(0, 1, 50), **kw)
        m.ok(f"{note}, first byte after 30 bytes", made(30, 30 + size, lits=0), **kw)
        m.no(f"{note}, one before after 30 bytes", made(30, 31 + size), BEFORE_START, **kw)
        m.ok(f"{note}, match runs into the frame", made(30, 30 + size, size + 25 if size < 900 else 1000), **kw, keep=True)
        m.ok(f"{note}, match runs into itself", made(3, 3 + size, min(3 * size + 40, 1024)), **kw)
        # The dictionary lies in reach until more than Window_Size bytes are out.
        m.ok(f"{note}, exactly the window is out", made(1024, 1024 + size, 40), **kw)
        m.ok(f"{note}, the window is out after literals", made(1020, 1024 + size, 1000, lits=4), **kw)
        m.no(f"{note}, one more than the window is out", made(1025, 1025 + size, 40), BEFORE_START, own=True, **kw)
        m.no(f"{note}, the literals pass the window", made(1020, 1025 + size, 40, lits=5), BEFORE_START, own=True, **kw)
        one = made(3, 3 + size, 9)
        m.ok(f"{note}, two frames", one + made(2, 2 + size, 20), **kw, keep=True)
        m.ok(f"{note}, not used", frame(raw_block(b"plain", True)), **kw)
    # The ring must keep the start of the frame while a match out of the dictionary
    # runs: up to Window_Size plus a block. 1,152 bytes are no power of two.
    m.ok("the longest reach of a dictionary match", made(1150, 1150 + 905, 1150, window=0x01), dictionary=rng.randbytes(2000), keep=True)
    # Two frames in one call, then dictionary matches in the next: what the first
    # frame wrote is no history of the second.
    late = Sequences().block(b"", [(0, 600 + k + 3 + 20 * i, 20) for i, k in enumerate((1, 30, 299, 100, 20))], last=True)
    m.ok("dictionary after another frame", frame(raw_block(rng.randbytes(500), True)) + frame(raw_block(rng.randbytes(600)) + late, window=0x00),
         dictionary=rng.randbytes(300), keep=True)
    # Repeat offsets start at 1, 4 and 8 with a raw dictionary too.
    m.ok("dictionary reached by the first repeat offsets", frame(Sequences().block(b"", [(0, 1, 3), (0, 2, 9)], last=True)),
         dictionary=b"abcdefgh")
    m.ok("seven bytes with the magic number are raw", made(0, 7), dictionary=DICT_MAGIC + b"abc")
    m.no("formatted dictionary", made(0, 7), UNSUPPORTED, dictionary=DICT_MAGIC + bytes(300), own=True)
    m.no("frame that names a dictionary", frame(raw_block(b"x", True), did=5, did_flag=1), DICTIONARY, dictionary=b"some raw content")
    m.ok("frame with an empty dictionary ID", frame(raw_block(b"x", True), did=0, did_flag=3), dictionary=b"some raw content")


def random_frame(rng: random.Random, dictionary: bytes, slip: float) -> bytes:
    """Blocks of random sequences that reach to the edges of a small window. With
    the chance `slip` per sequence an offset goes one too far."""
    byte = rng.choice((0x00, 0x00, 0x01, 0x05, 0x08, 0x0B))
    window = window_size(byte)
    q, reps, done, body, whole = Sequences(), [1, 4, 8], 0, b"", bytearray()
    for index in range(rng.randint(1, 14)):
        kind = rng.random()
        if kind < 0.12:
            n = rng.choice((0, 1, rng.randint(2, window)))
            body += rng.choice((raw_block(rng.randbytes(n)), rle_block(rng.randrange(256), n)))
            done += n
            continue
        room, seqs = window, []
        for _ in range(rng.choice((1, 2, 5, 30, 130))):
            lits = rng.choice((0, 0, 1, 2, rng.randint(3, 20), rng.randint(3, 90)))
            length = rng.choice((3, 4, rng.randint(3, 20), rng.randint(14, 36), rng.randint(3, 600)))
            if lits + length > room:
                break
            at = done + lits
            reach = min(window, at) if at > window else at + len(dictionary)
            if dictionary and at <= window and rng.random() < 0.3:
                offset = rng.randint(at, reach) if rng.random() < 0.8 else reach
            else:
                offset = rng.choice((reach, rng.randint(1, max(reach, 1)), rng.randint(1, 40), rng.randint(1, 8)))
            if rng.random() < slip:
                offset = reach + 1
            elif offset > min(window, at) and (at > window or offset > at + len(dictionary)):
                offset = min(window, at)
            if offset == 0:
                continue
            value = offset + 3
            if rng.random() < 0.5:
                value = rng.choice((1, 2, 3))
            seqs.append((lits, value, length))
            room -= lits + length
            done += lits + length
        if not seqs:
            continue
        tail = rng.choice((0, 0, min(room, rng.randint(0, 40))))
        done += tail
        modes: list = []
        for f in range(3):
            used = {code(f, s[f])[0] for s in seqs}
            options: list = ["fse"]
            if max(used) < len(KINDS[f][0]):
                options.append("pre")
            if len(used) == 1:
                options += ["rle"] * 2
            if q.tables[f] and used <= {e[1] for e in q.tables[f][0]}:
                options += ["rep"] * 3
            pick = rng.choice(options)
            if pick == "fse":
                log = rng.randint(max(5, (len(used) - 1).bit_length()), KINDS[f][3])
                pick = (make_norm(rng, used, log), log)
            modes.append(pick)
        body += q.block(rng.randbytes(sum(s[0] for s in seqs) + tail), seqs, tuple(modes))
    return frame(body + raw_block(b"", True), window=byte)


def add_random(m: Maker, count: int) -> tuple[int, int]:
    """Random frames. The model says which of them are valid."""
    kept = len(m.seeds), sum(m.refused.values())
    good = 0
    for i in range(count):
        dictionary = m.rng.randbytes(m.rng.choice((1, 6, 300, 1500))) if i % 2 else b""
        stream = b"".join(random_frame(m.rng, dictionary, 0.004 if i % 3 == 0 else 0.0) for _ in range(1 + (i % 4 == 1)))
        checked = Model(stream, 1 << 20, dictionary=dictionary)
        good += not checked.codes
        m.either(f"random frame {i}", stream, dictionary)
        if len(stream) < 1500 and i % 3 == 0:
            m.seeds.append((stream, dictionary))
    return good, sum(m.refused.values()) - kept[1]


# ---- Frames of libzstd, of decodecorpus, and damaged ones. ----

def add_libzstd(s: Suite, seeds: list[tuple[bytes, bytes]]) -> tuple[int, int]:
    p, strategy = zstd.CompressionParameter, zstd.Strategy
    settings: list[dict] = [{p.compression_level: n} for n in (-7, -1, 1, 2, 3, 4, 5, 6, 7, 9, 11, 13, 15, 17, 19, 22)]
    settings += [{p.strategy: k, p.window_log: w} for k, w in zip(strategy, (10, 11, 12, 13, 14, 15, 16, 17, 20))]
    settings += [{p.strategy: k, p.window_log: 10, p.min_match: 3, p.checksum_flag: 1} for k in (strategy.fast, strategy.btopt, strategy.btultra2)]
    settings += [{p.enable_long_distance_matching: 1, p.window_log: 24, p.compression_level: 3},
                 {p.enable_long_distance_matching: 1, p.window_log: 18, p.ldm_min_match: 16},
                 {p.compression_level: 19, p.target_length: 999, p.checksum_flag: 1}]
    silesia = CORPORA / "silesia"
    inputs = load_corpora()
    for name, size in (("nci", 2 << 20), ("xml", 3 << 20), ("mozilla", 2 << 20), ("webster", 1 << 20)):
        inputs.append((f"silesia/{name}", (silesia / name).read_bytes()[:size]))
    # Repeats further apart than the block, for long-distance matching.
    far = (silesia / "dickens").read_bytes()[:700_000]
    inputs.append(("dickens twice", far + (silesia / "sao").read_bytes()[:400_000] + far))
    rng = random.Random(SEED + 2)
    text = inputs[0][1]
    inputs += [(f"text of {n}", text[7000 : 7000 + n]) for n in (30, 100, 300, 700, 1024, 1025, 2500, 5000)]
    turn = 0
    for name, data in inputs:
        for _ in range(len(settings) if len(data) < 60_000 else 8 if len(data) < 1 << 20 else 5):
            options = settings[turn % len(settings)]
            turn += 1
            stream = zstd.compress(data, options=options)
            note = {key.name: int(value) for key, value in options.items()}
            s.good(f"{name} {note}", stream, data, flags=ALL if len(data) <= 2500 else FINISH | C4096 | C65536 | ONESHOT, win=1 << 25)
            if len(stream) < 900:
                seeds.append((stream, b""))
    plain = turn
    # Raw dictionaries, both loaded and as a prefix, with small windows among them.
    for name, data in inputs:
        if len(data) < 2500:
            continue
        for size in (8, 200, 5000, 60_000) * 3:
            extra = data[1000 : 1000 + size]
            body = data[rng.randint(0, 900) :][: rng.choice((700, 3000, 40_000, 200_000))]
            d = zstd.ZstdDict(extra, is_raw=True)
            options = {p.compression_level: rng.choice((1, 3, 6, 9, 13, 19)), p.checksum_flag: rng.randint(0, 1)}
            if turn % 2:
                options[p.window_log] = rng.choice((10, 11, 13, 17))
            turn += 1
            stream = zstd.compress(body, options=options, zstd_dict=d.as_prefix if turn % 3 else d)
            s.good(f"{name} with {size} bytes of dictionary", stream, body, dictionary=extra, flags=ALL if len(body) <= 3000 else BIG)
            if len(stream) < 900 and size <= 5000:
                seeds.append((stream, extra))
    return plain, turn - plain


def corpus_hash(folder: Path) -> str:
    total = hashlib.sha256()
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        data = path.read_bytes()
        total.update(f"{path.relative_to(folder)} {len(data)}\n".encode() + data)
    return total.hexdigest()


def make_corpus(source: Path) -> None:
    """The explicit step that fills the cache. The checkout is copied, not changed."""
    with tempfile.TemporaryDirectory() as tmp:
        copy, new = Path(tmp) / "zstd", Path(tmp) / "corpus"
        shutil.copytree(source, copy, ignore=shutil.ignore_patterns(".git", "*.o"))
        subprocess.run(["make", "-j4", "-C", copy / "tests", "decodecorpus"], check=True, stdout=subprocess.DEVNULL)
        for seed, count, option in CORPUS_SETS:
            for kind in ("frames", "originals"):
                (new / f"decodecorpus-{seed}" / kind).mkdir(parents=True)
            subprocess.run([copy / "tests/decodecorpus", f"-s{seed}", f"-n{count}", *option.split(),
                            f"-p{new}/decodecorpus-{seed}/frames", f"-o{new}/decodecorpus-{seed}/originals"],
                           check=True, capture_output=True)
        for kind in ("golden-decompression", "golden-decompression-errors"):
            (new / kind).mkdir()
            for path in (source / "tests" / kind).glob("*.zst"):
                shutil.copy(path, new / kind)
        found = corpus_hash(new)
        if found != CORPUS_SHA:
            raise SystemExit(f"not installed: this source gives {found}, the gate wants {CORPUS_SHA}")
        target = CORPORA / "zstd"
        if target.exists():
            raise SystemExit(f"{target} exists already")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(new, target)
        print(f"wrote {target}")


def add_corpus(s: Suite, seeds: list[tuple[bytes, bytes]]) -> dict[str, int]:
    folder = CORPORA / "zstd"
    assert corpus_hash(folder) == CORPUS_SHA, f"{folder} is not the recorded corpus"
    seen = {"frames": 0, "bytes": 0}
    for seed, count, _ in CORPUS_SETS:
        frames = sorted((folder / f"decodecorpus-{seed}/frames").iterdir())
        assert len(frames) == count
        for path in frames:
            stream = path.read_bytes()
            data = (folder / f"decodecorpus-{seed}/originals" / path.stem).read_bytes()
            s.add(f"decodecorpus {seed} {path.stem}", stream, DONE, OK, data, used=len(stream), win=1 << 27,
                  flags=ALL if len(data) <= 4096 else FINISH | C4096 | C65536 | ONESHOT)
            seen["frames"] += 1
            seen["bytes"] += len(data)
            if len(stream) < 500 and window_size(stream[5]) <= 1 << 20:
                seeds.append((stream, b""))
    good = {p.stem: p.read_bytes() for p in (folder / "golden-decompression").iterdir()}
    assert set(good) == GOLDEN_GOOD, set(good)
    for name, stream in good.items():
        s.good(f"golden {name}", stream, oracle().one_shot(stream, 1 << 21), flags=BIG)
    bad = {p.stem: p.read_bytes() for p in (folder / "golden-decompression-errors").iterdir()}
    assert set(bad) == set(GOLDEN_BAD), set(bad)
    for name, stream in bad.items():
        s.limit(f"golden error {name}", stream, GOLDEN_BAD[name])
        seeds += [(stream, b"")] * 5
    return seen


def damage(rng: random.Random, stream: bytes) -> bytes:
    """Change a few bytes, mostly inside the first blocks, never the frame header."""
    data = bytearray(stream)
    for _ in range(rng.choice((1, 1, 1, 2, 4))):
        if len(data) <= 9:
            break
        at = rng.randrange(6, len(data)) if rng.random() < 0.7 else rng.randrange(6, min(len(data), 60))
        action = rng.random()
        if action < 0.55:
            data[at] ^= 1 << rng.randrange(8)
        elif action < 0.8:
            data[at] = rng.choice((0, 1, 0x7F, 0x80, 0xFF, rng.randrange(256)))
        elif action < 0.9:
            del data[at]
        else:
            data.insert(at, rng.randrange(256))
    return bytes(data)


ROOM = 1 << 16


def judge(case: tuple[str, bytes, bytes, tuple[int, int, bytes]]) -> tuple[str, int, bool]:
    """Our verdict against the model's and libzstd's. Returns ours, and whether
    libzstd accepts what we refuse."""
    name, stream, dictionary, (status, err, out) = case
    m = Model(stream, ROOM, dictionary=dictionary)
    assert out == m.out, f"{name}: {len(out)} bytes (status {status}, error {err}), the model has {len(m.out)} and {m.codes}"
    views = (oracle().one_shot(stream[: m.pos], 1 << 22, dictionary), oracle().streaming(stream[: m.pos], 1 << 22, dictionary))
    if not m.codes:
        assert (status, err) == (DONE, OK), f"{name}: refused with {err}, the model accepts"
        assert out in views or m.edge, f"{name}: accepted, libzstd differs"
        return "accepted", err, False
    assert status == FAILED and err in m.codes, f"{name}: status {status} error {err}, the model gives {m.codes}"
    if not m.lenient:
        views = (oracle().one_shot(stream, 1 << 22, dictionary), oracle().streaming(stream, 1 << 22, dictionary))
        assert None in views, f"{name}: refused with {err}, libzstd accepts"
    return "refused", err, m.lenient and None not in views


def run_suite(suite: Suite, prefix: str, folder: Path) -> list[tuple[int, int, int, bytes]]:
    """Both builds on the same cases, at the same time."""
    folder.mkdir()
    (folder / "cases.bin").write_bytes(suite.pack())
    with ThreadPoolExecutor() as pool:
        o0 = pool.submit(suite.run, prefix, "O0", folder)
        o2 = suite.run(prefix, "O2", folder)
        got = suite.check(o2)
        assert o0.result() == o2, "-O0 and -O2 differ"
    return got


def bench(prefix: str, folder: Path) -> tuple[str, float]:
    """MB/s of decoded data on Silesia files, best of 3, one thread, and the lowest gated ratio."""
    data = b"".join((CORPORA / "silesia" / name).read_bytes()[:4 << 20] for name in ("dickens", "mozilla", "nci", "samba"))
    p = zstd.CompressionParameter
    plain = zstd.compress(data, options={p.compression_level: 3, p.window_log: 21})
    summed = zstd.compress(data, options={p.compression_level: 3, p.window_log: 21, p.checksum_flag: 1})
    out, lib = ctypes.create_string_buffer(len(data)), oracle().lib

    def best(call) -> float:
        times = []
        for _ in range(3):
            start = time.perf_counter()
            call()
            times.append(time.perf_counter() - start)
        return min(times)

    rows, lowest = [], 9.0
    for name, mode, stream, gated in (("decode", 1, plain, True), ("decode with checksum", 1, summed, True),
                                      ("decode in 64 KiB steps", 2, plain, False)):
        file, times = folder / "bench", []
        for rounds in (0, 8):
            file.write_bytes(struct.pack("<III", mode, rounds, len(data)) + stream)
            times.append(best(lambda: subprocess.run([f"{prefix}.O2", file], check=True)))
        ours = 8 * len(data) / 1e6 / (times[1] - times[0])
        theirs = len(data) / 1e6 / best(lambda: lib.ZSTD_decompress(out, len(data), stream, len(stream)))
        rows.append(f"{name} {ours:,.0f} MB/s ({ours / theirs:.2f}x libzstd's {theirs:,.0f})" if gated else f"{name} {ours:,.0f} MB/s")
        if gated:
            lowest = min(lowest, ours / theirs)
    return ", ".join(rows), lowest


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench", action="store_true", help="only time the decoder")
    parser.add_argument("--make-corpus", type=Path, metavar="SOURCE", help="fill the cache from a facebook/zstd checkout")
    args = parser.parse_args()
    if args.make_corpus:
        make_corpus(args.make_corpus)
        return
    if not (CORPORA / "zstd").is_dir() and not args.bench:
        raise SystemExit(f"AT-CMP-16 SKIPPED: {CORPORA / 'zstd'} is missing, run --make-corpus with a facebook/zstd checkout")

    here = Path(__file__).resolve()
    scripts = here.parents[1] / "scripts"

    def build(name: str, out: str) -> str:
        return subprocess.check_output([scripts / "build.sh", "-o", out, here.with_name(name)], text=True).strip()

    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        own = build("wp20_zstd_seq.npk", f"{tmp}/own")
        rows, lowest = bench(own, folder)  # before anything else runs
        assert lowest >= 0.25, f"below the 0.25x floor: {rows}"
        if args.bench:
            print(rows)
            return
        runner = build("wp19_zstd_dec.npk", f"{tmp}/runner")

        made, real, given, broken = (Suite(oracle()) for _ in range(4))
        m = Maker(made)
        for add in (add_repeats, add_tables, add_trees, add_streams, add_bitstreams, add_wide, add_copies, add_rooms, add_offsets):
            add(m)
        good, slipped = add_random(m, 1500)
        assert good >= 800 and slipped >= 200, (good, slipped)
        assert all(m.refused.get(e) for e in (BACKWARD, BEFORE_START, BLOCK_SIZE, CONTENT_SIZE, FSE_TABLE, HEADER, OUTPUT, REP_ZERO, UNSUPPORTED))
        seeds = m.seeds[:]
        plain, with_dictionary = add_libzstd(real, seeds)
        corpus = add_corpus(given, seeds)
        rng, damaged = random.Random(SEED + 1), []
        for i in range(8000):
            stream, dictionary = rng.choice(seeds if i % 2 else m.seeds)
            stream = damage(rng, stream)
            damaged.append((stream, dictionary))
            broken.add(f"damaged {i} {stream[:60].hex()}", stream, None, None, cap=ROOM, dictionary=dictionary,
                       flags=FINISH | C7 | C4096 | ONESHOT)

        # The unit checks, the static analysis and the four suites do not depend on each other.
        with ThreadPoolExecutor() as pool:
            jobs = [pool.submit(subprocess.run, [f"{own}.{level}"], check=True) for level in ("O0", "O2")]
            jobs.append(pool.submit(subprocess.run, [scripts / "verify_nikos.sh", f"{own}.ll"], check=True))
            for i, suite in enumerate((made, real, given)):
                jobs.append(pool.submit(run_suite, suite, runner, folder / str(i)))
            got = run_suite(broken, runner, folder / "damaged")
            for job in jobs:
                job.result()
        cases = [(c[0], stream, dictionary, (status, err, data))
                 for c, (stream, dictionary), (status, err, _, data) in zip(broken.cases, damaged, got)]
        with ProcessPoolExecutor(4) as pool:
            verdicts = list(pool.map(judge, cases, chunksize=100))
        accepted = sum(v[0] == "accepted" for v in verdicts)
        looser = sum(v[2] for v in verdicts)

    print(f"AT-CMP-16 (WP-20) PASS: {len(made.cases)} hand-made streams ({sum(m.refused.values())} refused), "
          f"{plain} libzstd {oracle().version} frames and {with_dictionary} with a raw dictionary, {corpus['frames']} decodecorpus "
          f"frames ({corpus['bytes'] / 1e6:.1f} MB) and {len(GOLDEN_GOOD) + len(GOLDEN_BAD)} golden files, {len(verdicts):,} damaged "
          f"frames ({accepted:,} accepted, {len(verdicts) - accepted:,} refused, {looser} of them accepted by libzstd); whole, "
          f"chunked, on-demand window and one-shot, -O0 == -O2; NIKOS gate passed; {rows}")


if __name__ == "__main__":
    main()
