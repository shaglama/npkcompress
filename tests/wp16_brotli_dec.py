#!/usr/bin/env python3
"""AT-CMP-13 (WP-16) and the Brotli row of AT-CMP-23: the commands of RFC 7932.
Streams come from upstream's test data and encoder, from the fonts of this
machine and from a writer that controls every field. A decoder written from the
RFC text judges them with libbrotlidec. All run whole, in pieces, with a window
on demand and one-shot, at -O0 and -O2. Then damaged streams, the CVE-2026-111497
reproducer, an input above 2 GiB, a speed floor and the NIKOS gate.

--make-corpus SOURCE copies the test data out of a google/brotli checkout."""

import argparse
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
import ctypes
from functools import cache
import hashlib
from itertools import islice
from pathlib import Path
import random
import re
import shutil
import struct
import subprocess
import tempfile
import time
import zlib

from wp13_static_dict import NDBITS, apply_rfc_transform, parse_rfc7932_appendix_a_bytes, parse_rfc7932_appendix_b
from wp14_brotli_prefix_ctx import (
    BitPacker, alphabet_bits, canonical_codes, encode_complex_tree_from_ops, encode_context_map_bits,
    encode_lens_as_complex_ops, encode_simple_tree, make_dyadic_codelen_tree)
from wp15_brotli_dec import (
    BLK_BASE, BLK_EXTRA, INS_BASE, INS_EXTRA, encode_blk_count, put_align_zeros, put_last_empty_block, put_metadata_block,
    put_mlen_nibbles, put_uncompressed_block, put_wbits)

SEED = 0x42524F54
CORPORA = Path.home() / ".cache/npkcompress/corpora"
# tests/testdata and SynthTest.java of google/brotli eb918878 (2026-12-23).
CORPUS_SHA = "f6c2b91736dc1fc0ebd1326af582063e92f604dc9360a2457e43d1789ddfd292"

DONE, NEEDS_INPUT, HAS_OUTPUT, FAILED = range(4)
(OK, HEADER, WINDOW, OUTPUT, BLOCK_TYPE, BLOCK_SIZE, TRUNCATED, WBITS, CONTEXT_MAP, TRANSFORM, BEFORE_START, TICKS, BOMB,
 OVERSUBSCRIBED, INCOMPLETE, OVERRUN, NO_PREVIOUS) = range(17)
TREE = (HEADER, OVERSUBSCRIBED, INCOMPLETE, OVERRUN, NO_PREVIOUS)
FINISH, C1, C7, C4096, C65536, ONESHOT = 1, 2, 4, 8, 16, 32
ALL = 63
BIG = FINISH | C4096 | C65536 | ONESHOT
MIB16 = 1 << 24

COPY_EXTRA = [0] * 8 + [1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24]
COPY_BASE = [2]
for _n in COPY_EXTRA[:-1]:
    COPY_BASE.append(COPY_BASE[-1] + (1 << _n))
# §5: the ranges of insert and copy codes that each block of 64 command symbols has.
CELLS = ((0, 0, 1), (0, 8, 1), (0, 0, 0), (0, 8, 0), (8, 0, 0), (8, 8, 0), (0, 16, 0), (16, 0, 0), (8, 16, 0), (16, 8, 0), (16, 16, 0))


@cache
def rfc() -> tuple[bytes, list]:
    text = (CORPORA / "brotli/rfc7932.txt").read_text()
    return parse_rfc7932_appendix_a_bytes(text), parse_rfc7932_appendix_b(text)


@cache
def word_offsets() -> list[int]:
    offsets = [0] * 25
    for n in range(4, 24):
        offsets[n + 1] = offsets[n] + (n << NDBITS[n])
    return offsets


def dictionary_word(length: int, number: int) -> bytes | None:
    words, transforms = rfc()
    index, transform = number & ((1 << NDBITS[length]) - 1), number >> NDBITS[length]
    if transform >= 121:
        return None
    at = word_offsets()[length] + index * length
    return apply_rfc_transform(words[at : at + length], transforms[transform])


@cache
def empty_transform() -> int:
    """The first transform that leaves nothing of a word of 4."""
    return next(t for t in range(121) if dictionary_word(4, t << 10) == b"")


@cache
def context_table(which: int) -> bytes:
    """Lut0, Lut1 and Lut2 of §7.1, with the CRC-32 the RFC gives for them."""
    text = (CORPORA / "brotli/rfc7932.txt").read_text()
    part = text[text.index(f"Lut{which} :=") :]
    rows = (re.fullmatch(r"\s*((\d+,\s*){15}\d+),?\s*", line) for line in part.splitlines())
    table = bytes(int(n) for row in islice(filter(None, rows), 16) for n in row[1].split(","))
    assert zlib.crc32(table) == (0x8E91EFB7, 0xD01A32F4, 0x0DD7A0D6)[which]
    return table


def literal_context(mode: int, p1: int, p2: int) -> int:
    if mode < 2:
        return p1 & 63 if mode == 0 else p1 >> 2
    if mode == 2:
        return context_table(0)[p1] | context_table(1)[p2]
    return context_table(2)[p1] << 3 | context_table(2)[p2]


class Bad(Exception):
    def __init__(self, *codes: int) -> None:
        self.codes = set(codes)


class Model:
    """RFC 7932 read literally, one bit at a time. `codes` holds the errors that
    may be given for a stream that is refused."""

    def __init__(self, data: bytes, cap: int, window: int = MIB16) -> None:
        self.data, self.cap, self.window, self.pos = data, cap, window, 0
        self.out = bytearray()
        self.ring = [4, 11, 15, 16]     # the last distance first
        self.codes: set[int] = set()
        self.commands = 0
        try:
            self.stream()
        except Bad as bad:
            self.codes = bad.codes
        self.used = (self.pos + 7) >> 3

    def bits(self, n: int) -> int:
        if self.pos + n > 8 * len(self.data):
            raise Bad(TRUNCATED)
        at = self.pos >> 3
        value = int.from_bytes(self.data[at : at + 8], "little") >> (self.pos & 7) & ((1 << n) - 1)
        self.pos += n
        return value

    def align(self) -> None:
        if self.bits(-self.pos & 7):
            raise Bad(HEADER)

    def symbol(self, tree) -> int:
        if isinstance(tree, int):
            return tree
        code = 1
        while (code := code << 1 | self.bits(1)) not in tree:
            pass
        return tree[code]

    @staticmethod
    def codes_of(lens: dict[int, int]) -> dict[int, int]:
        """§3.2. A key is a one bit followed by the code."""
        out, code, before = {}, 0, 0
        for n, sym in sorted((n, sym) for sym, n in lens.items()):
            code <<= n - before
            out[1 << n | code] = sym
            code, before = code + 1, n
        return out

    def prefix(self, alphabet: int):
        skip = self.bits(2)
        if skip == 1:   # §3.4
            n = self.bits(2) + 1
            syms = []
            for _ in range(n):
                syms.append(self.bits(alphabet_bits(alphabet)))
                if syms[-1] >= alphabet:
                    raise Bad(*TREE)
            if n == 4:
                lens = (1, 2, 3, 3) if self.bits(1) else (2, 2, 2, 2)
            else:
                lens = ((0,), (1, 1), (1, 2, 2))[n - 1]
            if len(set(syms)) != n:
                raise Bad(*TREE)
            return syms[0] if n == 1 else self.codes_of(dict(zip(syms, lens)))
        code_lens, space = {}, 32       # §3.5
        for sym in (1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15)[skip:]:
            n = self.bits(2)
            if n == 3:
                n = 2 if not self.bits(1) else 5 if self.bits(1) else 1
            else:
                n = (0, 4, 3)[n]
            if n:
                code_lens[sym] = n
                space -= 32 >> n
                if space <= 0:
                    break
        if space != 0 and len(code_lens) != 1:
            raise Bad(*TREE)
        tree = next(iter(code_lens)) if len(code_lens) == 1 else self.codes_of(code_lens)
        lens, space, sym, last, run = {}, 32768, 0, 8, (0, 0)
        while sym < alphabet and space > 0:
            c = self.symbol(tree)
            if c < 16:
                run = (0, 0)
                if c:
                    lens[sym] = last = c
                    space -= 32768 >> c
                sym += 1
                continue
            before = run[1] if run[0] == c else 0
            more = self.bits(c - 14) + 3
            total = ((before - 2) << (c - 14)) + more if before else more
            run = (c, total)
            if sym + total - before > alphabet:
                raise Bad(*TREE)
            for sym in range(sym, sym + total - before):
                if c == 16:
                    lens[sym] = last
                    space -= 32768 >> last
            sym += 1
        if space != 0:
            raise Bad(*TREE)
        return self.codes_of(lens)

    def count(self) -> int:
        if not self.bits(1):
            return 1
        n = self.bits(3)
        return (1 << n) + 1 + self.bits(n)

    def context_map(self, size: int) -> tuple[int, list[int]]:
        trees = self.count()
        if trees == 1:
            return 1, [0] * size
        most = self.bits(4) + 1 if self.bits(1) else 0
        try:
            tree = self.prefix(trees + most)
        except Bad as bad:
            raise Bad(TRUNCATED if TRUNCATED in bad.codes else CONTEXT_MAP) from None
        out: list[int] = []
        while len(out) < size:
            c = self.symbol(tree)
            out += [c - most] if c > most else [0] * ((1 << c) + self.bits(c))
        if len(out) > size:
            raise Bad(CONTEXT_MAP)
        if self.bits(1):
            order = list(range(256))
            for i, index in enumerate(out):
                order.insert(0, order.pop(index))
                out[i] = order[0]
        return trees, out

    def stream(self) -> None:
        wbits = 16
        if self.bits(1) and (wbits := self.bits(3) + 17) == 17 and (n := self.bits(3)):
            if n == 1:
                raise Bad(WBITS)
            wbits = 8 + n
        if 1 << wbits > self.window:
            raise Bad(WINDOW)
        last = 0
        while not last:
            last = self.bits(1)
            if last and self.bits(1):
                break
            if (n := self.bits(2)) == 3:
                reserved, k = self.bits(1), self.bits(2)
                size = self.bits(8 * k)
                if reserved or (k > 1 and not size >> (8 * k - 8)):
                    raise Bad(HEADER)
                self.align()
                self.pos += 8 * (size + 1 if k else 0)
                if self.pos > 8 * len(self.data):
                    raise Bad(TRUNCATED)
                continue
            size = self.bits(4 * n + 16)
            raw = not last and self.bits(1)
            if n and not size >> (4 * n + 12):
                raise Bad(HEADER)
            if size + 1 > self.cap - len(self.out):
                raise Bad(OUTPUT)
            if raw:
                self.align()
                part = self.data[self.pos >> 3 :][: size + 1]
                self.out += part
                self.pos += 8 * len(part)
                if len(part) <= size:
                    raise Bad(TRUNCATED)
            else:
                self.compressed(size + 1, (1 << wbits) - 16)
        self.align()

    def block_count(self, tree) -> int:
        c = self.symbol(tree)
        return BLK_BASE[c] + self.bits(BLK_EXTRA[c])

    def element(self, cat: list) -> int:
        """§6: one more element of a category. Returns its block type."""
        types, type_tree, count_tree, left, cur, before = cat
        if left == 0:
            if types == 1:
                raise Bad(BLOCK_TYPE)
            c = self.symbol(type_tree)
            cur, before = before if c == 0 else (cur + 1) % types if c == 1 else c - 2, cur
            left = self.block_count(count_tree)
        cat[3:] = left - 1, cur, before
        return cur

    def compressed(self, size: int, reach: int) -> None:
        cats = []
        for _ in range(3):
            types, trees, left = self.count(), (None, None), 1 << 24
            if types > 1:
                trees = self.prefix(types + 2), self.prefix(26)
                left = self.block_count(trees[1])
            cats.append([types, *trees, left, 0, 1])
        lits, cmds, dists = cats
        postfix = self.bits(2)
        direct = self.bits(4) << postfix
        modes = [self.bits(2) for _ in range(lits[0])]
        lit_trees, lit_map = self.context_map(64 * lits[0])
        dist_trees, dist_map = self.context_map(4 * dists[0])
        lit = [self.prefix(256) for _ in range(lit_trees)]
        cmd = [self.prefix(704) for _ in range(cmds[0])]
        dist = [self.prefix(16 + direct + (48 << postfix)) for _ in range(dist_trees)]
        out, stop = self.out, len(self.out) + size
        while len(out) < stop:
            sym = self.symbol(cmd[self.element(cmds)])
            self.commands += 1
            ins, cop, same = CELLS[sym >> 6]
            ins, cop = ins + (sym >> 3 & 7), cop + (sym & 7)
            insert = INS_BASE[ins] + self.bits(INS_EXTRA[ins])
            copy = COPY_BASE[cop] + self.bits(COPY_EXTRA[cop])
            if insert > stop - len(out):
                raise Bad(BLOCK_SIZE)
            for _ in range(insert):
                kind = self.element(lits)
                p1, p2 = (out[-1] if out else 0), (out[-2] if len(out) > 1 else 0)
                out.append(self.symbol(lit[lit_map[64 * kind + literal_context(modes[kind], p1, p2)]]))
            if len(out) == stop:
                break
            code = 0 if same else self.symbol(dist[dist_map[4 * self.element(dists) + min(copy, 5) - 2]])
            distance = self.distance(code, postfix, direct)
            if distance <= 0:
                raise Bad(BEFORE_START)
            allowed = min(reach, len(out))
            if distance > allowed:      # §8
                if not 4 <= copy <= 24:
                    raise Bad(BEFORE_START)
                word = dictionary_word(copy, distance - allowed - 1)
                if word is None:
                    raise Bad(TRANSFORM)
                if len(word) > stop - len(out):
                    raise Bad(BLOCK_SIZE)
                out += word
                continue
            if copy > stop - len(out):
                raise Bad(BLOCK_SIZE)
            if code:
                self.ring = [distance, *self.ring[:3]]
            part = bytes(out[len(out) - distance :][:copy])
            out += (part * (copy // len(part) + 1))[:copy]

    def distance(self, code: int, postfix: int, direct: int) -> int:
        """§4."""
        if code < 4:
            return self.ring[code]
        if code < 16:
            return self.ring[code >= 10] + (-1, 1, -2, 2, -3, 3)[(code - 4) % 6]
        if code < 16 + direct:
            return code - 15
        code -= direct + 16
        high, low = code >> postfix, code & ((1 << postfix) - 1)
        n = 1 + (code >> (postfix + 1))
        return ((((2 + (high & 1)) << n) - 4 + self.bits(n)) << postfix) + low + direct + 1


# ---- Writing streams ----

def distance_code(distance: int, postfix: int, direct: int) -> tuple[int, int, int]:
    """The code from 16 up for a distance, its extra bits and how many they are."""
    if distance <= direct:
        return 15 + distance, 0, 0
    d = distance - direct - 1
    x = (d >> postfix) + 4
    n = x.bit_length() - 2
    code = ((2 * (n - 1) + (x >> n & 1)) << postfix) + (d & ((1 << postfix) - 1))
    return 16 + direct + code, x & ((1 << n) - 1), n


def split_lens(rng: random.Random, k: int, deep: bool) -> list[int]:
    """Lengths up to 15 of a complete code with `k` symbols."""
    lens = [1, 1]
    while len(lens) < k:
        at = max((i for i, n in enumerate(lens) if n < 15), key=lambda i: lens[i]) if deep else \
            rng.choice([i for i, n in enumerate(lens) if n < 15])
        lens[at] += 1
        lens.append(lens[at])
    rng.shuffle(lens)
    return lens


def write_tree(bp: BitPacker, rng: random.Random, alphabet: int, used: set[int], extra: int = 0, longest: int | None = None) -> dict:
    """A code with at least the symbols in `used`: symbol to code and length. `longest` gets a code of 15 bits."""
    syms = list(used) or [rng.randrange(alphabet)]
    rng.shuffle(syms)
    if len(syms) <= 4 and not extra and rng.random() < 0.8:
        return encode_simple_tree(bp, alphabet, syms, rng.randrange(2))
    spare = [n for n in range(alphabet) if n not in used and n not in syms]
    syms += rng.sample(spare, min(len(spare), max(extra, 2 - len(syms), 0)))
    lens = [0] * alphabet
    for sym, n in zip(syms, split_lens(rng, len(syms), longest is not None or rng.random() < 0.3)):
        lens[sym] = n
    if longest is not None:
        at = lens.index(15)
        lens[at], lens[longest] = lens[longest], 15
    ops = encode_lens_as_complex_ops(lens)
    encode_complex_tree_from_ops(bp, alphabet, make_dyadic_codelen_tree([op[0] for op in ops]), ops)
    return canonical_codes(lens)


class Writer:
    """Writes meta-blocks and keeps the output they should give."""

    def __init__(self, rng: random.Random, wbits: int = 16) -> None:
        self.rng, self.reach = rng, (1 << wbits) - 16
        self.bp, self.out, self.ring = BitPacker(), bytearray(), [4, 11, 15, 16]
        put_wbits(self.bp, wbits)

    def raw(self, data: bytes) -> None:
        put_uncompressed_block(self.bp, data)
        self.out += data

    def close(self, tail: bytes = b"") -> bytes:
        put_last_empty_block(self.bp)
        return self.bp.to_bytes(tail)

    def allowed(self) -> int:
        return min(self.reach, len(self.out))

    def meta(self, commands: list[tuple], *, last: bool = False, postfix: int = 0, direct: int = 0,
             types: tuple = (1, 1, 1), spans: tuple = (None, None, None), modes: list[int] | None = None,
             trees: tuple = (1, 1), maps: tuple = (None, None), size: int | None = None, extra: int = 0,
             rle: int = 0, imtf: bool = False, longest: bool = False) -> None:
        """A command is (literals, copy length, distance). The distance is None for
        the implied last one, a number, ("code", c, bits) or ("word", number).
        `spans` lists (block type, elements) for each category. What follows the
        declared size, or is not valid, may still be written with `size`. With
        `longest` the last block switch has codes of 15 bits."""
        rng, bp, start = self.rng, self.bp, len(self.out)
        modes = modes or [rng.randrange(4) for _ in range(types[0])]
        maps = [m or [rng.randrange(n) for _ in range(k * t)] for m, n, k, t in zip(maps, trees, (64, 4), types[::2])]
        events: list[tuple] = []        # (tree, symbol) or (None, bits, count)
        used: dict[tuple, set] = {}
        cats = []
        for cat in range(3):
            plan = iter(spans[cat] or ())
            first = next(plan, (0, 1 << 24 if types[cat] == 1 else rng.choice((1, 2, 5, 40))))
            assert first[0] == 0
            cats.append([first[1], 0, 1, plan, first[1]])

        def put(tree: tuple, sym: int, bits: int = 0, n: int = 0) -> None:
            events.append((tree, sym))
            used.setdefault(tree, set()).add(sym)
            if n:
                events.append((None, bits, n))

        def element(cat: int) -> int:
            c = cats[cat]
            if c[0] == 0:
                to, count = next(c[3], (rng.randrange(types[cat]), rng.choice((1, 3, 17, 400))))
                ways = [to + 2] + [0] * (to == c[2]) + [1] * (to == (c[1] + 1) % types[cat])
                put(("type", cat), rng.choice(ways))
                code, bits, n = encode_blk_count(count)
                put(("count", cat), code, bits, n)
                c[:3] = count, to, c[1]
            c[0] -= 1
            return c[1]

        for literals, copy, distance in commands:
            ins = max(i for i, b in enumerate(INS_BASE) if b <= len(literals))
            cop = max(i for i, b in enumerate(COPY_BASE) if b <= copy)
            cells = [i for i, c in enumerate(CELLS) if c == (ins & 24, cop & 24, int(distance is None))]
            kind = element(1)
            put(("cmd", kind), rng.choice(cells) << 6 | (ins & 7) << 3 | cop & 7, len(literals) - INS_BASE[ins], INS_EXTRA[ins])
            if COPY_EXTRA[cop]:
                events.append((None, copy - COPY_BASE[cop], COPY_EXTRA[cop]))
            for byte in literals:
                kind = element(0)
                p1, p2 = (self.out[-1] if self.out else 0), (self.out[-2] if len(self.out) > 1 else 0)
                put(("lit", maps[0][64 * kind + literal_context(modes[kind], p1, p2)]), byte)
                self.out.append(byte)
            if size is not None and len(self.out) - start >= size:
                break
            code = 0
            if distance is None:
                value = self.ring[0]
            else:
                tree = ("dist", maps[1][4 * element(2) + min(copy, 5) - 2])
                if isinstance(distance, tuple) and distance[0] == "word":
                    distance = self.allowed() + 1 + distance[1]
                if isinstance(distance, tuple):
                    _, code, bits = distance
                    m = Model(bits.to_bytes(4, "little"), 0)
                    m.pos, m.ring = 0, self.ring
                    value = m.distance(code, postfix, direct)
                    put(tree, code, bits, m.pos)
                else:
                    m = Model(b"", 0)
                    m.ring = self.ring
                    ways = [(c, 0, 0) for c in range(16) if m.distance(c, 0, 0) == distance]
                    code, bits, n = rng.choice(ways + [distance_code(distance, postfix, direct)])
                    value = distance
                    put(tree, code, bits, n)
            if value > self.allowed():
                word = dictionary_word(copy, value - self.allowed() - 1) if 4 <= copy <= 24 else None
                if word is None:
                    break
                self.out += word
            elif value > 0:
                if code:
                    self.ring = [value, *self.ring[:3]]
                part = bytes(self.out[len(self.out) - value :][:copy])
                self.out += (part * (copy // len(part) + 1))[:copy]

        size = max(1, len(self.out) - start) if size is None else size
        bp.put_int(last, 1)
        if last:
            bp.put_int(0, 1)
        put_mlen_nibbles(bp, size)
        if not last:
            bp.put_int(0, 1)
        codes = {}
        for cat in range(3):
            bp.put_varlen_uint8(types[cat])
            if types[cat] > 1:
                code, bits, n = encode_blk_count(cats[cat][4])
                wide = [[e[1] for e in events if e[0] == (name, cat)][-1] if longest else None for name in ("type", "count")]
                codes["type", cat] = write_tree(bp, rng, types[cat] + 2, used.get(("type", cat), set()), 99 * longest, wide[0])
                codes["count", cat] = write_tree(bp, rng, 26, used.get(("count", cat), set()) | {code}, 99 * longest, wide[1])
                bp.put_prefix(*codes["count", cat][code])
                bp.put_int(bits, n)
        bp.put_int(postfix, 2)
        bp.put_int(direct >> postfix, 4)
        for mode in modes:
            bp.put_int(mode, 2)
        for n, table in zip(trees, maps):
            bp.put_varlen_uint8(n)
            if n > 1:
                encode_context_map_bits(bp, n, table, rle, imtf, n > 4)
        for name, alphabet, n in (("lit", 256, trees[0]), ("cmd", 704, types[1]), ("dist", 16 + direct + (48 << postfix), trees[1])):
            for i in range(n):
                codes[name, i] = write_tree(bp, rng, alphabet, used.get((name, i), set()), extra)
        parts, width = [], 0
        for tree, value, *n in events:
            if tree is None:
                parts.append((value, n[0]))
            else:
                code, n = codes[tree][value]
                parts.append((int(f"{code:0{n}b}"[::-1], 2) if n else 0, n))
        # Join in chunks: a large integer that grows bit by bit is slow.
        for at in range(0, len(parts), 500):
            chunk = width = 0
            for value, n in parts[at : at + 500]:
                chunk |= value << width
                width += n
            bp.put_int(chunk, width)


# ---- The reference ----

class Reference:
    """libbrotlidec and libbrotlienc of this system."""

    def __init__(self) -> None:
        self.dec, self.enc = ctypes.CDLL("libbrotlidec.so.1"), ctypes.CDLL("libbrotlienc.so.1")
        size, ptr = ctypes.c_size_t, ctypes.c_void_p
        for name, result, args in (
                ("DecoderVersion", ctypes.c_uint32, []), ("DecoderCreateInstance", ptr, [ptr] * 3), ("DecoderDestroyInstance", None, [ptr]),
                ("DecoderDecompress", ctypes.c_int, [size, ctypes.c_char_p, ptr, ptr]),
                ("DecoderDecompressStream", ctypes.c_int, [ptr] * 6)):
            f = getattr(self.dec, "Brotli" + name)
            f.restype, f.argtypes = result, args
        for name, result, args in (
                ("CreateInstance", ptr, [ptr] * 3), ("DestroyInstance", None, [ptr]), ("SetParameter", ctypes.c_int, [ptr, ctypes.c_int, ctypes.c_uint32]),
                ("CompressStream", ctypes.c_int, [ptr, ctypes.c_int] + [ptr] * 5), ("IsFinished", ctypes.c_int, [ptr])):
            f = getattr(self.enc, "BrotliEncoder" + name)
            f.restype, f.argtypes = result, args
        v = self.dec.BrotliDecoderVersion()
        self.version = f"{v >> 24}.{v >> 12 & 4095}.{v & 4095}"

    def decode(self, stream: bytes, cap: int) -> bytes | None:
        out, n = ctypes.create_string_buffer(cap + 1), ctypes.c_size_t(cap)
        ok = self.dec.BrotliDecoderDecompress(len(stream), stream, ctypes.byref(n), out)
        return out.raw[: n.value] if ok == 1 else None

    def verdicts(self, parts: list[bytes]) -> list[int]:
        """What the streaming decoder says to each part: 0 error, 1 done, 2 more input, 3 more output."""
        state = self.dec.BrotliDecoderCreateInstance(None, None, None)
        out, said = ctypes.create_string_buffer(65536), []
        for part in parts:
            data = ctypes.create_string_buffer(part, len(part))
            left, at = ctypes.c_size_t(len(part)), ctypes.c_void_p(ctypes.addressof(data))
            room, to = ctypes.c_size_t(65536), ctypes.c_void_p(ctypes.addressof(out))
            said.append(self.dec.BrotliDecoderDecompressStream(state, *map(ctypes.byref, (left, at, room, to)), None))
        self.dec.BrotliDecoderDestroyInstance(state)
        return said

    def encode(self, pieces: list[bytes], params: dict[int, int], operation: int = 1) -> bytes:
        """`operation` between the pieces: 1 flushes, 0 only feeds them."""
        state = self.enc.BrotliEncoderCreateInstance(None, None, None)
        for key, value in params.items():
            assert self.enc.BrotliEncoderSetParameter(state, key, value), (key, value)
        cap = sum(map(len, pieces)) * 2 + 4096
        out, result = ctypes.create_string_buffer(cap), b""
        for i, piece in enumerate(pieces):
            data = ctypes.create_string_buffer(piece, len(piece) + 1)
            left, at = ctypes.c_size_t(len(piece)), ctypes.c_void_p(ctypes.addressof(data))
            room, to = ctypes.c_size_t(cap), ctypes.c_void_p(ctypes.addressof(out))
            assert self.enc.BrotliEncoderCompressStream(state, 2 if i == len(pieces) - 1 else operation,
                                                        *map(ctypes.byref, (left, at, room, to)), None)
            assert left.value == 0
            result += out.raw[: cap - room.value]
        assert self.enc.BrotliEncoderIsFinished(state)
        self.enc.BrotliEncoderDestroyInstance(state)
        return result


@cache
def reference() -> Reference:
    return Reference()


# ---- Cases ----

class Suite:
    def __init__(self) -> None:
        self.cases: list[tuple] = []

    def add(self, name: str, stream: bytes, status: int | None, err: int | set[int] | None, out: bytes | None = None, *,
            used: int | None = None, cap: int | None = None, win: int = MIB16, ratio: int = 0, ticks: int = 0,
            flags: int = ALL, calls: int | None = None) -> None:
        cap = cap if cap is not None else len(out) if out is not None else 1 << 16
        err = {err} if isinstance(err, int) else err
        self.cases.append((name, stream, status, err, out, used, cap, win, ratio, ticks, flags, calls))

    def good(self, name: str, stream: bytes, out: bytes, **kw) -> None:
        kw.setdefault("flags", ALL if len(out) <= 3000 else BIG)
        assert reference().decode(stream, len(out) + 64) == out, f"{name}: libbrotlidec disagrees"
        self.add(name, stream, DONE, OK, out, **{"used": len(stream)} | kw)

    def bad(self, name: str, stream: bytes, err: int | set[int], **kw) -> None:
        assert reference().decode(stream, 1 << 20) is None, f"{name}: libbrotlidec accepts this stream"
        self.add(name, stream, FAILED, err, **kw)

    def pack(self) -> bytes:
        blob = [struct.pack("<I", len(self.cases))]
        for _, stream, _, _, _, _, cap, win, ratio, ticks, flags, _ in self.cases:
            blob += struct.pack("<6I", flags, cap, win, ratio, ticks, len(stream)), stream
        return b"".join(blob)

    def check(self, res: bytes) -> list[tuple[int, int, int, bytes]]:
        got, off = [], 0
        for name, stream, status, err, out, used, *_, calls in self.cases:
            st, code, parity, _, total_in, total_out, steps = struct.unpack_from("<4B3I", res, off)
            data = res[off + 16 : off + 16 + total_out]
            off += 16 + total_out
            assert parity == 1, f"{name}: mode {parity} differs from the whole run (status {st}, error {code})"
            if status is not None:
                assert st == status and code in err, f"{name}: status {st} error {code}, want {status} {err}"
                assert out is None or data == out, f"{name}: output differs"
                assert used is None or total_in == used, f"{name}: total_in {total_in}, want {used}"
                assert calls is None or steps == calls, f"{name}: {steps} calls, want {calls}"
            got.append((st, code, total_in, data))
        assert off == len(res)
        return got


def run_suite(suite: Suite, prefix: str, folder: Path) -> list[tuple[int, int, int, bytes]]:
    """Both builds on the same cases, at the same time."""
    folder.mkdir()
    (folder / "cases").write_bytes(suite.pack())

    def run(level: str) -> bytes:
        subprocess.run([f"{prefix}.{level}", folder / "cases", folder / level], check=True, timeout=600)
        return (folder / level).read_bytes()

    with ThreadPoolExecutor() as pool:
        o0, o2 = pool.map(run, ("O0", "O2"))
    assert o0 == o2, "-O0 and -O2 differ"
    return suite.check(o2)


class Maker:
    """Adds written streams after the model has judged them."""

    def __init__(self, suite: Suite) -> None:
        self.suite, self.seeds, self.refused = suite, [], {}

    def writer(self, name: str, wbits: int = 16) -> Writer:
        return Writer(random.Random(name), wbits)

    def ok(self, name: str, stream: bytes, out: bytes, **kw) -> None:
        m = Model(stream, len(out))
        assert not m.codes and m.out == out, f"{name}: the model gives {m.codes} and {bytes(m.out)[:80]}, not {bytes(out)[:80]}"
        self.suite.good(name, stream, bytes(out), **{"used": m.used} | kw)
        if len(stream) < 600:
            self.seeds.append(stream)

    def no(self, name: str, stream: bytes, err: int | None = None) -> None:
        m = Model(stream, 1 << 16)
        assert err in m.codes if err else m.codes, f"{name}: the model gives {m.codes}"
        self.suite.bad(name, stream, m.codes, out=bytes(m.out), cap=1 << 16)
        for code in m.codes:
            self.refused[code] = self.refused.get(code, 0) + 1


def noise(rng: random.Random, n: int, letters: bytes = b"") -> bytes:
    return bytes(rng.choices(letters, k=n)) if letters else rng.randbytes(n)


def add_distances(m: Maker) -> None:
    rng = random.Random(1)
    # Codes 0 to 15 against the first ring, and against one that commands have filled.
    for code in range(16):
        first = (4, 11, 15, 16, 3, 5, 2, 6, 1, 7, 10, 12, 9, 13, 8, 14)[code]
        w = m.writer(f"first ring {code}")
        text = noise(rng, 20)
        w.meta([(text, 5, ("code", code, 0))], last=True)
        assert w.out == text + (text[-first:] * 5)[:5]
        m.ok(f"code {code} against the first ring", w.bp.to_bytes(), w.out)
        w = m.writer(f"later ring {code}")
        w.meta([(noise(rng, 60), 3, 40), (b"xy", 4, 9), (b"", 2, 31), (b"z", 7, 22), (b"abc", 6, ("code", code, 0)),
                (b"", 5, None), (b"q", 4, ("code", 1, 0)), (b"", 4, ("code", 3, 0))], last=True)
        m.ok(f"code {code} against a later ring", w.bp.to_bytes(), w.out)
        # The last distance is 1 to 3, so taking something off may leave nothing.
        for last in (1, 2, 3):
            w = m.writer(f"small ring {code} {last}")
            w.meta([(noise(rng, 30), 3, last + 3), (b"a", 3, last), (b"b", 4, ("code", code, 0)), (b"end", 2, 1)], last=True, size=None)
            base = last if code in (0, 4, 5, 6, 7, 8, 9) else 99
            if base - {4: 1, 6: 2, 8: 3}.get(code, 0) <= 0:
                w = m.writer(f"no distance {code} {last}")
                w.meta([(noise(rng, 30), 3, last + 3), (b"a", 3, last), (b"b", 4, ("code", code, 0))], last=True, size=50)
                m.no(f"code {code} after distance {last}", w.bp.to_bytes(b"\0" * 9), BEFORE_START)
            else:
                m.ok(f"code {code} after distance {last}", w.bp.to_bytes(), w.out)
    # Every code from 16 up whose distance lies within 66,000 bytes, for all NPOSTFIX and NDIRECT.
    history = noise(rng, 66000)
    for postfix in range(4):
        for direct in range(16):
            direct <<= postfix
            w = m.writer(f"long {postfix} {direct}", 18)
            w.raw(history)
            commands = []
            for code in range(16, 16 + direct + (48 << postfix)):
                m0 = Model(bytes(8), 0)
                m0.pos = 0
                least = m0.distance(code, postfix, direct)
                n = m0.pos
                most = least + (((1 << n) - 1) << postfix)
                if most < 66000:
                    commands.append((b"", rng.randrange(2, 9), ("code", code, rng.choice((0, (1 << n) - 1, rng.getrandbits(n))))))
            rng.shuffle(commands)
            w.meta(commands, last=True, postfix=postfix, direct=direct)
            m.ok(f"NPOSTFIX {postfix} NDIRECT {direct}", w.bp.to_bytes(), w.out, flags=FINISH | C65536 | ONESHOT)


def add_ring_rules(m: Maker) -> None:
    text = b"0123456789abcdefghijklmnopqrstuvwxyz"
    probe = [(b"", 4, ("code", c, 0)) for c in (3, 2, 1, 0)]
    for name, middle in (("a word", (b"", 6, ("word", 77))), ("code 0", (b"", 6, ("code", 0, 0))), ("the implied distance", (b"", 6, None)),
                         ("the last distance as a number", (b"", 6, ("code", 22, 1))), ("literals", (b"abcdefgh", 6, None))):
        w = m.writer(f"ring after {name}")
        w.meta([(text, 3, 30), (b"", 3, 17), (b"", 3, 21), (b"", 3, 14), middle, *probe], last=True)
        m.ok(f"the ring after {name}", w.bp.to_bytes(), w.out)
    # The implied distance of a new stream is 4: more than nothing, so a word.
    w = m.writer("word by the first ring")
    w.meta([(b"", 5, None), (b"", 6, ("code", 3, 0)), (b"", 7, ("code", 9, 0))], last=True)
    m.ok("words by the distances of a new stream", w.bp.to_bytes(), w.out)
    # The ring and the two context bytes outlast a meta-block, a stored block and metadata.
    w = m.writer("across blocks", 10)
    for i in range(4):
        w.meta([(text[i:], 9, 11 + i), (b"-", 5, None)], types=(2, 1, 1), trees=(3, 1), modes=[2, 3])
        put_metadata_block(w.bp, bytes(i))
        w.raw(b"raw" + bytes([i]))
        w.meta([(b"", 5, None), (b"", 7, ("code", 2, 0)), (b"QRS", 4, ("code", 7, 0))], trees=(4, 1), modes=[3])
    m.ok("state across blocks", w.close(b"tail"), w.out)


def add_words(m: Maker) -> None:
    rng = random.Random(2)
    for length in range(4, 25):
        w = m.writer(f"words {length}", rng.randrange(10, 25))
        w.meta([(noise(rng, rng.randrange(3)), length, ("word", t << NDBITS[length] | rng.getrandbits(NDBITS[length]))) for t in range(121)]
               + [(b".", 2, 1)], last=True)
        m.ok(f"every transform of a word of {length}", w.bp.to_bytes(), w.out)
        for name, number in (("past the last transform", 121 << NDBITS[length]), ("far past it", 4000 << NDBITS[length])):
            w = m.writer(f"{name} {length}", 24)
            w.meta([(b"abc", length, ("word", number))], last=True, size=99)
            m.no(f"word of {length} {name}", w.bp.to_bytes(), TRANSFORM)
    for length in (2, 3, 25, 26, 300):
        w = m.writer(f"no words of {length}")
        w.meta([(b"abc", length, ("word", 0))], last=True, size=999)
        m.no(f"there are no words of {length}", w.bp.to_bytes(), BEFORE_START)
    # The window ends 16 bytes early: at that distance a copy, one further a word.
    body = noise(rng, 1500, b"abc")
    for back in (1007, 1008):
        w = m.writer(f"edge {back}", 10)
        w.raw(body)
        w.meta([(b"", 6, back), (b"", 4, None)], last=True)
        m.ok(f"copy from {back} with a window of 1,024", w.bp.to_bytes(), w.out)
        w = m.writer(f"over the edge {back}", 10)
        w.raw(body)
        w.meta([(b"", 6, back + 2), (b"", 4, 5)], last=True)
        assert len(w.out) == 1510 or back == 1007
        m.ok(f"distance {back + 2} with a window of 1,024", w.bp.to_bytes(), w.out)
    # Words that come out empty still end somewhere.
    empty = empty_transform()
    w = m.writer("empty words")
    w.meta([(b"a", 4, ("word", empty << 10 | 5)), (b"", 4, ("word", empty << 10 | 6)), (b"b", 4, ("word", empty << 10))], last=True, size=2)
    m.ok("empty words, and literals to the end", w.bp.to_bytes(), w.out)


def add_sizes(m: Maker) -> None:
    """What a command may do near the end of its meta-block."""
    for name, commands, size, want in (
            ("literals past the end", [(b"abcdef", 4, 2)], 5, BLOCK_SIZE), ("a copy past the end", [(b"abcdef", 4, 2)], 9, BLOCK_SIZE),
            ("a copy to the end", [(b"abcdef", 4, 2)], 10, OK), ("a word past the end", [(b"abc", 6, ("word", 3))], 8, BLOCK_SIZE),
            ("a word to the end", [(b"abc", 6, ("word", 3))], 9, OK), ("more to come", [(b"abcdef", 4, 2)], 11, TRUNCATED)):
        w = m.writer(name)
        w.meta(commands, last=True, size=size, extra=9)
        if want == OK:
            m.ok(name, w.bp.to_bytes(), w.out)
        elif want == TRUNCATED:
            m.no(name, w.bp.to_bytes(), want)
        else:
            m.no(name, w.bp.to_bytes(b"\0" * 9), want)
    # Block headers: a length whose top part is zero, and the reserved bit of metadata.
    for name, bits, n in (("5 nibbles for a short block", 0b01 << 1 | 5 << 3, 23), ("6 nibbles for a short block", 0b10 << 1 | 0xFFFFF << 3, 27),
                          ("2 bytes for short metadata", 0b11 << 1 | 0b10 << 4 | 1 << 6, 22), ("3 bytes for short metadata", 0b11 << 1 | 0b11 << 4 | 0x1FF << 6, 30),
                          ("the reserved bit", 0b11 << 1 | 1 << 3 | 0b01 << 4 | 1 << 6, 14)):
        w = m.writer(name)
        w.bp.put_int(bits, n)
        put_align_zeros(w.bp)
        m.no(name, w.bp.to_bytes(bytes(600)), HEADER)
    # When literals reach the end, the copy of that command is not read, whatever it says.
    for copy in (2, 9, 70, 5000):
        w = m.writer(f"ignored copy {copy}")
        w.meta([(b"abc", 4, 1), (b"defgh", copy, 9999 if copy > 69 else None)], size=12)
        w.meta([(b"", 4, None)], last=True)
        m.ok(f"a copy of {copy} after the last literal", w.bp.to_bytes(), w.out)
    # Long inserts and copies, also over the ends of a small window.
    rng = random.Random(3)
    w = m.writer("long runs", 11)
    w.meta([(noise(rng, 7000, b"xyz"), 5000, 1), (noise(rng, 23000), 30000, 1700), (b"", 2118, 2032), (b"", 70, 2031)], last=True)
    m.ok("long runs in a small window", w.bp.to_bytes(), w.out)
    w = m.writer("overlaps", 12)
    w.meta([(noise(rng, 40), 2, 1)] + [(noise(rng, 1), n, d) for d in range(1, 35) for n in (3, 8, 15, 16, 17, 33, 64)], last=True)
    m.ok("overlapping copies", w.bp.to_bytes(), w.out, flags=ALL)


def add_far(m: Maker) -> None:
    """The largest window: copies from 16 MiB - 16 back, and what lies one further."""
    rng = random.Random(4)
    start = noise(rng, 5000)
    reach = MIB16 - 16
    w = m.writer("far", 24)
    w.meta([(start, reach - 5000, 1)])
    w.meta([(b"", 60, reach), (b"!", 2000, reach - 77), (b"", 9, ("code", 6, 0)), (b"", 24, reach - 1), (b"", 5, reach + 41)], last=True)
    out = bytes(w.out)
    assert out[reach : reach + 60] == start[:60]
    m.suite.good("copies from 16 MiB back", w.bp.to_bytes(), out, flags=FINISH | C65536 | ONESHOT)


def add_switches(m: Maker) -> None:
    rng = random.Random(5)
    letters = b"etaoin shrdlu"
    for types in (2, 3, 7, 256):
        for cat in range(3):
            kinds = tuple(types if c == cat else 1 for c in range(3))
            w = m.writer(f"types {types} {cat}")
            order = [0] + ([i % types for i in range(1, types)] + [0, 1, 0] if types < 256 else [255, 0, 1, 128, 1, 2, 3, 2])
            spans = tuple([(t, rng.randrange(1, 9)) for t in order] if c == cat else None for c in range(3))
            commands = [(noise(rng, rng.randrange(6), letters), rng.randrange(2, 9), rng.randrange(1, 9)) for _ in range(90)]
            commands[0] = (b"etaoin shrdlu", 3, 5)
            w.meta(commands, last=True, types=kinds, spans=spans, trees=(min(types, 5) if cat == 0 else 1, min(types, 4) if cat == 2 else 1))
            m.ok(f"{types} block types in category {cat}", w.bp.to_bytes(), w.out)
    # All three at once, and a block that ends exactly with its meta-block: no switch is read.
    w = m.writer("exact")
    w.meta([(b"abcd", 4, 2), (b"ef", 5, 3)], types=(2, 2, 2), spans=([(0, 6)], [(0, 2)], [(0, 2)]))
    w.meta([(b"abcd", 4, 2), (b"ef", 5, 3)], types=(2, 2, 2), spans=([(0, 5), (1, 1)], [(0, 1), (1, 1)], [(0, 1), (1, 1)]), last=True)
    m.ok("blocks that end with their meta-block", w.bp.to_bytes(), w.out)
    # The longest switch, 15 + 15 + 24 bits, at every bit of a byte and close to the end.
    for before in range(1, 17):
        w = m.writer(f"longest {before}")
        w.meta([(b"a" * (before + 1), 2, 1)], types=(20, 1, 1), spans=([(0, before), (7, 1 << 24)], None, None), last=True, longest=True)
        m.ok(f"the longest switch after {before} literals", w.bp.to_bytes(), w.out)
    # Context maps: every mode, many trees, run lengths and move-to-front.
    for mode in range(4):
        for trees, rle, imtf in ((2, 0, False), (17, 3, True), (64, 6, True), (256, 16, False)):
            w = m.writer(f"map {mode} {trees}")
            w.meta([(noise(rng, 40), rng.randrange(2, 8), rng.randrange(1, 40)) for _ in range(20)], last=True, types=(4, 1, 64), modes=[mode] * 4,
                   trees=(trees, min(trees, 64)), rle=rle, imtf=imtf, extra=0 if trees > 17 else 9)
            m.ok(f"{trees} trees in context mode {mode}", w.bp.to_bytes(), w.out)
    # The longest codes: 15 bits for literals, commands and distances.
    w = m.writer("deep")
    w.rng = random.Random(8)
    w.meta([(noise(rng, 30), rng.randrange(2, 200), rng.randrange(1, 30)) for _ in range(60)], last=True, postfix=2, direct=12, extra=200)
    m.ok("large trees", w.bp.to_bytes(), w.out)


def add_limits(m: Maker) -> None:
    s = m.suite
    w = m.writer("limits", 12)
    w.meta([(b"abcdefgh", 1000, 8), (b"x", 400, 3)])
    w.meta([(b"y", 600, 7)], last=True)
    stream, out = w.bp.to_bytes(), bytes(w.out)
    m.ok("a stream for the limits", stream, out)
    s.add("window one bit too large", stream, FAILED, WINDOW, b"", win=4095)
    s.good("window just large enough", stream, out, win=4096)
    s.add("room for the first block only", stream, FAILED, OUTPUT, out[:1409], cap=len(out) - 1)
    s.add("no room", stream, FAILED, OUTPUT, b"", cap=1408)
    s.add("ticks", stream, FAILED, TICKS, ticks=60)
    s.good("enough ticks", stream, out, ticks=100000)
    w = m.writer("bomb", 16)
    w.meta([(b"ab", 70000, 2)], last=True)
    s.good("ratio not reached", w.bp.to_bytes(), bytes(w.out), ratio=70002 // len(w.bp.to_bytes()) + 1)
    s.add("ratio", w.bp.to_bytes(), FAILED, BOMB, b"", cap=70002, ratio=1000)
    # Commands without output cost ticks, and a call returns after 65,536 of them.
    empty = empty_transform()
    for count, calls in ((131071, 2), (131072, 3)):
        w = m.writer("silent")
        w.meta([(b"", 4, ("word", empty << 10 | i & 1023)) for i in range(count)] + [(b"end", 2, 1)], last=True)
        s.good(f"{count} commands without output", w.bp.to_bytes(), bytes(w.out), calls=calls)
        s.add("their ticks", w.bp.to_bytes(), FAILED, TICKS, ticks=65000, cap=6)


def add_cut(m: Maker) -> None:
    """Every beginning of a stream asks for more, or is an error with Finish. What follows its end is not read."""
    w = m.writer("cut", 10)
    w.raw(b"stored")
    put_metadata_block(w.bp, b"skip")
    w.meta([(b"hello, hello", 6, 7), (b"", 6, ("word", 900)), (b"xyz", 300, 5)], types=(2, 2, 2), trees=(3, 2), last=True)
    stream = w.bp.to_bytes()
    m.ok("a stream to cut", stream, w.out)
    m.suite.good("a tail that is not read", stream + b"tail", bytes(w.out), used=len(stream))
    for n in range(len(stream)):
        m.no(f"cut at {n}", stream[:n], TRUNCATED)
        m.suite.add(f"cut at {n}, no Finish", stream[:n], NEEDS_INPUT, OK, used=n, flags=ALL & ~FINISH & ~ONESHOT)


def random_stream(rng: random.Random, slip: float) -> bytes:
    w = Writer(rng, rng.randrange(10, 25))
    letters = rng.choice((b"", b"ab", b"etaoin shrdlu.<>=\n", bytes(range(200, 256))))
    blocks, last = rng.randrange(1, 5), rng.random() < 0.6
    for i in range(blocks):
        kind = 1 if last and i == blocks - 1 else rng.random()
        if kind < 0.1:
            put_metadata_block(w.bp, noise(rng, rng.choice((0, 1, 3, 300))))
        elif kind < 0.25:
            w.raw(noise(rng, rng.randrange(1, 60), letters))
        else:
            commands, size, wrong = [], None, rng.random() < slip
            at = len(w.out)
            for _ in range(rng.randrange(1, 25)):
                literals = noise(rng, rng.choice((0, 0, 1, 1, 2, 3, 5, 9, 40)), letters)
                at += len(literals)
                copy = rng.choice((2, 3, 4, 5, 6, 7, 8, 11, 24, 60, 150))
                way = rng.random()
                if way < 0.25 and len(literals) < 10 and copy < 70:
                    distance = None
                elif way < 0.4:
                    distance = ("code", rng.choice((0, 1, 2, 3, 5, 7, 9, 11, 13, 15)), 0)
                elif way < 0.6 and 4 <= copy <= 24:
                    distance = ("word", rng.randrange(121) << NDBITS[copy] | rng.getrandbits(NDBITS[copy]))
                else:
                    distance = rng.randrange(1, min(at, w.reach) + 1) if at else ("code", 0, 0)
                commands.append((literals, copy, distance))
                at += copy
            if wrong:
                k = rng.randrange(len(commands))
                bad = rng.choice((("code", 4, 0), ("code", 8, 0), ("code", 10, 0), ("code", 14, 0), ("word", 121 << 10), ("word", 0)))
                commands[k] = (commands[k][0], rng.choice((2, 4, 5, 24, 25)), bad)
                size = rng.choice((None, None, rng.randrange(1, 300)))
            types = tuple(rng.choice((1, 1, 2, 3, 6)) for _ in range(3))
            postfix = rng.randrange(4)
            w.meta(commands, last=last and i == blocks - 1, postfix=postfix, direct=rng.randrange(16) << postfix, types=types,
                   trees=(rng.randrange(1, 1 + min(64 * types[0], 9)), rng.randrange(1, 1 + 4 * types[2])), size=size,
                   extra=rng.choice((0, 0, 1, 30)), rle=rng.randrange(8), imtf=rng.random() < 0.5)
    return w.bp.to_bytes() if last else w.close()


def add_random(m: Maker, count: int) -> tuple[int, int]:
    """Written streams, some with a mistake. The model says which are valid."""
    rng, good = random.Random(SEED), 0
    for i in range(count):
        stream = random_stream(rng, 0.25)
        judged = Model(stream, 1 << 16)
        if judged.codes:
            m.no(f"random {i}", stream)
        else:
            good += 1
            m.ok(f"random {i}", stream, bytes(judged.out))
    return good, count - good


def add_encoder(s: Suite, seeds: list[bytes]) -> int:
    """libbrotlienc over its qualities, windows, modes and distance parameters."""
    rng, count = random.Random(6), 0
    files = [(CORPORA / "canterbury" / n).read_bytes() for n in ("alice29.txt", "cp.html", "fields.c", "kennedy.xls", "ptt5", "sum")]
    samples = [b"", b"a", b"ab" * 40, bytes(3000), noise(rng, 2500), noise(rng, 9000, b"abcd")]
    for quality in range(12):
        for wbits in (10, 13, 16, 18, 22, 24):
            for turn in range(4):
                data = files[rng.randrange(6)]
                size = rng.choice((90, 700, 2900, 40000 if quality < 10 else 9000))
                at = rng.randrange(max(1, len(data) - size))
                data = data[at : at + size] if turn else samples[(quality + wbits) % 6]
                postfix = rng.randrange(4)
                params = {0: rng.randrange(3), 1: quality, 2: wbits, 7: postfix, 8: rng.randrange(16) << postfix}
                if rng.random() < 0.2:
                    params[4] = 1
                pieces = [data] if turn < 3 else [data[i : i + 1 + len(data) // 3] for i in range(0, len(data) + 1, 1 + len(data) // 3)]
                stream = reference().encode(pieces, params)
                s.good(f"quality {quality} window {wbits} {params} {len(data)} bytes", stream, data, used=len(stream))
                count += 1
                if len(stream) < 600:
                    seeds.append(stream)
    return count


def corpus_hash(folder: Path) -> str:
    total = hashlib.sha256()
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        data = path.read_bytes()
        total.update(f"{path.relative_to(folder)} {len(data)}\n".encode() + data)
    return total.hexdigest()


def synth_tests(java: str) -> list[tuple[str, bytes, bool, bytes]]:
    """The streams of SynthTest.java and what each should give."""
    found = re.findall(r"public void test(\w+)\(\) \{(?:\s*assumeTrue\(false\);)?\s*byte\[\] compressed = \{(.*?)\};\s*"
                       r"checkSynth\(\s*/\*.*?\*/\s*compressed,\s*(true|false),(.*?)\);\s*\}", java, re.S)
    assert len(found) == java.count("@Test")
    out = []
    for name, body, good, text in found:
        want = b""
        for times, literal in re.findall(r'(?:times\((\d+), )?"((?:[^"\\]|\\.)*)"', text):
            want += literal.encode().decode("unicode_escape").encode("latin-1") * int(times or 1)
        out.append((name, bytes(int(b, 16) for b in re.findall(r"0x(\w\w)", body)), good == "true", want))
    return out


def make_corpus(source: Path) -> None:
    """The explicit step that fills the cache."""
    with tempfile.TemporaryDirectory() as tmp:
        new = Path(tmp) / "upstream"
        (new / "testdata").mkdir(parents=True)
        (new / "synth").mkdir()
        for path in (source / "tests/testdata").glob("*.compressed*"):
            shutil.copyfile(path, new / "testdata" / path.name)
            original = path.name[: path.name.index(".compressed")]
            shutil.copyfile(path.with_name(original), new / "testdata" / original)
        for name, stream, good, want in synth_tests((source / "java/org/brotli/dec/SynthTest.java").read_text()):
            (new / "synth" / f"{name}.br").write_bytes(stream)
            if good:
                (new / "synth" / f"{name}.out").write_bytes(want)
        found = corpus_hash(new)
        if found != CORPUS_SHA:
            raise SystemExit(f"not installed: this source gives {found}, the gate wants {CORPUS_SHA}")
        target = CORPORA / "brotli/upstream"
        if target.exists():
            raise SystemExit(f"{target} exists already")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(new, target)
        print(f"wrote {target}")


def add_corpus(s: Suite, seeds: list[bytes]) -> tuple[int, int]:
    folder = CORPORA / "brotli/upstream"
    assert corpus_hash(folder) == CORPUS_SHA, f"{folder} is not the recorded corpus"
    streams = sorted((folder / "testdata").glob("*.compressed*"))
    for path in streams:
        stream = path.read_bytes()
        data = path.with_name(path.name[: path.name.index(".compressed")]).read_bytes()
        s.good(path.name, stream, data, flags=ALL if len(data) < 270000 else BIG)
        if len(stream) < 600:
            seeds.append(stream)
    synth = sorted((folder / "synth").glob("*.br"))
    for path in synth:
        stream, want = path.read_bytes(), path.with_suffix(".out")
        if want.exists():
            data = want.read_bytes()
            m = Model(stream, len(data))
            assert not m.codes and m.out == data, path.name
            s.good(path.stem, stream, data, used=m.used, flags=ALL if len(data) < 70000 else BIG)
        else:
            m = Model(stream, 1 << 16)
            assert m.codes, path.name
            s.bad(path.stem, stream, m.codes)
        seeds.append(stream)
    return len(streams), len(synth)


def woff2_stream(font: bytes) -> tuple[bytes, int]:
    """The Brotli stream of a WOFF2 file, and the length its table directory declares."""
    tables, packed = struct.unpack_from(">H", font, 12)[0], struct.unpack_from(">I", font, 20)[0]
    at, total = 48, 0
    for _ in range(tables):
        flags = font[at]
        tag = font[at + 1 : at + 5] if flags & 63 == 63 else {10: b"glyf", 11: b"loca"}.get(flags & 63)
        at += 5 if flags & 63 == 63 else 1
        sizes = []
        for _ in range(1 + ((flags >> 6 != 3) if tag in (b"glyf", b"loca") else flags >> 6 != 0)):
            n = 0
            while True:
                n, at = n << 7 | font[at] & 127, at + 1
                if font[at - 1] < 128:
                    break
            sizes.append(n)
        total += sizes[-1]
    return font[at : at + packed], total


def add_fonts(s: Suite) -> int:
    """The WOFF2 files of this machine: the use the decoder exists for."""
    seen = set()
    for root in ("/usr/share", "/opt"):
        for path in sorted(Path(root).rglob("*.woff2")):
            font = path.read_bytes()
            stream, total = woff2_stream(font)
            if font[4:8] == b"ttcf" or stream in seen:
                continue
            seen.add(stream)
            data = reference().decode(stream, total)
            assert data is not None and len(data) == total, path
            s.good(str(path), stream, data, used=len(stream))
    return len(seen)


# ---- Damage ----

ROOM = 1 << 16


def damage(rng: random.Random, stream: bytes) -> bytes:
    data = bytearray(stream)
    for _ in range(rng.choice((1, 1, 1, 2, 4))):
        if not data:
            break
        at = rng.randrange(len(data)) if rng.random() < 0.7 else rng.randrange(min(len(data), 40))
        action = rng.random()
        if action < 0.6:
            data[at] ^= 1 << rng.randrange(8)
        elif action < 0.8:
            data[at] = rng.choice((0, 1, 0x7F, 0x80, 0xFF, rng.randrange(256)))
        elif action < 0.9:
            del data[at]
        else:
            data.insert(at, rng.randrange(256))
    return bytes(data)


def judge(case: tuple[str, bytes, tuple[int, int, int, bytes]]) -> tuple[bool, int]:
    """Our verdict against the model's and libbrotlidec's."""
    name, stream, (status, err, used, out) = case
    m = Model(stream, ROOM)
    assert out == m.out, f"{name}: {len(out)} bytes (status {status}, error {err}), the model has {len(m.out)} and {m.codes}"
    if not m.codes:
        assert (status, err, used) == (DONE, OK, m.used), f"{name}: status {status} error {err}, the model accepts"
        assert reference().decode(stream, ROOM) == out, f"{name}: accepted, libbrotlidec differs"
        return True, err
    assert status == FAILED and err in m.codes, f"{name}: status {status} error {err}, the model gives {m.codes}"
    assert err == OUTPUT or reference().decode(stream, 1 << 24) is None, f"{name}: refused with {err}, libbrotlidec accepts"
    return False, err


# ---- CVE-2026-111497, large inputs, speed ----

def reproducer(distances: bool) -> bytes:
    """One meta-block of 16,777,217 commands without output. With one type of
    command block (or of distance block) the last one needs a switch that no code
    exists for. Affected versions of libbrotlidec ask for more input there."""
    empty = empty_transform()
    code, bits, n = distance_code(1 + (empty << 10), 0, 0)
    bp = BitPacker()
    put_wbits(bp, 16)
    bp.put_int(0b01, 2)                 # the last meta-block, not empty
    put_mlen_nibbles(bp, 1)
    bp.put_varlen_uint8(1)
    if distances:                       # the largest first block of commands, of two types
        bp.put_varlen_uint8(2)
        encode_simple_tree(bp, 4, [0])
        encode_simple_tree(bp, 26, [25])
        bp.put_int((1 << 24) - 1, 24)
    else:
        bp.put_varlen_uint8(1)
    bp.put_varlen_uint8(1)
    bp.put_int(0, 6 + 2)                # NPOSTFIX, NDIRECT, a context mode
    bp.put_varlen_uint8(1)
    bp.put_varlen_uint8(1)
    encode_simple_tree(bp, 256, [0])
    for _ in range(1 + distances):
        encode_simple_tree(bp, 704, [2 << 6 | 2])   # no literals, copy 4, explicit distance
    encode_simple_tree(bp, 64, [code])
    eight = sum(bits << (n * i) for i in range(8)).to_bytes(n, "little")
    body = int.from_bytes(eight * (1 << 21), "little")
    return (body << bp.nbits | bp.bits).to_bytes((bp.nbits + n * (1 << 24) + 7) // 8, "little")


def check_reproducer(prefix: str, folder: Path) -> str:
    """Every call returns, the error is a format error and it stays, here and in the reference."""
    s = Suite()
    for distances in (False, True):
        stream = reproducer(distances)
        said = reference().verdicts([stream[i : i + (1 << 20)] for i in range(0, len(stream), 1 << 20)] + [bytes(9)] * 3)
        assert said[:-4] == [2] * (len(said) - 4) and said[-4:] == [0] * 4, f"this libbrotlidec has CVE-2026-111497: {said[-5:]}"
        s.add(f"reproducer, distances {distances}", stream + bytes(9), FAILED, BLOCK_TYPE, b"", cap=1, used=len(stream),
              flags=ONESHOT | (0 if distances else C65536), calls=256 + distances)
    folder.mkdir()
    (folder / "cases").write_bytes(s.pack())
    subprocess.run([f"{prefix}.O2", folder / "cases", folder / "out"], check=True, timeout=600)
    s.check((folder / "out").read_bytes())
    return f"{len(stream) / 1e6:.0f} MB"


def bench(prefix: str, folder: Path) -> tuple[str, float]:
    """MB/s of decoded data on Silesia files, best of 3, one thread, and the lowest gated ratio."""
    data = b"".join((CORPORA / "silesia" / name).read_bytes()[: 4 << 20] for name in ("dickens", "mozilla", "nci", "samba"))
    lib, rows, lowest = reference(), [], 9.0
    out, size = ctypes.create_string_buffer(len(data)), ctypes.c_size_t()

    def best(call) -> float:
        times = []
        for _ in range(3):
            start = time.perf_counter()
            call()
            times.append(time.perf_counter() - start)
        return min(times)

    def theirs() -> None:
        size.value = len(data)
        assert lib.dec.BrotliDecoderDecompress(len(stream), stream, ctypes.byref(size), out) == 1

    for quality, mode, name in ((5, 1, "quality 5"), (5, 2, "quality 5 in 64 KiB steps"), (9, 1, "quality 9")):
        stream = lib.encode([data], {1: quality, 2: 22})
        file, times = folder / "bench", []
        for rounds in (0, 4):
            file.write_bytes(struct.pack("<III", mode, rounds, len(data)) + stream)
            times.append(best(lambda: subprocess.run([f"{prefix}.O2", file], check=True)))
        ours, other = 4 * len(data) / 1e6 / (times[1] - times[0]), len(data) / 1e6 / best(theirs)
        rows.append(f"{name} {ours:,.0f} MB/s ({ours / other:.2f}x libbrotlidec's {other:,.0f})")
        if mode == 1:
            lowest = min(lowest, ours / other)
    return ", ".join(rows), lowest


GROUPS = (add_distances, add_ring_rules, add_words, add_sizes, add_far, add_switches, add_limits, add_cut)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench", action="store_true", help="only time the decoder")
    parser.add_argument("--make-corpus", type=Path, metavar="SOURCE", help="fill the cache from a google/brotli checkout")
    args = parser.parse_args()
    if args.make_corpus:
        make_corpus(args.make_corpus)
        return
    if not (CORPORA / "brotli/upstream").is_dir() and not args.bench:
        raise SystemExit(f"AT-CMP-13 SKIPPED: {CORPORA / 'brotli/upstream'} is missing, run --make-corpus with a google/brotli checkout")

    here = Path(__file__).resolve()
    scripts = here.parents[1] / "scripts"
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        prefix = subprocess.check_output([scripts / "build.sh", "-o", tmp, here.with_suffix(".npk")], text=True).strip()
        rows, lowest = bench(prefix, folder)  # before anything else runs
        assert lowest >= 0.25, f"below the 0.25x floor: {rows}"
        if args.bench:
            print(rows)
            return

        made, real, given, broken = (Suite() for _ in range(4))
        m = Maker(made)
        for add in GROUPS:
            add(m)
        good, slipped = add_random(m, 1200)
        assert good >= 700 and slipped >= 100, (good, slipped)
        assert all(m.refused.get(e) for e in (BLOCK_SIZE, TRUNCATED, TRANSFORM, BEFORE_START)), m.refused
        seeds: list[bytes] = []
        encoded = add_encoder(real, seeds)
        fonts = add_fonts(real)
        testdata, synth = add_corpus(given, seeds)
        rng, damaged = random.Random(SEED + 1), []
        for i in range(8000):
            stream = damage(rng, rng.choice(seeds if i % 2 else m.seeds))
            damaged.append(stream)
            broken.add(f"damaged {i} {stream[:60].hex()}", stream, None, None, cap=ROOM, flags=FINISH | C7 | C4096 | ONESHOT)

        # The unit checks, the static analysis and the suites do not depend on each other.
        with ThreadPoolExecutor() as pool:
            jobs = [pool.submit(subprocess.run, [f"{prefix}.{level}"], check=True) for level in ("O0", "O2")]
            jobs.append(pool.submit(subprocess.run, [scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True))
            (folder / "huge").write_bytes(struct.pack("<III", 3, 130, 0))
            jobs.append(pool.submit(subprocess.run, [f"{prefix}.O2", folder / "huge"], check=True))
            cve = pool.submit(check_reproducer, prefix, folder / "cve")
            for i, suite in enumerate((made, real, given)):
                jobs.append(pool.submit(run_suite, suite, prefix, folder / str(i)))
            got = run_suite(broken, prefix, folder / "damaged")
            for job in jobs:
                job.result()
            size = cve.result()
        cases = [(c[0], stream, result) for c, stream, result in zip(broken.cases, damaged, got)]
        with ProcessPoolExecutor(4) as pool:
            verdicts = list(pool.map(judge, cases, chunksize=100))
        accepted = sum(v[0] for v in verdicts)

    print(f"AT-CMP-13 (WP-16) PASS: {testdata} files and {synth} synthetic streams of google/brotli, {len(made.cases):,} written streams "
          f"({sum(FAILED == c[2] for c in made.cases)} refused), {encoded} libbrotlienc {reference().version} streams, {fonts} WOFF2 fonts, {len(verdicts):,} damaged "
          f"streams ({accepted:,} accepted, {len(verdicts) - accepted:,} refused); whole, chunked, on-demand window and one-shot, "
          f"-O0 == -O2; both CVE-2026-111497 reproducers ({size}) refused; an input above 2 GiB; NIKOS gate passed; {rows}")


if __name__ == "__main__":
    main()
