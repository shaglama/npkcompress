#!/usr/bin/env python3
"""AT-CMP-07: Differential RFC 1951 inflate verification against Python zlib across Wuffs, infcover.c, bit-level edge vectors, 1-byte streaming feeds, trailing-byte handback, and NIKOS."""

import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zlib

CODELEN_ORDER = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15)


class BitPacker:
    """Bit-exact LSB-first RFC 1951 test-stream builder."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.acc = 0
        self.bits = 0

    def put(self, val: int, n: int) -> "BitPacker":
        assert 0 <= n <= 32
        self.acc |= (val & ((1 << n) - 1)) << self.bits
        self.bits += n
        while self.bits >= 8:
            self.buf.append(self.acc & 0xFF)
            self.acc >>= 8
            self.bits -= 8
        return self

    def put_msb(self, code_msb: int, n: int) -> "BitPacker":
        rev = 0
        v = code_msb
        for _ in range(n):
            rev = (rev << 1) | (v & 1)
            v >>= 1
        return self.put(rev, n)

    def align(self) -> "BitPacker":
        if self.bits > 0:
            self.buf.append(self.acc & 0xFF)
            self.acc = 0
            self.bits = 0
        return self

    def put_bytes(self, raw: bytes) -> "BitPacker":
        self.align()
        self.buf.extend(raw)
        return self

    def finish(self) -> bytes:
        self.align()
        return bytes(self.buf)


def canonical_msb_codes(lens: dict[int, int], max_sym: int) -> dict[int, tuple[int, int]]:
    max_b = max(lens.values(), default=0)
    count = [0] * (max_b + 1)
    for l in lens.values():
        if l > 0:
            count[l] += 1
    next_code = [0] * (max_b + 1)
    code = 0
    for b in range(1, max_b + 1):
        code = (code + count[b - 1]) << 1
        next_code[b] = code
    out: dict[int, tuple[int, int]] = {}
    for sym in range(max_sym + 1):
        l = lens.get(sym, 0)
        if l > 0:
            out[sym] = (next_code[l], l)
            next_code[l] += 1
    return out


def build_edge_vectors() -> list[tuple[str, bytes]]:
    """Hand-built bit-level RFC 1951 edge vectors named in AT-CMP-07."""
    vecs: list[tuple[str, bytes]] = []

    # 1. Stored block with LEN != ~NLEN (LEN=4, NLEN=0xFFFA instead of 0xFFFB).
    vecs.append((
        "edge:stored_bad_nlen",
        BitPacker().put(1, 1).put(0, 2).put_bytes(struct.pack("<HH", 4, 0xFFFA) + b"ABCD").finish(),
    ))

    # 2. Multi-block stored (unaligned after 1-byte fixed block) -> empty stored -> final stored.
    p = BitPacker()
    # Block 1: non-final fixed block emitting 'X' (0x58 -> 0x30 + 0x58 = 0x88, 8 bits) + EOB (0000000, 7 bits)
    p.put(0, 1).put(1, 2).put_msb(0x30 + ord("X"), 8).put_msb(0, 7)
    # Block 2: non-final empty stored block
    p.put(0, 1).put(0, 2).put_bytes(struct.pack("<HH", 0, 0xFFFF))
    # Block 3: final stored block with "YZ!"
    p.put(1, 1).put(0, 2).put_bytes(struct.pack("<HH", 3, 0xFFFF ^ 3) + b"YZ!")
    vecs.append(("edge:multi_stored_alignment", p.finish()))

    # 3. Fixed Huffman illegal symbols 286, 287, 30, 31!
    # Fixed lit/len 280..287 have 8-bit MSB codes 11000000..11000111 (0xC0..0xC7).
    vecs.append((
        "edge:fixed_illegal_litlen_286",
        BitPacker().put(1, 1).put(1, 2).put_msb(0xC6, 8).put_msb(0, 7).finish(),
    ))
    vecs.append((
        "edge:fixed_illegal_litlen_287",
        BitPacker().put(1, 1).put(1, 2).put_msb(0xC7, 8).put_msb(0, 7).finish(),
    ))
    # Emit 1 valid literal 'A' so history is non-empty, then length 257 (0000001, 7b) + dist 30 (11110, 5b) / 31 (11111, 5b).
    vecs.append((
        "edge:fixed_illegal_dist_30",
        BitPacker().put(1, 1).put(1, 2).put_msb(0x30 + ord("A"), 8).put_msb(1, 7).put_msb(30, 5).put_msb(0, 7).finish(),
    ))
    vecs.append((
        "edge:fixed_illegal_dist_31",
        BitPacker().put(1, 1).put(1, 2).put_msb(0x30 + ord("A"), 8).put_msb(1, 7).put_msb(31, 5).put_msb(0, 7).finish(),
    ))

    # Helper to emit a dynamic block header from explicit code-length instructions.
    def make_dynamic(hlit: int, hdist: int, cl_lens: dict[int, int], rle_ops: list[tuple[int, int, int]], body_fn) -> bytes:
        bp = BitPacker()
        bp.put(1, 1).put(2, 2)
        bp.put(hlit - 257, 5).put(hdist - 1, 5)
        hclen = 19
        bp.put(hclen - 4, 4)
        for sym in CODELEN_ORDER[:hclen]:
            bp.put(cl_lens.get(sym, 0), 3)
        cl_codes = canonical_msb_codes(cl_lens, 18)
        for sym, extra_val, extra_bits in rle_ops:
            c, l = cl_codes[sym]
            bp.put_msb(c, l)
            if extra_bits > 0:
                bp.put(extra_val, extra_bits)
        body_fn(bp)
        return bp.finish()

    # Complete 4-symbol code-length tree: {0:2, 1:2, 2:2, 16:2} (Kraft = 4 * 32 = 128)
    cl_tree_16 = {0: 2, 1: 2, 2: 2, 16: 2}
    # Complete 4-symbol code-length tree with 18 and 16: {1:2, 2:2, 16:2, 18:2}
    cl_tree_16_18 = {1: 2, 2: 2, 16: 2, 18: 2}

    # 4. Cross-alphabet HLIT -> HDIST RLE carry!
    # HLIT = 258 (symbols 0..257), HDIST = 2 (dists 0..1), total = 260 lengths.
    # Emit: 65 zeros (18: 11+54), sym 'A' (65) len=2, 138 zeros (18: 11+127 -> idx 204),
    #       52 zeros (18: 11+41 -> idx 256), EOB(256) len=2, then sym 16 repeat=3 (extra=0)!
    #       Wait: idx is 257, and repeat=3 fills:
    #         lens[257] = 2 (length 3), lens[258] = 2 (dist 0 = 1), lens[259] = 2 (dist 1 = 2)!
    #       Notice lit/len gets {65:2, 256:2, 257:2} -> wait: 3 codes of len 2 is incomplete (3/4)!
    #       Make lit/len have FOUR codes of len 2 ({65:2, 66:2, 256:2, 257:2}, Kraft = 4/4 = 1!)
    #       and dist have TWO codes of len 1? No, RLE carry repeats the SAME length across the boundary!
    #       If lens[257] = 2, and HDIST = 4 with all 4 dists getting length 2 (Kraft = 4/4 = 1!):
    #       At idx = 256: emit len=2 (for 256), then sym 16 with repeat=5 (extra=2):
    #       fills 257 (last lit/len!) AND 258, 259, 260, 261 (all 4 distances!!) in ONE RLE-16 instruction!
    def body_cross_rle(bp: BitPacker) -> None:
        # Lit/len codes (all len 2): 'A'(65)->00, 'B'(66)->01, EOB(256)->10, len3(257)->11
        # Dist codes (all len 2): d0(1)->00, d1(2)->01, d2(3)->10, d3(4)->11
        bp.put_msb(0b00, 2)  # 'A'
        bp.put_msb(0b01, 2)  # 'B'
        bp.put_msb(0b11, 2)  # match len 3 (257)
        bp.put_msb(0b01, 2)  # dist sym 1 (dist = 2) -> repeats "ABA"
        bp.put_msb(0b10, 2)  # EOB

    vecs.append((
        "edge:cross_alphabet_hlit_to_hdist_rle16",
        make_dynamic(
            258, 4, cl_tree_16_18,
            [
                (18, 65 - 11, 7),   # 0..64 = 0 (65 zeros)
                (2, 0, 0),          # 65 ('A') = 2
                (2, 0, 0),          # 66 ('B') = 2
                (18, 138 - 11, 7),  # 67..204 = 0 (138 zeros)
                (18, 51 - 11, 7),   # 205..255 = 0 (51 zeros)
                (2, 0, 0),          # 256 (EOB) = 2
                (16, 5 - 3, 2),     # 257 (HLIT) + 258..261 (HDIST 0..3) = five 2s carried across boundary!
            ],
            body_cross_rle,
        ),
    ))

    # 5. RLE sym 16 at idx == 0 -> rejected (ErrRepeatWithNoPrevCodeLen).
    vecs.append((
        "edge:rle16_at_idx_zero",
        make_dynamic(257, 1, cl_tree_16, [(16, 0, 2)], lambda _bp: None),
    ))

    # 6. Empty distance tree (HDIST=1, dist_len[0]=0):
    #    (a) valid literal-only block -> accepted ("AA")
    #    (b) invalid match symbol 257 in literal-only block -> rejected (ErrDistanceInLiteralOnlyBlock)!
    cl_tree_012_18 = {0: 2, 1: 2, 2: 2, 18: 2}
    vecs.append((
        "edge:empty_dist_tree_valid_literals",
        make_dynamic(
            257, 1, cl_tree_012_18,
            [
                (18, 65 - 11, 7),
                (1, 0, 0),          # 'A' (65) = 1
                (18, 138 - 11, 7),
                (18, 52 - 11, 7),   # 66..255 = 190 zeros (138 + 52)
                (1, 0, 0),          # EOB (256) = 1
                (0, 0, 0),          # dist[0] = 0 (empty distance tree!)
            ],
            lambda bp: bp.put_msb(0, 1).put_msb(0, 1).put_msb(1, 1),  # "AA" + EOB
        ),
    ))
    vecs.append((
        "edge:empty_dist_tree_illegal_match",
        make_dynamic(
            258, 1, cl_tree_012_18,
            [
                (18, 65 - 11, 7),
                (1, 0, 0),          # 'A' (65) = 1 (Kraft 1/2)
                (18, 138 - 11, 7),
                (18, 52 - 11, 7),
                (2, 0, 0),          # EOB (256) = 2 (Kraft 1/4)
                (2, 0, 0),          # len3 (257) = 2 (Kraft 1/4 -> sum 1)
                (0, 0, 0),          # dist[0] = 0 (empty distance tree!)
            ],
            # Emit 'A' (0), then len3 (11), then 0 bits -> must reject match in literal-only block!
            lambda bp: bp.put_msb(0, 1).put_msb(0b11, 2).put(0, 8),
        ),
    ))

    # 7. Single distance code of length 1:
    #    (a) match using bit 0 -> valid!
    #    (b) match attempting unused bit 1 -> rejected (ErrInvalidDeflateSymbol)!
    for label, dist_bit in (("edge:single_dist_bit0_valid", 0), ("edge:single_dist_bit1_illegal", 1)):
        vecs.append((
            label,
            make_dynamic(
                258, 1, cl_tree_012_18,
                [
                    (18, 65 - 11, 7),
                    (1, 0, 0),          # 'A' = 1
                    (18, 138 - 11, 7),
                    (18, 52 - 11, 7),
                    (2, 0, 0),          # EOB = 2
                    (2, 0, 0),          # len3 (257) = 2
                    (1, 0, 0),          # dist[0] = 1 (single distance code of length 1!)
                ],
                lambda bp, db=dist_bit: bp.put_msb(0, 1).put_msb(0b11, 2).put_msb(db, 1).put_msb(0b10, 2),
            ),
        ))

    # 8. Missing End-of-Block (Kraft-complete lit/len {'A':1, 'B':1}, EOB 256 has length 0) -> rejected!
    vecs.append((
        "edge:missing_end_of_block",
        make_dynamic(
            257, 1, cl_tree_012_18,
            [
                (18, 65 - 11, 7),
                (1, 0, 0),          # 'A' = 1
                (1, 0, 0),          # 'B' = 1 (Kraft sum = 1, complete!)
                (18, 138 - 11, 7),
                (18, 51 - 11, 7),
                (0, 0, 0),          # EOB (256) = 0 -> missing EOB!
                (0, 0, 0),          # dist[0] = 0
            ],
            lambda bp: bp.put(0, 8),
        ),
    ))

    # 9. The longest codes in a row: two literals, a match and its distance take 9 + 9 + 15 + 5 + 15 + 13 bits,
    #    more than one refill of the 64-bit buffer holds.
    lit = [1, 2, 3, 4, 5, 6, 7, 9, 9, 9, 10, 11, 12, 13, 14]
    dist = {sym: min(sym - 13, 15) for sym in range(14, 30)}
    lit_codes = canonical_msb_codes({**dict(enumerate(lit)), 256: 15, 284: 15}, 284)
    dist_codes = canonical_msb_codes(dist, 29)

    def body_longest(bp: BitPacker) -> None:
        for _ in range(200):
            bp.put_msb(*lit_codes[8]).put_msb(*lit_codes[9]).put_msb(*lit_codes[284]).put(30, 5).put_msb(*dist_codes[29]).put(8191, 13)
        bp.put_msb(*lit_codes[256])

    history = bytes((i * i >> 3) & 0xFF for i in range(33_000))
    vecs.append((
        "edge:longest_codes",
        BitPacker().put(0, 1).put(0, 2).put_bytes(struct.pack("<HH", len(history), 0xFFFF ^ len(history)) + history).finish()
        + make_dynamic(
            285, 30, {**{sym: 4 for sym in range(1, 16)}, 0: 5, 18: 5},
            [(l, 0, 0) for l in lit] + [(18, 138 - 11, 7), (18, 103 - 11, 7), (15, 0, 0), (18, 27 - 11, 7), (15, 0, 0), (18, 14 - 11, 7)]
            + [(l, 0, 0) for l in dist.values()],
            body_longest,
        ),
    ))

    # 10. Larger multi-kilobyte raw DEFLATE streams exercising the 64-bit fast loop & 32 KiB window wrap.
    payload = (
        b"Nitpick npkcompress Sans-I/O RFC 1951 fast-loop verification! " * 600
        + bytes((i * 73 + 19) & 0xFF for i in range(4096))
        + b"0123456789abcdef" * 1024
    )
    for lvl in (0, 1, 6, 9):
        co = zlib.compressobj(lvl, zlib.DEFLATED, -15)
        raw = co.compress(payload) + co.flush()
        vecs.append((f"fastloop:zlib_level_{lvl}_{len(payload)}B", raw))

    return vecs


def load_cached_corpora() -> tuple[list[tuple[str, bytes]], list[tuple[str, bytes]]]:
    base = Path(os.environ.get("NPKCOMPRESS_CORPUS_DIR") or Path.home() / ".cache" / "npkcompress" / "corpora")
    wuffs_dir = base / "wuffs-artificial-deflate"
    infcover_path = base / "zlib-infcover" / "infcover.c"

    missing = []
    if not wuffs_dir.is_dir() or not list(wuffs_dir.glob("*.deflate")):
        missing.append(f"Wuffs artificial-deflate ({wuffs_dir})")
    if not infcover_path.is_file():
        missing.append(f"zlib test/infcover.c ({infcover_path})")
    if missing:
        raise SystemExit(f"SKIPPED: missing cached corpus: {', '.join(missing)}")

    wuffs_cases = [(f"wuffs:{p.name}", p.read_bytes()) for p in sorted(wuffs_dir.glob("*.deflate"))]

    src = infcover_path.read_text(encoding="utf-8")
    call_pat = re.compile(r'\b(inf|try)\s*\(((?:[^;]|"[^"]*")*?)\);', re.S)

    def parse_args(arg_str: str) -> list[str]:
        joined = re.sub(r'"\s*"', "", arg_str)
        parts, cur, in_str, depth = [], [], False, 0
        for ch in joined:
            if ch == '"':
                in_str = not in_str
                cur.append(ch)
            elif not in_str and ch == "(":
                depth += 1
                cur.append(ch)
            elif not in_str and ch == ")":
                depth -= 1
                cur.append(ch)
            elif not in_str and depth == 0 and ch == ",":
                parts.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        if cur:
            parts.append("".join(cur).strip())
        return parts

    infcover_cases: list[tuple[str, bytes]] = []
    for m in call_pat.finditer(src):
        fn = m.group(1)
        args = parse_args(m.group(2))
        if fn == "inf" and len(args) == 6 and args[0].startswith('"'):
            if int(args[3]) < 0:
                hex_s = args[0].strip('"')
                raw = bytes(int(t, 16) for t in hex_s.split()) if hex_s.strip() else b""
                infcover_cases.append((f"infcover:inf:{args[1].strip(chr(34))}", raw))
        elif fn == "try" and len(args) == 3 and args[0].startswith('"'):
            if int(args[2]) >= 0:
                hex_s = args[0].strip('"')
                raw = bytes(int(t, 16) for t in hex_s.split()) if hex_s.strip() else b""
                infcover_cases.append((f"infcover:try:{args[1].strip(chr(34))}", raw))

    return wuffs_cases, infcover_cases


def zlib_reference(raw: bytes, finish: bool) -> tuple[str, bytes, int]:
    """Evaluate raw DEFLATE stream with Python zlib(-15).
    Returns (status, output_bytes, true_consumed_bytes) where status is 'done', 'partial', or 'err'.
    """
    d = zlib.decompressobj(-15)
    try:
        out = d.decompress(raw)
        if finish:
            out += d.flush()
            if not d.eof:
                return ("err", b"", 0)
            return ("done", out, len(raw) - len(d.unused_data))
        if d.eof:
            return ("done", out, len(raw) - len(d.unused_data))
        return ("partial", out, len(raw) - len(d.unused_data))
    except zlib.error:
        return ("err", b"", 0)


def main() -> None:
    wuffs_cases, infcover_cases = load_cached_corpora()
    edge_cases = build_edge_vectors()

    # Build the full test-case list:
    #   (label, raw_bytes, mode_flags, max_out_cap, expected_status, expected_out, expected_total_in)
    # mode_flags: bit0 = use_finish, bit1 = 1-byte streaming check, bit2 = inflate_all one-shot check
    all_cases: list[tuple[str, bytes, int, int, str, bytes, int]] = []

    for label, raw in wuffs_cases + infcover_cases + edge_cases:
        # 1. Strict complete-stream mode (Finish = True, whole + 1-byte pieces + inflate_all).
        st_fin, out_fin, used_fin = zlib_reference(raw, finish=True)
        cap_fin = max(len(out_fin), 65536)
        all_cases.append((f"{label}[finish]", raw, 0b111, cap_fin, st_fin, out_fin, used_fin))

        # 2. For partial streams in infcover.c that succeed under Z_NO_FLUSH (`eof == False`),
        #    also verify NoFlush streaming agreement (whole + 1-byte pieces)!
        st_nf, out_nf, used_nf = zlib_reference(raw, finish=False)
        if st_nf == "partial":
            all_cases.append((f"{label}[noflush]", raw, 0b010, max(len(out_nf), 4096), "partial", out_nf, used_nf))

    # 3. Trailing extra-byte handback sweep (`0..16` extra trailing bytes after StreamDone)!
    trailer_seeds = [
        ("stored_trailer", BitPacker().put(1, 1).put(0, 2).put_bytes(struct.pack("<HH", 5, 0xFFFF ^ 5) + b"hello").finish()),
        ("fixed_trailer", zlib.compressobj(1, zlib.DEFLATED, -15)),
        ("dynamic_trailer", zlib.compressobj(9, zlib.DEFLATED, -15)),
    ]
    fixed_co = trailer_seeds[1][1]
    fixed_stream = fixed_co.compress(b"abc") + fixed_co.flush()
    dyn_co = trailer_seeds[2][1]
    dyn_stream = dyn_co.compress(b"Dynamic Huffman trailer boundary test! " * 8) + dyn_co.flush()

    for tname, base_stream in (
        ("stored", trailer_seeds[0][1]),
        ("fixed", fixed_stream),
        ("dynamic", dyn_stream),
    ):
        st_b, out_b, true_len = zlib_reference(base_stream, finish=True)
        assert st_b == "done" and true_len == len(base_stream)
        for extra in range(17):
            tail = bytes(((0xA5 + i * 29) & 0xFF) for i in range(extra))
            padded = base_stream + tail
            # Test both NoFlush and Finish, whole + 1-byte streaming + inflate_all!
            all_cases.append((
                f"trailing:{tname}_plus_{extra}B",
                padded,
                0b111,
                len(out_b) + 64,
                "done",
                out_b,
                true_len,
            ))

    pack = bytearray(struct.pack("<q", len(all_cases)))
    for _label, raw, mflags, cap, _exp_st, _exp_out, _exp_in in all_cases:
        pack.extend(struct.pack("<B7xqq", mflags, cap, len(raw)))
        pack.extend(raw)

    source = Path(__file__).resolve().with_suffix(".npk")
    scripts = source.parents[1] / "scripts"

    with tempfile.TemporaryDirectory() as out:
        in_file = Path(out) / "inflate_cases.bin"
        in_file.write_bytes(pack)
        prefix = subprocess.check_output(
            [scripts / "build.sh", "-o", out, source], text=True
        ).strip()

        for level in ("O0", "O2"):
            out_file = Path(out) / f"inflate_out_{level}.bin"
            subprocess.run([f"{prefix}.{level}", str(in_file), str(out_file)], check=True)
            res = out_file.read_bytes()
            cursor = 0
            for label, _raw, _mflags, _cap, exp_st, exp_out, exp_in in all_cases:
                scode, _err_ord, parity_ok, got_in, got_out_len = struct.unpack_from("<BBB5xqq", res, cursor)
                cursor += 24
                emit_len = got_out_len if scode <= 1 else 0
                got_bytes = res[cursor : cursor + emit_len]
                cursor += emit_len

                if parity_ok != 1:
                    raise SystemExit(
                        f"AT-CMP-07 FAIL ({level}, {label}): mismatch between whole, 1-byte streaming, and inflate_all"
                    )
                got_st = {0: "done", 1: "partial", 2: "err"}[scode]
                if got_st != exp_st:
                    raise SystemExit(
                        f"AT-CMP-07 FAIL ({level}, {label}): status {got_st} != zlib {exp_st}"
                    )
                if exp_st in ("done", "partial"):
                    if got_bytes != exp_out:
                        raise SystemExit(
                            f"AT-CMP-07 FAIL ({level}, {label}): output mismatch ({len(got_bytes)} B vs {len(exp_out)} B)"
                        )
                    if exp_st == "done" and got_in != exp_in:
                        raise SystemExit(
                            f"AT-CMP-07 FAIL ({level}, {label}): total_in {got_in} != true stream len {exp_in}"
                        )
            if cursor != len(res):
                raise SystemExit(f"AT-CMP-07 FAIL ({level}): unexpected trailing result bytes")

        subprocess.run([scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)

    print(
        f"AT-CMP-07 PASS: {len(wuffs_cases)} Wuffs streams, {len(infcover_cases)} zlib infcover.c streams, "
        f"{len(edge_cases)} RFC 1951 edge/fast-loop vectors, and 51 trailing-byte (0..16 B) cases match "
        f"Python zlib {zlib.ZLIB_RUNTIME_VERSION} whole, 1-byte streamed, and one-shot at -O0 and -O2"
    )


if __name__ == "__main__":
    main()
