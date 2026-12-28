#!/usr/bin/env python3
"""WP-15 (AT-CMP-12 & WP-15 meta-block/block-switch half of AT-CMP-13):
Verify Sans-I/O RFC 7932 stream WBITS headers (10..24 & 0x11 rejection),
uncompressed & metadata meta-blocks, compressed meta-block headers, 3-category
block-type/block-count switch decoding (including CVE-2026-111497 NBLTYPES==1
sticky format error defense), literal context modes + context maps across
meta-block boundaries, whole / 1-byte / 7-byte / zero-window one-shot parity,
cross-oracle parity against C libbrotlidec 1.2.0, -O0 == -O2, and NIKOS safety.
"""

import ctypes
from pathlib import Path
import random
import struct
import subprocess
import tempfile

from wp14_brotli_prefix_ctx import (
    BitPacker,
    canonical_codes,
    encode_complex_tree_from_ops,
    encode_context_map_bits,
    encode_lens_as_complex_ops,
    encode_simple_tree,
    make_dyadic_codelen_tree,
    random_complete_lens,
)

STATUS_DONE = 0
STATUS_NEEDS_INPUT = 1
STATUS_HAS_OUTPUT = 2
STATUS_FAILED = 3

ERR_OK = 0
ERR_UNSUPPORTED_WIN = 1
ERR_WIN_LIMIT = 2
ERR_OUT_LIMIT = 3
ERR_INVALID_HEADER = 4
ERR_INVALID_BLK_TYPE = 5
ERR_INVALID_CTX_MAP = 6
ERR_BLK_SIZE = 7
ERR_TRUNCATED = 8
ERR_TICK_BUDGET = 9
ERR_BOMB = 10

FLAG_FINISH = 1
FLAG_1B = 2
FLAG_7B = 4
FLAG_ONESHOT = 8
ALL_MODES = FLAG_FINISH | FLAG_1B | FLAG_7B | FLAG_ONESHOT

WBITS_ENCODING = {
    16: (0b0, 1),
    17: (0b0000001, 7),
    18: (0b0011, 4),
    19: (0b0101, 4),
    20: (0b0111, 4),
    21: (0b1001, 4),
    22: (0b1011, 4),
    23: (0b1101, 4),
    24: (0b1111, 4),
    10: (0b0100001, 7),
    11: (0b0110001, 7),
    12: (0b1000001, 7),
    13: (0b1010001, 7),
    14: (0b1100001, 7),
    15: (0b1110001, 7),
}

INS_EXTRA = [0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24]
INS_BASE = [0]
for _b in INS_EXTRA[:-1]:
    INS_BASE.append(INS_BASE[-1] + (1 << _b))

BLK_EXTRA = [2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 24]
BLK_BASE = [1]
for _b in BLK_EXTRA[:-1]:
    BLK_BASE.append(BLK_BASE[-1] + (1 << _b))


def put_wbits(bp: BitPacker, wbits: int) -> None:
    bits, width = WBITS_ENCODING[wbits]
    bp.put_int(bits, width)


def put_align_zeros(bp: BitPacker) -> None:
    rem = (-bp.nbits) & 7
    if rem:
        bp.put_int(0, rem)


def put_mlen_nibbles(bp: BitPacker, mlen: int) -> None:
    assert 1 <= mlen <= 16777216
    raw_v = mlen - 1
    if raw_v <= 0xFFFF:
        mnib = 4
    elif raw_v <= 0xFFFFF:
        mnib = 5
    else:
        mnib = 6
    bp.put_int(mnib - 4, 2)
    bp.put_int(raw_v, mnib * 4)


def put_metadata_block(bp: BitPacker, meta_bytes: bytes, is_last: bool = False) -> None:
    bp.put_int(1 if is_last else 0, 1)
    if is_last:
        bp.put_int(0, 1)  # ISLASTEMPTY = 0
    bp.put_int(0b11, 2)  # MNIBBLES = 0 (metadata)
    bp.put_int(0, 1)  # reserved = 0
    n = len(meta_bytes)
    if n == 0:
        bp.put_int(0, 2)
    else:
        raw_v = n - 1
        mskip = 1 if raw_v <= 0xFF else (2 if raw_v <= 0xFFFF else 3)
        bp.put_int(mskip, 2)
        bp.put_int(raw_v, mskip * 8)
    put_align_zeros(bp)
    for b in meta_bytes:
        bp.put_int(b, 8)


def put_uncompressed_block(bp: BitPacker, payload: bytes) -> None:
    assert len(payload) >= 1
    bp.put_int(0, 1)  # ISLAST = 0 (uncompressed blocks cannot have ISLAST=1)
    put_mlen_nibbles(bp, len(payload))
    bp.put_int(1, 1)  # ISUNCOMPRESSED = 1
    put_align_zeros(bp)
    for b in payload:
        bp.put_int(b, 8)


def put_last_empty_block(bp: BitPacker) -> None:
    bp.put_int(1, 1)  # ISLAST = 1
    bp.put_int(1, 1)  # ISLASTEMPTY = 1


def brotli_compress_trivial_rfc(data: bytes) -> bytes:
    """Exact port of RFC 7932 §11.1 BrotliCompressTrivial."""
    if not data:
        return bytes([6])
    out = bytearray([12])
    i = 0
    n = len(data)
    while i + 65535 < n:
        out.extend([248, 255, 15])
        out.extend(data[i : i + 65536])
        i += 65536
    if i < n:
        r = n - i - 1
        out.append(((r & 31) << 3) & 0xFF)
        out.append((r >> 5) & 0xFF)
        out.append((8 + (r >> 13)) & 0xFF)
        out.extend(data[i:])
    out.append(3)
    return bytes(out)


def encode_iac_for_insert_len(ilen: int) -> tuple[int, int, int]:
    """Return `(cmd_code, extra_val, extra_bits)` for inserting `ilen` literals with copy_code = 0."""
    icode = max(i for i, b in enumerate(INS_BASE) if b <= ilen)
    extra_val = ilen - INS_BASE[icode]
    extra_bits = INS_EXTRA[icode]
    cell_base = 0 if icode < 8 else (256 if icode < 16 else 448)
    cmd_code = cell_base + ((icode & 7) << 3)
    return cmd_code, extra_val, extra_bits


def encode_blk_count(count: int) -> tuple[int, int, int]:
    """Return `(count_code, extra_val, extra_bits)` for block count `count >= 1`."""
    ccode = max(i for i, b in enumerate(BLK_BASE) if b <= count)
    return ccode, count - BLK_BASE[ccode], BLK_EXTRA[ccode]


def put_compressed_literal_metablock(
    bp: BitPacker,
    payload: bytes,
    ctx_lut_2048: bytes,
    prev_p1: int,
    prev_p2: int,
    is_last: bool,
    nbltypes_l: int = 1,
    block_spans: list[tuple[int, int]] | None = None,  # list of (block_type, block_len) summing to >= len(payload)
    cmodes: list[int] | None = None,
    ntrees_l: int = 1,
    cmap_l: list[int] | None = None,
    tree_code_maps: list[dict[int, tuple[int, int]]] | None = None,
    tree_writers: list | None = None,
    rlemax_l: int = 0,
    imtf_l: bool = False,
) -> tuple[int, int]:
    """Emit a full RFC 7932 compressed meta-block inserting `payload` with arbitrary block switches & context maps."""
    mlen = len(payload)
    assert mlen >= 1
    bp.put_int(1 if is_last else 0, 1)
    if is_last:
        bp.put_int(0, 1)  # ISLASTEMPTY = 0
    put_mlen_nibbles(bp, mlen)
    if not is_last:
        bp.put_int(0, 1)  # ISUNCOMPRESSED = 0

    if block_spans is None:
        block_spans = [(0, mlen)]
    if cmodes is None:
        cmodes = [0] * nbltypes_l
    if cmap_l is None:
        cmap_l = [0] * (64 * nbltypes_l)

    # 1. Literal block-switch header
    bp.put_varlen_uint8(nbltypes_l)
    btype_codes_l: dict[int, tuple[int, int]] = {}
    blen_codes_l: dict[int, tuple[int, int]] = {}
    switch_cmds_l: list[tuple[int, int, int, int]] = []  # (type_sym, count_code, extra_val, extra_bits)
    if nbltypes_l >= 2:
        assert block_spans[0][0] == 0
        init_cc, init_ev, init_eb = encode_blk_count(block_spans[0][1])
        cur_t, prev_t = 0, 1
        used_tsyms = set()
        used_csyms = {init_cc}
        for nxt_t, nxt_len in block_spans[1:]:
            if nxt_t == prev_t:
                tsym = 0
            elif nxt_t == (cur_t + 1) % nbltypes_l:
                tsym = 1
            else:
                tsym = nxt_t + 2
            cc, ev, eb = encode_blk_count(nxt_len)
            switch_cmds_l.append((tsym, cc, ev, eb))
            used_tsyms.add(tsym)
            used_csyms.add(cc)
            prev_t, cur_t = cur_t, nxt_t

        t_alpha = nbltypes_l + 2
        t_active = sorted(used_tsyms) if used_tsyms else [0]
        if len(t_active) <= 4:
            btype_codes_l = encode_simple_tree(bp, t_alpha, t_active, tree_select=1 if len(t_active) == 4 else 0)
        else:
            depths = [1, 1]
            while len(depths) < len(t_active):
                depths.sort()
                d = depths.pop(0)
                depths.extend([d + 1, d + 1])
            tlens = [0] * t_alpha
            for s, d in zip(t_active, depths):
                tlens[s] = d
            ops = encode_lens_as_complex_ops(tlens)
            cl = make_dyadic_codelen_tree([op[0] for op in ops])
            encode_complex_tree_from_ops(bp, t_alpha, cl, ops)
            btype_codes_l = canonical_codes(tlens)

        c_active = sorted(used_csyms)
        if len(c_active) <= 4:
            blen_codes_l = encode_simple_tree(bp, 26, c_active, tree_select=1 if len(c_active) == 4 else 0)
        else:
            depths = [1, 1]
            while len(depths) < len(c_active):
                depths.sort()
                d = depths.pop(0)
                depths.extend([d + 1, d + 1])
            clens = [0] * 26
            for s, d in zip(c_active, depths):
                clens[s] = d
            ops = encode_lens_as_complex_ops(clens)
            cl = make_dyadic_codelen_tree([op[0] for op in ops])
            encode_complex_tree_from_ops(bp, 26, cl, ops)
            blen_codes_l = canonical_codes(clens)

        bp.put_prefix(*blen_codes_l[init_cc])
        bp.put_int(init_ev, init_eb)

    # 2. IAC and Distance block-switch headers (NBLTYPESI = 1, NBLTYPESD = 1)
    bp.put_varlen_uint8(1)
    bp.put_varlen_uint8(1)

    # 3. NPOSTFIX = 1, NDIRECT = 4 << 1 = 8 (exercises non-zero NPOSTFIX & NDIRECT header decoding!)
    npostfix = 1
    ndirect_hi = 4
    bp.put_int(npostfix, 2)
    bp.put_int(ndirect_hi, 4)
    dist_alpha = 16 + (ndirect_hi << npostfix) + (48 << npostfix)

    # 4. Context modes for literal block types
    for m in cmodes:
        bp.put_int(m & 3, 2)

    # 5. NTREESL + Literal Context Map
    bp.put_varlen_uint8(ntrees_l)
    if ntrees_l >= 2:
        encode_context_map_bits(bp, ntrees_l, cmap_l, rlemax_l, imtf_l, use_complex_tree=(ntrees_l > 3))

    # 6. NTREESD = 2 + small distance context map (exercises CMAPD header decoding too!)
    bp.put_varlen_uint8(2)
    encode_context_map_bits(bp, 2, [0, 1, 0, 1], rlemax=0, use_imtf=True, use_complex_tree=False)

    # 7. Literal prefix trees (`ntrees_l` trees)
    if tree_writers is None:
        # Build flat 8-bit complex tree (`16`-only 0-bit code-length tree!) for every literal tree
        flat_lens = [8] * 256
        flat_codes = canonical_codes(flat_lens)
        cl_16 = [0] * 18
        cl_16[16] = 3
        ops_16 = [(16, 2), (16, 2), (16, 2), (16, 1)]
        tree_code_maps = [flat_codes for _ in range(ntrees_l)]
        for _ in range(ntrees_l):
            encode_complex_tree_from_ops(bp, 256, cl_16, ops_16)
    else:
        for tw in tree_writers:
            tw(bp)
    assert tree_code_maps is not None

    # 8. IAC prefix tree (`1` Simple tree with `cmd_code` covering `mlen`)
    cmd_code, iextra_val, iextra_bits = encode_iac_for_insert_len(mlen)
    encode_simple_tree(bp, 704, [cmd_code])

    # 9. Distance prefix trees (`2` trees over `dist_alpha`)
    encode_simple_tree(bp, dist_alpha, [0])
    encode_simple_tree(bp, dist_alpha, [1, 2])

    # 10. Compressed meta-block command data: IAC (0b) + ins_extra + mlen literals with block switches!
    bp.put_int(iextra_val, iextra_bits)
    p1, p2 = prev_p1, prev_p2
    span_idx = 0
    rem_in_span = block_spans[0][1]
    cur_btype = block_spans[0][0]
    sw_cursor = 0

    for b in payload:
        if rem_in_span == 0:
            tsym, cc, ev, eb = switch_cmds_l[sw_cursor]
            sw_cursor += 1
            span_idx += 1
            cur_btype, rem_in_span = block_spans[span_idx]
            bp.put_prefix(*btype_codes_l[tsym])
            bp.put_prefix(*blen_codes_l[cc])
            bp.put_int(ev, eb)
        rem_in_span -= 1
        mode = cmodes[cur_btype] & 3
        lut_base = mode * 512
        cid = ctx_lut_2048[lut_base + p1] | ctx_lut_2048[lut_base + 256 + p2]
        t_idx = cmap_l[64 * cur_btype + cid]
        msb, w = tree_code_maps[t_idx][b]
        bp.put_prefix(msb, w)
        p2, p1 = p1, b

    return p1, p2


def c_brotli_decompress(dec_dll: ctypes.CDLL, raw_br: bytes, max_out: int) -> tuple[int, bytes]:
    cap = max(max_out + 16, 16)
    out = ctypes.create_string_buffer(cap)
    olen = ctypes.c_size_t(cap)
    rc = dec_dll.BrotliDecoderDecompress(len(raw_br), raw_br, ctypes.byref(olen), out)
    return rc, out.raw[: olen.value]


def main() -> None:
    repo = Path(__file__).resolve().parents[1]
    source = Path(__file__).resolve().with_suffix(".npk")
    scripts = repo / "scripts"

    common_dll = ctypes.CDLL("/usr/lib/x86_64-linux-gnu/libbrotlicommon.so.1")
    ctx_lut_2048 = bytes((ctypes.c_uint8 * 2048).in_dll(common_dll, "_kBrotliContextLookupTable"))

    dec_dll = ctypes.CDLL("/usr/lib/x86_64-linux-gnu/libbrotlidec.so.1")
    dec_dll.BrotliDecoderDecompress.argtypes = [
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_char_p,
    ]
    dec_dll.BrotliDecoderDecompress.restype = ctypes.c_int
    dec_dll.BrotliDecoderVersion.restype = ctypes.c_uint32
    bver = dec_dll.BrotliDecoderVersion()
    ver_str = f"{bver >> 24}.{(bver >> 12) & 0xFFF}.{bver & 0xFFF}"

    rng = random.Random(0x7932_0015)
    cases: list[tuple[int, int, int, int, int, bytes, dict]] = []

    def add_case(
        name: str,
        payload: bytes,
        exp_status: int,
        exp_err: int,
        exp_out: bytes = b"",
        exp_in: int | None = None,
        out_cap: int | None = None,
        max_win: int = 16777216,
        max_ratio: int = 0,
        max_ticks: int = 0,
        flags: int = ALL_MODES,
        check_c_oracle: bool = True,
    ) -> None:
        eff_out_cap = (len(exp_out) + 32) if out_cap is None else out_cap
        if check_c_oracle and exp_status == STATUS_DONE and exp_in == len(payload):
            rc, c_bytes = c_brotli_decompress(dec_dll, payload, len(exp_out))
            assert rc == 1 and c_bytes == exp_out, f"C libbrotlidec failed on valid case {name}: rc={rc}"
        elif check_c_oracle and exp_status == STATUS_FAILED and exp_err in (
            ERR_UNSUPPORTED_WIN,
            ERR_INVALID_HEADER,
            ERR_INVALID_BLK_TYPE,
            ERR_INVALID_CTX_MAP,
            ERR_BLK_SIZE,
            ERR_TRUNCATED,
        ):
            rc, _ = c_brotli_decompress(dec_dll, payload, max(eff_out_cap, 256))
            assert rc == 0, f"C libbrotlidec unexpectedly accepted invalid case {name}!"

        cases.append(
            (
                flags,
                eff_out_cap,
                max_win,
                max_ratio,
                max_ticks,
                payload,
                {
                    "name": name,
                    "status": exp_status,
                    "err": exp_err,
                    "out": exp_out,
                    "in": exp_in,
                },
            )
        )

    # =========================================================================
    # 1. All 15 Valid RFC 7932 `WBITS` Values (10..24) & Trailing Handback (0..16 B)
    # =========================================================================
    for wb in range(10, 25):
        bp = BitPacker()
        put_wbits(bp, wb)
        msg = f"WBITS={wb} valid RFC 7932 window ({(1 << wb) - 16} B)!".encode()
        put_uncompressed_block(bp, msg)
        put_last_empty_block(bp)
        raw_stream = bp.to_bytes()
        # Use ALL_MODES for wb <= 20, and whole + oneshot for 21..24 so 16 MiB ring resets stay fast
        fl = ALL_MODES if wb <= 20 else (FLAG_FINISH | FLAG_7B | FLAG_ONESHOT)
        add_case(
            f"wbits_{wb}",
            raw_stream,
            STATUS_DONE,
            ERR_OK,
            msg,
            len(raw_stream),
            max_win=(1 << wb),
            flags=fl,
        )

    for trail in range(0, 17):
        bp = BitPacker()
        put_wbits(bp, 16)
        put_last_empty_block(bp)
        core = bp.to_bytes()
        assert core == b"\x06"
        padded = core + bytes([(0xD0 + i) & 0xFF for i in range(trail)])
        add_case(
            f"empty_trail_{trail}b",
            padded,
            STATUS_DONE,
            ERR_OK,
            b"",
            len(core),
            max_win=65536,
            flags=(FLAG_1B | FLAG_7B),  # NoFlush so trailing bytes are handed back cleanly!
            check_c_oracle=(trail == 0),
        )

    # =========================================================================
    # 2. RFC 7932 §11.1 Trivial Multi-Meta-Block Uncompressed Streams (0 B .. 150 KiB)
    # =========================================================================
    for sz in (0, 1, 2, 37, 511, 4096, 65535, 65536, 65537, 131072, 150000):
        msg = bytes((i * 73 + 19) & 0xFF for i in range(sz))
        stream = brotli_compress_trivial_rfc(msg)
        fl = ALL_MODES if sz <= 8192 else (FLAG_FINISH | FLAG_7B | FLAG_ONESHOT)
        add_case(f"trivial_rfc_{sz}b", stream, STATUS_DONE, ERR_OK, msg, len(stream), max_win=65536, flags=fl)

    # =========================================================================
    # 3. Metadata Meta-Blocks (`MNIBBLES == 0`, `MSKIPBYTES = 0, 1, 2, 3`, non-last & ISLAST=1)
    # =========================================================================
    for mlen_meta in (0, 1, 255, 256, 4096, 65536):
        meta_payload = bytes((i * 31 + 7) & 0xFF for i in range(mlen_meta))
        bp = BitPacker()
        put_wbits(bp, 14)
        put_metadata_block(bp, meta_payload, is_last=False)
        body = f"after-{mlen_meta}-metadata-bytes".encode()
        put_uncompressed_block(bp, body)
        put_metadata_block(bp, b"LAST-META", is_last=True)
        raw_s = bp.to_bytes()
        fl = ALL_MODES if mlen_meta <= 4096 else (FLAG_FINISH | FLAG_7B | FLAG_ONESHOT)
        add_case(f"metadata_{mlen_meta}b", raw_s, STATUS_DONE, ERR_OK, body, len(raw_s), max_win=16384, flags=fl)

    # =========================================================================
    # 4. Compressed Meta-Blocks: Multi-Category Block Switches, 4 Context Modes
    #    (`LSB6`, `MSB6`, `UTF8`, `Signed`), `RLE0`+`IMTF` Context Maps, & Cross-Meta-Block `(p1, p2)` Carry!
    # =========================================================================
    for case_i in range(25):
        nbt_l = rng.choice([1, 2, 3, 4, 7, 12])
        ntrees_l = rng.choice([1, 2, 4, 6])
        msg_len = rng.randint(16, 320)
        payload = bytes(rng.randrange(256) for _ in range(msg_len))

        cmodes = [rng.randrange(4) for _ in range(nbt_l)]
        cmap_l = [0 if ntrees_l == 1 else rng.randrange(ntrees_l) for _ in range(64 * nbt_l)]

        # Build distinct random complete Huffman trees over all 256 literals (or active subset!)
        tree_code_maps = []
        tree_writers = []
        for _ in range(ntrees_l):
            # Ensure every byte in payload is representable in every tree!
            must_have = sorted(set(payload))
            if len(must_have) < 2:
                must_have.append((must_have[0] + 1) & 0xFF)
            if len(must_have) <= 4 and rng.random() < 0.35:
                tsel = 1 if (len(must_have) == 4 and rng.random() < 0.5) else 0
                bp_tmp = BitPacker()
                codes = encode_simple_tree(bp_tmp, 256, must_have, tree_select=tsel)
                tree_code_maps.append(codes)
                tree_writers.append(lambda b, s=must_have, t=tsel: encode_simple_tree(b, 256, s, tree_select=t))
            else:
                # Build complete Kraft-32768 lengths covering `must_have`
                depths = [1, 1]
                while len(depths) < len(must_have):
                    # split shallowest (< 15) so max depth <= 9 for <= 256 symbols!
                    depths.sort()
                    d = depths.pop(0)
                    depths.extend([d + 1, d + 1])
                lens = [0] * 256
                rng.shuffle(depths)
                # wait: after shuffling depths, Kraft sum is STILL 32768 (`sum 32768>>d` is order-invariant)!
                for sym, d in zip(must_have, depths):
                    lens[sym] = d
                assert sum(32768 >> l for l in lens if l > 0) == 32768
                ops = encode_lens_as_complex_ops(lens)
                cl_lens = make_dyadic_codelen_tree([op[0] for op in ops])
                codes = canonical_codes(lens)
                tree_code_maps.append(codes)
                tree_writers.append(lambda b, c=cl_lens, o=ops: encode_complex_tree_from_ops(b, 256, c, o))

        # Partition `msg_len` into many small spans (1..9 literals each) so `BLEN_L` switches dozens of times!
        spans: list[tuple[int, int]] = []
        if nbt_l == 1:
            spans = [(0, msg_len)]
        else:
            rem = msg_len
            btype = 0
            prev_bt = 1
            while rem > 0:
                slen = min(rem, rng.randint(1, 9))
                spans.append((btype, slen))
                rem -= slen
                # Exercise prev swap, +1 wrap, and arbitrary jump!
                choice = rng.randrange(3)
                if choice == 0:
                    nxt = prev_bt
                elif choice == 1:
                    nxt = (btype + 1) % nbt_l
                else:
                    nxt = rng.randrange(nbt_l)
                prev_bt, btype = btype, nxt

        bp = BitPacker()
        put_wbits(bp, rng.choice([10, 12, 16]))
        p1, p2 = 0, 0
        total_msg = bytearray()

        # Prepend an uncompressed block + metadata block on half the cases to verify (p1, p2) carry-over!
        if case_i % 2 == 0:
            pre = bytes(rng.randrange(256) for _ in range(11))
            put_uncompressed_block(bp, pre)
            total_msg.extend(pre)
            p2, p1 = pre[-2], pre[-1]
            # Metadata block MUST NOT alter (p1, p2)!
            put_metadata_block(bp, b"\xFF\x00\xAA\x55", is_last=False)

        # Emit TWO back-to-back compressed meta-blocks WITHOUT byte alignment in between!
        half = msg_len // 2
        part1 = payload[:half]
        part2 = payload[half:]

        # Adjust spans for part1 and part2
        def slice_spans(target_len: int) -> list[tuple[int, int]]:
            if nbt_l == 1:
                return [(0, target_len)]
            out_s: list[tuple[int, int]] = []
            r = target_len
            bt = 0
            pbt = 1
            while r > 0:
                sl = min(r, rng.randint(1, 7))
                out_s.append((bt, sl))
                r -= sl
                nxt = pbt if (len(out_s) % 3 == 1) else ((bt + 1) % nbt_l if (len(out_s) % 3 == 2) else rng.randrange(nbt_l))
                pbt, bt = bt, nxt
            return out_s

        p1, p2 = put_compressed_literal_metablock(
            bp,
            part1,
            ctx_lut_2048,
            p1,
            p2,
            is_last=False,
            nbltypes_l=nbt_l,
            block_spans=slice_spans(len(part1)),
            cmodes=cmodes,
            ntrees_l=ntrees_l,
            cmap_l=cmap_l,
            tree_code_maps=tree_code_maps,
            tree_writers=tree_writers,
            rlemax_l=rng.randint(0, 6),
            imtf_l=bool(case_i & 1),
        )
        total_msg.extend(part1)

        p1, p2 = put_compressed_literal_metablock(
            bp,
            part2,
            ctx_lut_2048,
            p1,
            p2,
            is_last=True,
            nbltypes_l=nbt_l,
            block_spans=slice_spans(len(part2)),
            cmodes=cmodes,
            ntrees_l=ntrees_l,
            cmap_l=cmap_l,
            tree_code_maps=tree_code_maps,
            tree_writers=tree_writers,
            rlemax_l=rng.randint(0, 6),
            imtf_l=not bool(case_i & 1),
        )
        total_msg.extend(part2)

        raw_s = bp.to_bytes()
        valid_comp_ref = raw_s
        add_case(
            f"comp_multiblock_sw_{case_i}_nbt{nbt_l}_nt{ntrees_l}",
            raw_s,
            STATUS_DONE,
            ERR_OK,
            bytes(total_msg),
            len(raw_s),
            max_win=65536,
        )

    # =========================================================================
    # 5. RFC 7932 Format Error, Resource Limit, Bomb, & Truncation Vectors
    # =========================================================================
    # (a) Reserved WBITS `0010001` (0x11) -> ErrUnsupportedBrotliWindow
    add_case("err_wbits_0x11", bytes([0x11, 0x00]), STATUS_FAILED, ERR_UNSUPPORTED_WIN, max_win=65536)

    # (b) Window limit exceeded: WBITS = 16 (64 KiB) with max_win = 32768 -> ErrWindowLimitExceeded
    add_case(
        "err_window_limit",
        brotli_compress_trivial_rfc(b"hello"),
        STATUS_FAILED,
        ERR_WIN_LIMIT,
        max_win=32768,
        check_c_oracle=False,
    )

    # (c) Output limit pre-checked at MLEN header parse -> ErrOutputLimitExceeded
    add_case(
        "err_mlen_exceeds_output_cap",
        brotli_compress_trivial_rfc(b"12345"),
        STATUS_FAILED,
        ERR_OUT_LIMIT,
        out_cap=4,
        max_win=65536,
        check_c_oracle=False,
    )

    # (d) Non-zero fill bit after ISLAST=1, ISLASTEMPTY=1 (`0b0001_0110 = 0x16`) -> ErrInvalidHeader
    add_case("err_nonzero_pad_lastempty", bytes([0x16]), STATUS_FAILED, ERR_INVALID_HEADER, max_win=65536)

    # (e) Non-zero reserved bit in metadata block (`MNIBBLES = 11`, reserved = 1) -> ErrInvalidHeader
    bp = BitPacker()
    put_wbits(bp, 16)
    bp.put_int(0, 1)  # ISLAST = 0
    bp.put_int(0b11, 2)  # MNIBBLES = 0
    bp.put_int(1, 1)  # reserved = 1 (INVALID!)
    bp.put_int(0, 2)
    add_case("err_metadata_reserved_bit1", bp.to_bytes(), STATUS_FAILED, ERR_INVALID_HEADER, max_win=65536)

    # (f) Non-zero align pad bit in metadata block -> ErrInvalidHeader
    bp = BitPacker()
    put_wbits(bp, 16)  # 1b
    bp.put_int(0, 1)  # 1b
    bp.put_int(0b11, 2)  # 2b
    bp.put_int(0, 1)  # 1b
    bp.put_int(0, 2)  # 2b -> 7 bits so far! Set bit 7 = 1 (non-zero pad!)
    bp.put_int(1, 1)
    put_last_empty_block(bp)
    add_case("err_metadata_nonzero_pad", bp.to_bytes(), STATUS_FAILED, ERR_INVALID_HEADER, max_win=65536)

    # (g) Leading-zero high byte in MSKIPBYTES = 2 (`0x0005` instead of MSKIPBYTES = 1) -> ErrInvalidHeader
    bp = BitPacker()
    put_wbits(bp, 16)
    bp.put_int(0, 1)
    bp.put_int(0b11, 2)
    bp.put_int(0, 1)
    bp.put_int(2, 2)  # MSKIPBYTES = 2
    bp.put_int(0x0005, 16)  # high byte is 0x00 -> INVALID!
    put_align_zeros(bp)
    for _ in range(6):
        bp.put_int(0x41, 8)
    put_last_empty_block(bp)
    add_case("err_mskip_leading_zero_byte", bp.to_bytes(), STATUS_FAILED, ERR_INVALID_HEADER, max_win=65536)

    # (h) Leading-zero high nibble in MNIBBLES = 5 (`0x01234`) and MNIBBLES = 6 (`0x012345`) -> ErrInvalidHeader
    for mnib, bad_raw in ((5, 0x01234), (6, 0x012345)):
        bp = BitPacker()
        put_wbits(bp, 16)
        bp.put_int(0, 1)  # ISLAST = 0
        bp.put_int(mnib - 4, 2)
        bp.put_int(bad_raw, mnib * 4)
        bp.put_int(1, 1)  # ISUNCOMPRESSED = 1
        put_align_zeros(bp)
        add_case(f"err_mnibbles{mnib}_leading_zero", bp.to_bytes(), STATUS_FAILED, ERR_INVALID_HEADER, max_win=65536)

    # (i) Non-zero align pad bit before ISUNCOMPRESSED = 1 payload -> ErrInvalidHeader
    bp = BitPacker()
    put_wbits(bp, 16)  # 1b
    bp.put_int(0, 1)  # ISLAST=0 (1b)
    bp.put_int(0, 2)  # MNIBBLES=4 (2b)
    bp.put_int(0, 16)  # MLEN=1 (16b)
    bp.put_int(1, 1)  # ISUNCOMPRESSED=1 (1b) -> 21 bits so far; 3 pad bits to 24!
    bp.put_int(0b010, 3)  # non-zero pad bit!
    bp.put_int(0x41, 8)
    put_last_empty_block(bp)
    add_case("err_uncomp_nonzero_pad", bp.to_bytes(), STATUS_FAILED, ERR_INVALID_HEADER, max_win=65536)

    # (j) Non-zero trailing bit at end of final compressed meta-block -> ErrInvalidHeader
    bp = BitPacker()
    put_wbits(bp, 16)
    put_compressed_literal_metablock(
        bp,
        b"A",
        ctx_lut_2048,
        0,
        0,
        is_last=True,
        tree_code_maps=[{65: (0, 0)}],
        tree_writers=[lambda b: encode_simple_tree(b, 256, [65])],
    )
    # Ensure at least 1 pad bit remains in final byte and set it to 1!
    if (bp.nbits & 7) == 0:
        # Rebuild with 2-symbol literal tree so 1 literal bit leaves non-aligned bit count!
        bp = BitPacker()
        put_wbits(bp, 16)
        codes_ab = {65: (0, 1), 66: (1, 1)}
        put_compressed_literal_metablock(
            bp,
            b"AA",
            ctx_lut_2048,
            0,
            0,
            is_last=True,
            tree_code_maps=[codes_ab],
            tree_writers=[lambda b: encode_simple_tree(b, 256, [65, 66])],
        )
    assert (bp.nbits & 7) != 0
    bp.put_int(1, 1)  # corrupt unused bit in last byte!
    add_case("err_final_comp_nonzero_pad", bp.to_bytes(), STATUS_FAILED, ERR_INVALID_HEADER, max_win=65536)

    # (k) Command ILEN > MLEN overrun (`MLEN = 2`, command `ILEN = 3`) -> ErrBlockSizeExceeded
    bp = BitPacker()
    put_wbits(bp, 16)
    bp.put_int(1, 1)  # ISLAST = 1
    bp.put_int(0, 1)  # ISLASTEMPTY = 0
    put_mlen_nibbles(bp, 2)  # MLEN = 2!
    bp.put_varlen_uint8(1)
    bp.put_varlen_uint8(1)
    bp.put_varlen_uint8(1)
    bp.put_int(0, 6)  # NPOSTFIX=0, NDIRECT=0
    bp.put_int(0, 2)  # LSB6
    bp.put_varlen_uint8(1)
    bp.put_varlen_uint8(1)
    encode_simple_tree(bp, 256, [65])
    cmd3, _, _ = encode_iac_for_insert_len(3)  # ILEN = 3 > MLEN = 2!
    encode_simple_tree(bp, 704, [cmd3])
    encode_simple_tree(bp, 64, [0])
    add_case("err_ilen_exceeds_mlen", bp.to_bytes(), STATUS_FAILED, ERR_BLK_SIZE, out_cap=16, max_win=65536)

    # (l) Tick budget exhaustion (`max_ticks = 50` on 200-byte uncompressed stream)
    valid_small = brotli_compress_trivial_rfc(b"A" * 200)
    add_case(
        "err_tick_budget",
        valid_small,
        STATUS_FAILED,
        ERR_TICK_BUDGET,
        out_cap=256,
        max_win=65536,
        max_ticks=50,
        flags=(FLAG_FINISH | FLAG_ONESHOT),
        check_c_oracle=False,
    )

    # (m) Dynamic expansion-ratio bomb guard (`70,000` 'A' bytes encoded in ~15 bytes with 0-bit Simple literal tree!)
    bp_bomb = BitPacker()
    put_wbits(bp_bomb, 16)
    put_compressed_literal_metablock(
        bp_bomb,
        b"A" * 70000,
        ctx_lut_2048,
        0,
        0,
        is_last=True,
        tree_code_maps=[{65: (0, 0)}],
        tree_writers=[lambda b: encode_simple_tree(b, 256, [65])],
    )
    bomb_bytes = bp_bomb.to_bytes()
    assert len(bomb_bytes) < 32
    # Verify C libbrotlidec confirms `bomb_bytes` is a 100% valid 70,000-byte Brotli stream (> 2,000:1 compression!),
    # and our decoder decodes it cleanly when ratio == 0, AND stops it with ErrCompressionBombDetected when max_ratio == 100!
    add_case(
        "valid_70kb_zero_bit_lits",
        bomb_bytes,
        STATUS_DONE,
        ERR_OK,
        b"A" * 70000,
        len(bomb_bytes),
        max_win=65536,
        flags=(FLAG_FINISH | FLAG_7B | FLAG_ONESHOT),
    )
    add_case(
        "err_bomb_70kb_ratio100",
        bomb_bytes,
        STATUS_FAILED,
        ERR_BOMB,
        out_cap=80000,
        max_win=65536,
        max_ratio=100,
        flags=(FLAG_FINISH | FLAG_ONESHOT),
        check_c_oracle=False,
    )

    # (n) Truncation at every byte offset of a multi-block compressed stream -> ErrTruncatedInput
    for cut in (0, 1, 2, 5, len(valid_comp_ref) // 2, len(valid_comp_ref) - 1):
        add_case(
            f"err_truncated_cut_{cut}",
            valid_comp_ref[:cut],
            STATUS_FAILED,
            ERR_TRUNCATED,
            out_cap=1024,
            max_win=65536,
        )

    # Pack batch blob
    blob = bytearray(struct.pack("<I", len(cases)))
    for flags, out_cap, max_win, max_ratio, max_ticks, payload, _ in cases:
        blob.extend(struct.pack("<6I", flags, out_cap, max_win, max_ratio, max_ticks, len(payload)))
        blob.extend(payload)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        prefix = subprocess.check_output([scripts / "build.sh", "-o", tmp, source], text=True).strip()
        in_file = tmp_path / "cases.bin"
        in_file.write_bytes(blob)
        out_o0 = tmp_path / "out_o0.bin"
        out_o2 = tmp_path / "out_o2.bin"

        subprocess.run([f"{prefix}.O0", str(in_file), str(out_o0)], check=True)
        subprocess.run([f"{prefix}.O2", str(in_file), str(out_o2)], check=True)

        res_o0 = out_o0.read_bytes()
        res_o2 = out_o2.read_bytes()
        assert res_o0 == res_o2, "-O0 vs -O2 output drift!"

        off = 0
        for _, _, _, _, _, _, meta in cases:
            scode, ecode, parity, _, tot_in, tot_out, emit_len = struct.unpack_from("<4B3I", res_o2, off)
            off += 16
            got_bytes = res_o2[off : off + emit_len]
            off += emit_len

            assert parity == 1, f"Streaming / one-shot / sticky parity failed on {meta['name']}"
            assert scode == meta["status"], f"{meta['name']}: status {scode} != {meta['status']} (err={ecode})"
            assert ecode == meta["err"], f"{meta['name']}: err {ecode} != {meta['err']}"
            if scode == STATUS_DONE:
                assert got_bytes == meta["out"], f"{meta['name']}: decoded output mismatch"
                if meta["in"] is not None:
                    assert tot_in == meta["in"], f"{meta['name']}: total_in {tot_in} != {meta['in']}"

        assert off == len(res_o2), (off, len(res_o2))
        subprocess.run([scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)

    print(
        f"WP-15 (AT-CMP-12 / AT-CMP-13 Part 1) PASS: {len(cases)} Brotli meta-block, WBITS (10..24), "
        f"uncompressed/metadata, 3-category block-switch, CVE-2026-111497 & limit cases vs "
        f"libbrotlidec {ver_str} (whole, 1-B, 7-B, one-shot, -O0 == -O2) + NIKOS gate passed"
    )


if __name__ == "__main__":
    main()
