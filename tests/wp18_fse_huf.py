#!/usr/bin/env python3
"""AT-CMP-15: Verify RFC 8878 §4 FSE (LL<=9, OF<=8, ML<=9, Predefined 6/5/6, RLE, CTable/DTable) & 11-bit 1-stream/4-stream backward HUF literal codec against C libzstd 1.5.7, -O0 == -O2 parity, zero-float IR, and NIKOS safety."""

import ctypes
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

ERR_OK = 0
ERR_INVALID_FSE = 1
ERR_CORRUPTED_BACKWARD = 2
ERR_OVERSUBSCRIBED = 3
ERR_INVALID_HEADER = 4
ERR_TRUNCATED = 5

FSE_KIND_LL = 0
FSE_KIND_OF = 1
FSE_KIND_ML = 2
FSE_KIND_HW = 3

LL_DEFAULT_NORM = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1,
]
ML_DEFAULT_NORM = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1,
    -1, -1, -1, -1, -1,
]
OF_DEFAULT_NORM = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    -1, -1, -1, -1, -1,
]

LL_BASE = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40,
    48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
]
LL_EXTRA = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3,
    4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
]
ML_BASE = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41,
    43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051,
    4099, 8195, 16387, 32771, 65539,
]
ML_EXTRA = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1,
    2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
]


class LibZstdOracle:
    """Authoritative C libzstd 1.5.7 oracle loaded via ctypes."""

    def __init__(self) -> None:
        self.lib = ctypes.CDLL("/usr/lib/x86_64-linux-gnu/libzstd.so.1")
        self.lib.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
        self.lib.ZSTD_compressBound.restype = ctypes.c_size_t
        self.lib.ZSTD_compress.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_int,
        ]
        self.lib.ZSTD_compress.restype = ctypes.c_size_t
        self.lib.ZSTD_decompress.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        self.lib.ZSTD_decompress.restype = ctypes.c_size_t
        self.lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
        self.lib.ZSTD_isError.restype = ctypes.c_uint
        self.lib.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]
        self.lib.ZSTD_getErrorName.restype = ctypes.c_char_p
        self.lib.ZSTD_versionString.argtypes = []
        self.lib.ZSTD_versionString.restype = ctypes.c_char_p
        self.version = self.lib.ZSTD_versionString().decode()

    def compress(self, raw: bytes, level: int) -> bytes:
        bound = self.lib.ZSTD_compressBound(len(raw))
        dst = ctypes.create_string_buffer(bound)
        rc = self.lib.ZSTD_compress(dst, bound, raw, len(raw), level)
        if self.lib.ZSTD_isError(rc):
            raise RuntimeError(self.lib.ZSTD_getErrorName(rc).decode())
        return dst.raw[:rc]

    def decompress(self, frame: bytes, max_out: int) -> bytes:
        dst = ctypes.create_string_buffer(max(max_out, 1))
        rc = self.lib.ZSTD_decompress(dst, max(max_out, 1), frame, len(frame))
        if self.lib.ZSTD_isError(rc):
            raise RuntimeError(self.lib.ZSTD_getErrorName(rc).decode())
        return dst.raw[:rc]


def ref_build_fse_dtable(
    kind: int, acc_log: int, norm: list[int]
) -> list[tuple[int, int, int, int, int]]:
    """Independent RFC 8878 §4.1.1 FSE decode table reference."""
    tsize = 1 << acc_log
    table_sym = [0] * tsize
    next_state = [0] * len(norm)
    high_threshold = tsize - 1
    for s, p in enumerate(norm):
        if p == -1:
            table_sym[high_threshold] = s
            high_threshold -= 1
            next_state[s] = 1
        elif p > 0:
            next_state[s] = p
    step = (tsize >> 1) + (tsize >> 3) + 3
    mask = tsize - 1
    pos = 0
    for s, p in enumerate(norm):
        if p > 0:
            for _ in range(p):
                table_sym[pos] = s
                pos = (pos + step) & mask
                while pos > high_threshold:
                    pos = (pos + step) & mask
    out: list[tuple[int, int, int, int, int]] = []
    for u in range(tsize):
        sym = table_sym[u]
        x = next_state[sym]
        next_state[sym] = x + 1
        hb = x.bit_length() - 1
        nb = acc_log - hb
        base_st = (x << nb) - tsize
        if kind == FSE_KIND_LL:
            sb, se = LL_BASE[sym], LL_EXTRA[sym]
        elif kind == FSE_KIND_ML:
            sb, se = ML_BASE[sym], ML_EXTRA[sym]
        elif kind == FSE_KIND_OF:
            sb, se = 1 << sym, sym
        else:
            sb, se = sym, 0
        out.append((base_st, sym, nb, sb, se))
    return out


def ref_read_ncount(
    buf: bytes, max_sym_cap: int, max_acc_log: int
) -> tuple[int, list[int], int]:
    """Independent RFC 8878 §4.1.1 NCount parser returning (acc_log, norm, bytes_read)."""
    total_bits = len(buf) * 8
    assert total_bits >= 4

    def peek(bpos: int, nb: int) -> int:
        bidx, boff = bpos >> 3, bpos & 7
        chunk = buf[bidx : bidx + 4]
        acc = int.from_bytes(chunk, "little")
        return (acc >> boff) & ((1 << nb) - 1)

    acc_log = peek(0, 4) + 5
    assert acc_log <= max_acc_log
    bit_pos = 4
    remaining = (1 << acc_log) + 1
    threshold = 1 << acc_log
    nb_bits = acc_log + 1
    norm = [0] * (max_sym_cap + 1)
    sym = 0
    last_nz = -1
    prev_zero = False
    while remaining > 1 and sym <= max_sym_cap:
        if prev_zero:
            while True:
                rep = peek(bit_pos, 2)
                bit_pos += 2
                sym += rep
                if rep < 3:
                    break
            if sym > max_sym_cap:
                break
        max_small = (2 * threshold - 1) - remaining
        low = peek(bit_pos, nb_bits - 1)
        if low < max_small:
            count = low
            bit_pos += nb_bits - 1
        else:
            full = peek(bit_pos, nb_bits)
            bit_pos += nb_bits
            count = full - max_small if full >= threshold else full
        prob = count - 1
        used = 1 if prob == -1 else prob
        remaining -= used
        norm[sym] = prob
        if prob != 0:
            last_nz = sym
        sym += 1
        prev_zero = prob == 0
        while remaining < threshold and threshold > 1:
            nb_bits -= 1
            threshold >>= 1
    assert remaining == 1 and last_nz >= 0
    assert norm[last_nz] != 1 << acc_log, "one symbol holds the whole table"
    return acc_log, norm[: last_nz + 1], (bit_pos + 7) >> 3


def ref_fse_decode_backward(
    acc_log: int,
    dtable: list[tuple[int, int, int, int, int]],
    bs: bytes,
    num_syms: int,
) -> bytes:
    assert len(bs) > 0 and bs[-1] != 0
    top = bs[-1].bit_length() - 1
    total_bits = (len(bs) - 1) * 8 + top
    val = int.from_bytes(bs, "little")
    cursor = total_bits

    def read_bw(nb: int) -> int:
        nonlocal cursor
        assert nb <= cursor
        cursor -= nb
        return (val >> cursor) & ((1 << nb) - 1) if nb > 0 else 0

    st = read_bw(acc_log)
    out = bytearray()
    for i in range(num_syms):
        base_st, sym, nb, _, _ = dtable[st]
        out.append(sym)
        if i + 1 < num_syms:
            st = base_st + read_bw(nb)
    assert cursor == 0
    return bytes(out)


def wrap_huf_literals_in_zstd_frame(
    huf_payload: bytes, regen_len: int, four_streams: bool
) -> bytes:
    """Wrap an RFC 8878 Compressed_Literals_Block payload in a valid Zstd frame with Number_of_Sequences = 0."""
    csize = len(huf_payload)
    if not four_streams:
        assert regen_len < 1024 and csize < 1024
        lsh_val = 2 | (0 << 2) | (regen_len << 4) | (csize << 14)
        lsh = lsh_val.to_bytes(3, "little")
    elif regen_len < 1024 and csize < 1024:
        lsh_val = 2 | (1 << 2) | (regen_len << 4) | (csize << 14)
        lsh = lsh_val.to_bytes(3, "little")
    elif regen_len < 16384 and csize < 16384:
        lsh_val = 2 | (2 << 2) | (regen_len << 4) | (csize << 18)
        lsh = lsh_val.to_bytes(4, "little")
    else:
        assert regen_len <= 131072 and csize < 262144
        lsh_val = 2 | (3 << 2) | (regen_len << 4) | (csize << 22)
        lsh = lsh_val.to_bytes(5, "little")

    blk_body = lsh + huf_payload + b"\x00"  # Number_of_Sequences = 0
    bh = (1 | (2 << 1) | (len(blk_body) << 3)).to_bytes(3, "little")
    # FHD = 0x00, Window_Descriptor = 0x38 (exponent=7, mantissa=0 -> 1 << 17 = 131072 B >= Block_Size!)
    return b"\x28\xb5\x2f\xfd\x00\x38" + bh + blk_body


def extract_zstd_frame_components(
    zstd: LibZstdOracle, frame: bytes
) -> tuple[list[tuple[bytes, int, bool, bool, bytes, bool]], list[tuple[int, bytes]]]:
    """Extract all HUF literal blocks (Compressed + Treeless, with C libzstd ground-truth decoded literals)
    and all FSE_Compressed_Mode sequence table headers (LL, OF, ML) from a libzstd frame."""
    assert frame[:4] == b"\x28\xb5\x2f\xfd"
    fhd = frame[4]
    fcs_flag = (fhd >> 6) & 3
    single_seg = (fhd >> 5) & 1
    checksum_flag = (fhd >> 2) & 1
    dict_id_flag = fhd & 3
    pos = 5
    if not single_seg:
        pos += 1
    pos += (0, 1, 2, 4)[dict_id_flag]
    fcs_len = (1 if single_seg else 0) if fcs_flag == 0 else (1 << fcs_flag)
    pos += fcs_len

    # Walk blocks, build a literal-only Zstd frame preserving block order so libzstd decodes
    # both Compressed and Treeless literal sections to exact ground truth!
    lit_blocks_raw: list[tuple[bytes, bytes, int, bool, bool]] = []
    fse_headers: list[tuple[int, bytes]] = []

    while True:
        bh = int.from_bytes(frame[pos : pos + 3], "little")
        pos += 3
        last_blk = bh & 1
        btype = (bh >> 1) & 3
        bsize = bh >> 3
        if btype == 0:
            pos += bsize
        elif btype == 1:
            pos += 1
        elif btype == 2:
            blk = frame[pos : pos + bsize]
            pos += bsize
            ltype = blk[0] & 3
            sfmt = (blk[0] >> 2) & 3
            if ltype in (0, 1):
                if sfmt in (0, 2):
                    lhdr, regen = 1, blk[0] >> 3
                elif sfmt == 1:
                    lhdr, regen = 2, int.from_bytes(blk[0:2], "little") >> 4
                else:
                    lhdr, regen = 3, int.from_bytes(blk[0:3], "little") >> 4
                csize = regen if ltype == 0 else 1
                seq_off = lhdr + csize
            else:
                if sfmt == 0:
                    four_s, lhdr = False, 3
                    v = int.from_bytes(blk[0:3], "little")
                    regen, csize = (v >> 4) & 0x3FF, (v >> 14) & 0x3FF
                elif sfmt == 1:
                    four_s, lhdr = True, 3
                    v = int.from_bytes(blk[0:3], "little")
                    regen, csize = (v >> 4) & 0x3FF, (v >> 14) & 0x3FF
                elif sfmt == 2:
                    four_s, lhdr = True, 4
                    v = int.from_bytes(blk[0:4], "little")
                    regen, csize = (v >> 4) & 0x3FFF, (v >> 18) & 0x3FFF
                else:
                    four_s, lhdr = True, 5
                    v = int.from_bytes(blk[0:5], "little")
                    regen, csize = (v >> 4) & 0x3FFFF, (v >> 22) & 0x3FFFF
                lit_sec = blk[: lhdr + csize]
                lit_payload = blk[lhdr : lhdr + csize]
                lit_blocks_raw.append(
                    (lit_sec, lit_payload, regen, four_s, ltype == 3)
                )
                seq_off = lhdr + csize

            # Parse Sequences_Section_Header to extract FSE_Compressed_Mode tables!
            sdata = blk[seq_off:]
            if sdata and sdata[0] != 0:
                b0 = sdata[0]
                if b0 < 128:
                    nseq, sc = b0, 1
                elif b0 < 255:
                    nseq, sc = ((b0 - 128) << 8) + sdata[1], 2
                else:
                    nseq, sc = sdata[1] + (sdata[2] << 8) + 0x7F00, 3
                assert nseq > 0
                modes = sdata[sc]
                sc += 1
                for fkind, max_sym, max_log, mode in (
                    (FSE_KIND_LL, 35, 9, (modes >> 6) & 3),
                    (FSE_KIND_OF, 31, 8, (modes >> 4) & 3),
                    (FSE_KIND_ML, 52, 9, (modes >> 2) & 3),
                ):
                    if mode == 1:  # RLE_Mode
                        sc += 1
                    elif mode == 2:  # FSE_Compressed_Mode
                        tail = sdata[sc:]
                        _, _, bread = ref_read_ncount(tail, max_sym, max_log)
                        fse_headers.append((fkind, tail[:bread]))
                        sc += bread
        else:
            raise AssertionError("Reserved Zstd block type 3")
        if last_blk:
            break
    if checksum_flag:
        pos += 4

    huf_cases: list[tuple[bytes, int, bool, bool, bytes, bool]] = []
    if lit_blocks_raw:
        # Build one multi-block Zstd frame containing all extracted HUF literal sections (num_seq = 0 each)
        # so libzstd decodes every Compressed and Treeless literal section in sequence!
        synth = bytearray(b"\x28\xb5\x2f\xfd\x00\x38")  # Window_Size = 128 KiB
        total_regen = sum(item[2] for item in lit_blocks_raw)
        for idx, (lit_sec, _, _, _, _) in enumerate(lit_blocks_raw):
            is_last = 1 if idx + 1 == len(lit_blocks_raw) else 0
            body = lit_sec + b"\x00"
            bh = (is_last | (2 << 1) | (len(body) << 3)).to_bytes(3, "little")
            synth.extend(bh)
            synth.extend(body)
        decoded_all = zstd.decompress(bytes(synth), total_regen + 64)
        assert len(decoded_all) == total_regen
        cursor = 0
        for idx, (_, lit_payload, regen, four_s, treeless) in enumerate(lit_blocks_raw):
            expected = decoded_all[cursor : cursor + regen]
            cursor += regen
            huf_cases.append(
                (lit_payload, regen, four_s, treeless, expected, idx == 0)
            )

    return huf_cases, fse_headers


def load_corpora() -> list[tuple[str, bytes]]:
    cache = Path.home() / ".cache" / "npkcompress" / "corpora"
    items: list[tuple[str, bytes]] = []
    cant = cache / "canterbury"
    if cant.is_dir():
        for p in sorted(cant.iterdir()):
            if p.is_file():
                items.append((f"canterbury/{p.name}", p.read_bytes()))
    sil = cache / "silesia"
    if sil.is_dir():
        for p in sorted(sil.iterdir())[:4]:
            if p.is_file():
                items.append((f"silesia/{p.name}[:196608]", p.read_bytes()[:196608]))
    assert len(items) >= 11, "Expected cached Canterbury corpus"
    return items


def pack_invalid_fse_acc_log(low_nibble: int) -> bytes:
    return bytes([low_nibble & 0x0F, 0x00, 0x00, 0x00])


def main() -> None:
    zstd = LibZstdOracle()
    source = Path(__file__).resolve().with_suffix(".npk")
    scripts = source.parents[1] / "scripts"
    corpora = load_corpora()

    cases: list[tuple[int, int, int, int, bytes]] = []
    expectations: list[tuple] = []

    # 1. Predefined LL (64), OF (32), ML (64) FSE tables entry-by-entry check.
    cases.append((4, 0, 0, 0, b""))
    expectations.append(("predefined",))

    # 2. Extract real HUF (Compressed + Treeless, 1-stream + 4-stream, FSE + Direct weights)
    #    and real FSE_Compressed_Mode (LL, OF, ML) headers from C libzstd 1.5.7 across Canterbury + Silesia!
    real_huf_count = 0
    real_treeless_count = 0
    real_4stream_count = 0
    real_1stream_count = 0
    real_fse_hdr_count = 0
    sample_fse_hdr: tuple[int, bytes] | None = None

    for name, data in corpora:
        for level in (1, 3, 9, 19):
            frame = zstd.compress(data, level)
            huf_list, fse_hdrs = extract_zstd_frame_components(zstd, frame)
            for payload, regen, four_s, treeless, expected, reset_prev in huf_list:
                flags = (1 if four_s else 0) | (2 if treeless else 0) | (4 if reset_prev else 0)
                cases.append((0, flags, regen, 0, payload))
                expectations.append(("huf_dec_ok", expected, f"{name}@L{level}"))
                real_huf_count += 1
                if treeless:
                    real_treeless_count += 1
                if four_s:
                    real_4stream_count += 1
                else:
                    real_1stream_count += 1
            for fkind, hdr_bytes in fse_hdrs:
                if sample_fse_hdr is None:
                    sample_fse_hdr = (fkind, hdr_bytes)
                # Feed with 8 trailing extra bytes to verify exact `bytes_read` stop boundary too!
                padded = hdr_bytes + b"\xAA\x55\xFF\x00\x12\x34\x56\x78"
                max_sym = (35, 31, 52, 11)[fkind]
                max_log = (9, 8, 9, 6)[fkind]
                exp_log, exp_norm, exp_bread = ref_read_ncount(padded, max_sym, max_log)
                assert exp_bread == len(hdr_bytes)
                exp_dtab = ref_build_fse_dtable(fkind, exp_log, exp_norm)
                cases.append((2, 0, fkind, 0, padded))
                expectations.append(
                    ("fse_hdr_ok", exp_log, exp_bread, exp_norm, exp_dtab)
                )
                real_fse_hdr_count += 1

    # Also test small 1-stream real libzstd blocks (e.g. 24..200 byte slices where libzstd picks 1-stream HUF).
    rng = random.Random(0x5A535444)
    for idx in range(40):
        ln = rng.randint(24, 240)
        sample = bytes(rng.choices(b"aaaaaabbbccdefgh0123\n", k=ln))
        frame = zstd.compress(sample, 9)
        huf_list, fse_hdrs = extract_zstd_frame_components(zstd, frame)
        for payload, regen, four_s, treeless, expected, reset_prev in huf_list:
            flags = (1 if four_s else 0) | (2 if treeless else 0) | (4 if reset_prev else 0)
            cases.append((0, flags, regen, 0, payload))
            expectations.append(("huf_dec_ok", expected, f"short_{idx}"))
            real_huf_count += 1
            if not four_s:
                real_1stream_count += 1

    assert real_huf_count >= 80
    assert real_1stream_count >= 10
    assert real_4stream_count >= 50

    # 3. HUF Encoder (`huf_encode_literals`) -> cross-decoded by C `libzstd 1.5.7` `ZSTD_decompress`!
    huf_enc_inputs: list[tuple[str, bytes, bool]] = []
    # Skewed ASCII, sparse, uniform-high-byte (> 128 forcing FSE weights), full 256-symbol alphabet, Canterbury slices.
    huf_enc_inputs.append(("small_1s_7B", b"aaaaabb", False))
    huf_enc_inputs.append(("high_bytes_1s", bytes([200] * 50 + [201] * 20 + [255] * 10), False))
    huf_enc_inputs.append(("high_bytes_4s", bytes([130] * 120 + [250] * 60 + [254] * 20 + [0] * 15), True))
    # Uniform weights across >128 symbols (tests `forbid_single_full` in 2-state FSE weight compression!).
    unif160_1s = b"".join(bytes([sym]) * 6 for sym in range(160))  # 960 B (< 1024 for 1-stream)
    unif160_4s = b"".join(bytes([sym]) * 20 for sym in range(160))  # 3200 B (4-stream)
    huf_enc_inputs.append(("uniform_160_1s", unif160_1s, False))
    huf_enc_inputs.append(("uniform_160_4s", unif160_4s, True))
    # Extreme Fibonacci frequencies (14 symbols, sum = 986 < 1024, unconstrained depth 13 > 11)
    # forcing Package-Merge clamp to 11 bits in BOTH 1-stream and 4-stream modes!
    fib_1s = bytearray()
    f0, f1 = 1, 1
    for sym in range(14):
        fib_1s.extend(bytes([sym]) * f0)
        f0, f1 = f1, f0 + f1
    assert len(fib_1s) == 986
    fib_4s = bytearray()
    f0, f1 = 1, 1
    for sym in range(18):
        fib_4s.extend(bytes([sym]) * min(f0, 8000))
        f0, f1 = f1, f0 + f1
    huf_enc_inputs.append(("package_merge_11bit_1s", bytes(fib_1s), False))
    huf_enc_inputs.append(("package_merge_11bit_4s", bytes(fib_4s), True))
    # Full 256-symbol skewed binary distribution (all bytes 0..255 active, `last_sym == 255`, clamped to 11 bits).
    full256 = bytes(range(256)) + (b"A" * 8000) + (b"B" * 4000) + (b"\xff" * 2000)
    huf_enc_inputs.append(("full256_skewed_4s", full256, True))
    for name, data in corpora[:8]:
        slice_1s = data[:900]
        if len(slice_1s) >= 16:
            huf_enc_inputs.append((f"{name}_900_1s", slice_1s, False))
        slice_4s = data[:32768]
        if len(slice_4s) >= 32:
            huf_enc_inputs.append((f"{name}_32k_4s", slice_4s, True))
    # Incompressible random/near-uniform, RLE 64-byte, & 1-stream >= 1024 B (must cleanly return `0` without error).
    huf_enc_inputs.append(("incompressible_rng", bytes(rng.getrandbits(8) for _ in range(256)), False))
    huf_enc_inputs.append(("near_uniform_16k_fallback", bytes((i * i // 256) & 0xFF for i in range(16384)), True))
    huf_enc_inputs.append(("rle_single_sym", b"Z" * 128, False))
    huf_enc_inputs.append(("1stream_over_1023_cap", b"ABCD" * 256, False))

    for label, raw_lit, four_s in huf_enc_inputs:
        cases.append((1, 1 if four_s else 0, 0, 0, raw_lit))
        expectations.append(("huf_enc_check", raw_lit, four_s, label))

    # 4. FSE Encoder/Decoder round-trip across LL (5..9), OF (5..8), ML (5..9), HufWeight (5..6).
    fse_rt_count = 0
    for fkind, max_sym, max_log in (
        (FSE_KIND_LL, 35, 9),
        (FSE_KIND_OF, 31, 8),
        (FSE_KIND_ML, 52, 9),
        (FSE_KIND_HW, 11, 6),
    ):
        for acc_log in range(5, max_log + 1):
            for trial in range(4):
                slen = rng.choice((1, 2, 7, 33, 257, 1024))
                if trial == 0:
                    # A single symbol, which must not get the whole table.
                    syms = bytes([rng.randint(0, max_sym)]) * slen
                elif trial == 1:
                    # Heavy skew + rare `-1` low-probability symbols + long zero runs!
                    pool = [0] * 500 + [max_sym] * 120 + [max_sym // 2] * 1 + [1] * 1
                    syms = bytes(rng.choices(pool, k=max(slen, 64)))
                else:
                    weights = [1 + (1 << (s % 5)) for s in range(max_sym + 1)]
                    syms = bytes(rng.choices(range(max_sym + 1), weights=weights, k=slen))
                cases.append((3, 0, fkind, acc_log, syms))
                expectations.append(("fse_rt_ok", fkind, acc_log, syms))
                fse_rt_count += 1

    # 5. AT-CMP-15 negative / adversarial rejection vectors!
    neg_count = 0
    # 5a. FSE accuracy_log cap violations: LL 10..15, OF 9..15, ML 10..15, HufWeight 7..15.
    for fkind, bad_start in (
        (FSE_KIND_LL, 10),
        (FSE_KIND_OF, 9),
        (FSE_KIND_ML, 10),
        (FSE_KIND_HW, 7),
    ):
        for bad_log in range(bad_start, 21):
            nib = bad_log - 5
            if nib <= 15:
                cases.append((2, 0, fkind, 0, pack_invalid_fse_acc_log(nib)))
                expectations.append(("expect_err", ERR_INVALID_FSE, f"fse_cap_{fkind}_{bad_log}"))
                neg_count += 1

    # 5b. Truncated / empty / oversubscribed / under-allocated FSE headers & 0x00 missing-sentinel FSE bitstream.
    cases.append((2, 0, FSE_KIND_LL, 0, b""))
    expectations.append(("expect_err", ERR_INVALID_FSE, "fse_empty"))
    # Under-allocated FSE header (acc_log=5 -> 32 states, all zero probabilities).
    cases.append((2, 0, FSE_KIND_LL, 0, b"\x00\x00\x00\x00\x00\x00\x00\x00"))
    expectations.append(("expect_err", ERR_INVALID_FSE, "fse_all_zero"))
    # One symbol with every state: symbol 0 (count 33) and, after a zero, symbol 1.
    for text in ("f003", "10f801"):
        cases.append((2, 0, FSE_KIND_LL, 0, bytes.fromhex(text) + bytes(4)))
        expectations.append(("expect_err", ERR_INVALID_FSE, f"fse_single_symbol_{text}"))
    neg_count += 2
    # Valid acc_log=5 header ([16, 16]: nibble 0 -> acc_log=5, count0=17, count1=17) + 0x00 sentinel byte!
    assert sample_fse_hdr is not None
    valid_fkind, valid_hdr0 = sample_fse_hdr
    cases.append((2, 0, valid_fkind, 4, valid_hdr0 + b"\x00"))
    expectations.append(("expect_err", ERR_CORRUPTED_BACKWARD, "fse_bs_zero_sentinel"))
    cases.append((2, 0, valid_fkind, 4, valid_hdr0))
    expectations.append(("expect_err", ERR_CORRUPTED_BACKWARD, "fse_bs_missing"))
    neg_count += 4

    # 5c. HUF 11-bit cap rejections: direct 4-bit weights 12..15, weight sum >= 2048 (`max_bits >= 12`), non-pow2 leftover.
    for bad_w in (12, 13, 14, 15):
        # headerByte = 128 -> 1 explicit weight in high nibble
        bad_direct = bytes([128, (bad_w << 4), 0x01])
        cases.append((0, 4, 1, 0, bad_direct))
        expectations.append(("expect_err", ERR_OVERSUBSCRIBED, f"huf_direct_weight_{bad_w}"))
        neg_count += 1
    # Explicit weights [11, 11] -> sum = 1024 + 1024 = 2048 >= 2048 (requires max_bits >= 12 -> rejected!).
    cases.append((0, 4, 2, 0, bytes([129, 0xBB, 0x01])))
    expectations.append(("expect_err", ERR_OVERSUBSCRIBED, "huf_max_bits_12"))
    # Explicit weights [3, 1] -> sum = 4 + 1 = 5, leftover = 8 - 5 = 3 (not power of two -> rejected!).
    cases.append((0, 4, 2, 0, bytes([129, 0x31, 0x01])))
    expectations.append(("expect_err", ERR_OVERSUBSCRIBED, "huf_non_pow2_leftover"))
    # Explicit weight [2] implies another 2: two one-bit codes, but no symbol of weight 1.
    cases.append((0, 4, 2, 0, bytes([128, 0x20, 0x04])))
    expectations.append(("expect_err", ERR_OVERSUBSCRIBED, "huf_no_weight_1"))
    neg_count += 1
    # Explicit weights [0, 0] -> wsum == 0 -> rejected!
    cases.append((0, 4, 2, 0, bytes([129, 0x00, 0x01])))
    expectations.append(("expect_err", ERR_OVERSUBSCRIBED, "huf_all_zero_weights"))
    # headerByte == 0 (invalid FSE weight size 0) -> ErrInvalidFseTable!
    cases.append((0, 4, 2, 0, b"\x00\x01\x01"))
    expectations.append(("expect_err", ERR_INVALID_FSE, "huf_fse_hdr_zero"))
    # An FSE description of the weights that names weight 12, though no symbol has it (zstd's
    # huf_weights_symbol12.zst; libzstd 1.5.7 still accepts it).
    cases.append((0, 4, 4, 0, bytes.fromhex("0610f0fb0142040010")))
    expectations.append(("expect_err", ERR_INVALID_FSE, "huf_fse_weight_12"))
    # Treeless before any tree was loaded (`reset_prev` bit 4 -> `prev_max_bits = 0`) -> ErrInvalidHeader!
    cases.append((0, 2 | 4, 4, 0, b"\x05"))
    expectations.append(("expect_err", ERR_INVALID_HEADER, "huf_treeless_without_tree"))
    neg_count += 6

    # 5d. HUF 0x00 missing-sentinel backward bitstreams (1-stream, plus each of streams 1..4 in 4-stream),
    #     leftover non-zero bits, bit underflow, and bad 4-stream jump-table offsets!
    # Minimal valid 1-stream: header [128, 0x10] (sym 0->0, sym 1->1), regen=3, stream = 0b00001000 = 0x08 (3 zeros + sentinel).
    cases.append((0, 4, 3, 0, bytes([128, 0x10, 0x08])))
    expectations.append(("huf_dec_ok", b"\x00\x00\x00", "minimal_1s_ok"))
    # 0x00 missing sentinel on 1-stream:
    cases.append((0, 4, 3, 0, bytes([128, 0x10, 0x00])))
    expectations.append(("expect_err", ERR_CORRUPTED_BACKWARD, "huf_1s_zero_sentinel"))
    # Leftover unread bit on 1-stream (`0x10` has 4 bits for regen=3 -> 1 leftover bit):
    cases.append((0, 4, 3, 0, bytes([128, 0x10, 0x10])))
    expectations.append(("expect_err", ERR_CORRUPTED_BACKWARD, "huf_1s_leftover_bits"))
    # Bit underflow on 1-stream (`0x04` has only 2 bits for regen=3):
    cases.append((0, 4, 3, 0, bytes([128, 0x10, 0x04])))
    expectations.append(("expect_err", ERR_CORRUPTED_BACKWARD, "huf_1s_underflow"))
    neg_count += 3

    # Minimal valid 4-stream (`regen = 8`, `chunk = 2` -> 4 streams of 2 bits = `0x04` each):
    base_4s = bytearray([128, 0x10, 1, 0, 1, 0, 1, 0, 0x04, 0x04, 0x04, 0x04])
    cases.append((0, 1 | 4, 8, 0, bytes(base_4s)))
    expectations.append(("huf_dec_ok", b"\x00" * 8, "minimal_4s_ok"))
    for s_idx in range(4):
        bad = bytearray(base_4s)
        bad[8 + s_idx] = 0x00
        cases.append((0, 1 | 4, 8, 0, bytes(bad)))
        expectations.append(
            ("expect_err", ERR_CORRUPTED_BACKWARD, f"huf_4s_stream{s_idx + 1}_zero_sentinel")
        )
        neg_count += 1
    # Zero stream size in jump table (`s2 = 0`) and overflowing jump table (`s3 = 100`):
    bad_jt0 = bytearray(base_4s)
    bad_jt0[4] = 0
    cases.append((0, 1 | 4, 8, 0, bytes(bad_jt0)))
    expectations.append(("expect_err", ERR_CORRUPTED_BACKWARD, "huf_4s_jt_zero_len"))
    bad_jt_ovf = bytearray(base_4s)
    bad_jt_ovf[6] = 100
    cases.append((0, 1 | 4, 8, 0, bytes(bad_jt_ovf)))
    expectations.append(("expect_err", ERR_CORRUPTED_BACKWARD, "huf_4s_jt_overflow"))
    neg_count += 2

    # Pack batch input blob.
    in_blob = bytearray(struct.pack("<I", len(cases)))
    for kind, flags, p1, p2, payload in cases:
        in_blob.extend(struct.pack("<BBHIII", kind, flags, 0, p1, p2, len(payload)))
        in_blob.extend(payload)

    with tempfile.TemporaryDirectory() as out_dir:
        out_p = Path(out_dir)
        prefix = subprocess.check_output(
            [scripts / "build.sh", "-o", str(out_p), str(source)], text=True
        ).strip()

        # Verify zero floating-point instructions in all `npk.fse_huf.*` and `npk.wp18_fse_huf.*` IR definitions.
        for ir_suffix in (".ll", ".O2.ll"):
            ir_file = Path(f"{prefix}{ir_suffix}")
            if ir_file.exists():
                ir_text = ir_file.read_text(encoding="utf-8")
                defs = re.findall(
                    r'^define [^\n]*@"?npk\.(?:fse_huf|wp18_fse_huf)\.[^"\(]+"?\(.*?^\}',
                    ir_text,
                    re.M | re.S,
                )
                assert len(defs) >= 15
                for fn_body in defs:
                    if re.search(
                        r"\b(fadd|fsub|fmul|fdiv|frem|sitofp|uitofp|fptosi|fptoui|float|double)\b",
                        fn_body,
                    ):
                        raise SystemExit(
                            f"AT-CMP-15 FAIL: floating-point instruction in {ir_suffix}"
                        )

        in_file = out_p / "batch_in.bin"
        in_file.write_bytes(in_blob)

        outputs: dict[str, bytes] = {}
        for level in ("O0", "O2"):
            out_file = out_p / f"batch_out_{level}.bin"
            subprocess.run(
                [f"{prefix}.{level}", str(in_file), str(out_file)], check=True
            )
            outputs[level] = out_file.read_bytes()

        if outputs["O0"] != outputs["O2"]:
            raise SystemExit("AT-CMP-15 FAIL: -O0 and -O2 outputs diverged!")

        # Parse & validate every response against C libzstd 1.5.7 & RFC 8878 reference oracles.
        res = outputs["O2"]
        roff = 0
        enc_compressed_by_libzstd = 0
        for ci, exp in enumerate(expectations):
            st_code, aux_u8, aux_u16, aux_u32, _, emit_len = struct.unpack_from(
                "<BBHIII", res, roff
            )
            roff += 16
            body = res[roff : roff + emit_len]
            roff += emit_len

            tag = exp[0]
            if tag == "predefined":
                assert st_code == ERR_OK and emit_len == 1920
                ref_all = (
                    ref_build_fse_dtable(FSE_KIND_LL, 6, LL_DEFAULT_NORM)
                    + ref_build_fse_dtable(FSE_KIND_OF, 5, OF_DEFAULT_NORM)
                    + ref_build_fse_dtable(FSE_KIND_ML, 6, ML_DEFAULT_NORM)
                )
                assert len(ref_all) == 160
                for idx, ref_e in enumerate(ref_all):
                    got_e = struct.unpack_from("<HBBII", body, idx * 12)
                    assert got_e == ref_e, f"Predefined entry {idx} mismatch: {got_e} != {ref_e}"
            elif tag == "huf_dec_ok":
                _, expected_bytes, label = exp
                assert st_code == ERR_OK, f"Case {ci} ({label}) failed with status {st_code}"
                assert body == expected_bytes, f"Case {ci} ({label}) literal mismatch"
            elif tag == "fse_hdr_ok":
                _, exp_log, exp_bread, exp_norm, exp_dtab = exp
                assert st_code == ERR_OK, f"FSE header case {ci} status {st_code}"
                assert aux_u8 == exp_log and aux_u16 == exp_bread
                assert aux_u32 == len(exp_norm)
                got_norm = list(
                    struct.unpack_from(f"<{len(exp_norm)}h", body, 0)
                )
                assert got_norm == exp_norm
                toff = 2 * len(exp_norm)
                for u, ref_e in enumerate(exp_dtab):
                    got_e = struct.unpack_from("<HBBII", body, toff + u * 12)
                    assert got_e == ref_e
            elif tag == "huf_enc_check":
                _, raw_lit, four_s, label = exp
                assert st_code == ERR_OK and aux_u32 == 1, f"HUF self-decode failed on {label}"
                if label in (
                    "incompressible_rng",
                    "near_uniform_16k_fallback",
                    "rle_single_sym",
                    "1stream_over_1023_cap",
                ):
                    assert emit_len == 0, f"Expected fallback 0 on {label}, got {emit_len}"
                else:
                    assert 0 < emit_len < len(raw_lit), f"Expected compression on {label}, got {emit_len} vs {len(raw_lit)}"
                    assert 1 <= aux_u8 <= 11
                    zframe = wrap_huf_literals_in_zstd_frame(body, len(raw_lit), four_s)
                    libzstd_dec = zstd.decompress(zframe, len(raw_lit) + 64)
                    assert libzstd_dec == raw_lit, f"libzstd ZSTD_decompress mismatch on {label}"
                    enc_compressed_by_libzstd += 1
            elif tag == "fse_rt_ok":
                _, fkind, acc_log, syms = exp
                assert st_code == ERR_OK and aux_u32 == 1, f"FSE round-trip {ci} failed"
                max_sym = (35, 31, 52, 11)[fkind]
                max_log = (9, 8, 9, 6)[fkind]
                p_log, p_norm, p_bread = ref_read_ncount(body, max_sym, max_log)
                assert p_log == acc_log and p_bread == aux_u16
                p_dtab = ref_build_fse_dtable(fkind, p_log, p_norm)
                p_dec = ref_fse_decode_backward(p_log, p_dtab, body[p_bread:], len(syms))
                assert p_dec == syms
            elif tag == "expect_err":
                _, exp_code, label = exp
                assert st_code == exp_code, f"Negative case {ci} ({label}): got {st_code}, expected {exp_code}"
            else:
                raise AssertionError(f"Unknown tag {tag}")

        assert roff == len(res)

        # Run NIKOS static analysis proof gate on `npk.wp18_fse_huf.nikos_proof_harness`.
        subprocess.run([scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)

    print(
        f"AT-CMP-15 (WP-18) PASS: {len(cases)} total cases ({real_huf_count} libzstd-{zstd.version} HUF blocks "
        f"[{real_1stream_count} 1-stream, {real_4stream_count} 4-stream, {real_treeless_count} treeless], "
        f"{real_fse_hdr_count} libzstd FSE headers, {enc_compressed_by_libzstd} HUF-encoded frames decoded 0-diff by libzstd, "
        f"{fse_rt_count} FSE encode/decode round-trips, 160 Predefined FSE states, {neg_count} cap/sentinel rejection vectors) "
        f"at -O0 == -O2 + NIKOS gate passed"
    )


if __name__ == "__main__":
    main()
