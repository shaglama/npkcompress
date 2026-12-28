#!/usr/bin/env python3
"""AT-CMP-10 (First Release): Differential GIF 12-bit LZW decoder verification against Pillow across Pillow-written and hand-written GIFs (4096-full deferred CLEAR, min_code_size 1..11, KwKwK, streaming chunk/stack straddling, trailing-byte handback, and out-of-range code rejection) plus NIKOS static analysis."""

import io
from pathlib import Path
import struct
import subprocess
import tempfile
from PIL import Image
import PIL

# 256 distinct non-grayscale RGB triples so Pillow keeps mode == "P" and
# `im.tobytes()` returns the exact raw 1-byte-per-pixel GIF LZW index stream.
DISTINCT_PALETTE = bytes(
    ((i * 73 + 19) & 0xFF) if c == 0 else (((i * 151 + 43) & 0xFF) if c == 1 else ((i * 211 + 97) & 0xFF))
    for i in range(256)
    for c in range(3)
)


def make_gif89a(mcs: int, subblocks: bytes, width: int, height: int) -> bytes:
    """Wrap raw GIF LZW sub-blocks (ending with 0x00) in a valid 256-palette GIF89a container."""
    header = (
        b"GIF89a"
        + struct.pack("<HHBBB", width, height, 0xF7, 0, 0)
        + DISTINCT_PALETTE
    )
    image_desc = b"\x2C" + struct.pack("<HHHHB", 0, 0, width, height, 0x00)
    return header + image_desc + bytes([mcs]) + subblocks + b"\x3B"


def extract_gif_lzw_payload(gif_bytes: bytes) -> tuple[bytes, int, int, int, bool]:
    """Locate the first Image Descriptor's Table-Based Image Data in a GIF file.

    Returns `(slice_from_mcs_to_eof, exact_lzw_stream_len, width, height, interlaced)`
    where `exact_lzw_stream_len` counts `[min_code_size, sub-blocks..., 0x00]` and
    excludes the trailing `0x3B` GIF trailer.
    """
    assert gif_bytes[:6] in (b"GIF87a", b"GIF89a"), "Not a GIF header"
    packed = gif_bytes[10]
    pos = 13
    if packed & 0x80:
        gct_entries = 1 << ((packed & 0x07) + 1)
        pos += 3 * gct_entries

    while pos < len(gif_bytes):
        intro = gif_bytes[pos]
        if intro == 0x21:  # Extension block
            pos += 2
            while True:
                blen = gif_bytes[pos]
                pos += 1
                if blen == 0:
                    break
                pos += blen
        elif intro == 0x2C:  # Image Descriptor
            _, _, width, height, img_packed = struct.unpack_from("<HHHHB", gif_bytes, pos + 1)
            interlaced = bool(img_packed & 0x40)
            pos += 10
            if img_packed & 0x80:
                lct_entries = 1 << ((img_packed & 0x07) + 1)
                pos += 3 * lct_entries
            start = pos
            pos += 1  # min_code_size
            while True:
                blen = gif_bytes[pos]
                pos += 1
                if blen == 0:
                    break
                pos += blen
            exact_len = pos - start
            return gif_bytes[start:], exact_len, width, height, interlaced
        else:
            raise ValueError(f"Unexpected GIF block introducer 0x{intro:02X} at {pos}")
    raise ValueError("No Image Descriptor found in GIF")


def pillow_decode_lzw_index_stream(gif_bytes: bytes, width: int, height: int, interlaced: bool) -> bytes:
    """Decode a GIF with Pillow and return the exact LZW index stream order stored in the frame.

    Pillow's GIF saver defaults to `interlace=True`, storing rows in GIF's 4-pass interlace
    order (`0,8,..`, `4,12,..`, `2,6,..`, `1,3,..`), which Pillow de-interlaces on `.load()`.
    """
    with Image.open(io.BytesIO(gif_bytes)) as im:
        im.load()
        assert im.mode in ("P", "L"), f"Unexpected Pillow mode {im.mode}"
        raster = im.tobytes()
        assert len(raster) == width * height
        if not interlaced:
            return raster
        out = bytearray()
        for start, step in ((0, 8), (4, 8), (2, 4), (1, 2)):
            for y in range(start, height, step):
                out.extend(raster[y * width : (y + 1) * width])
        assert len(out) == width * height
        return bytes(out)


def pack_lsb_subblocks(codes: list[tuple[int, int]], subblock_size: int = 255) -> bytes:
    """Pack `(code, bit_width)` pairs LSB-first into GIF sub-blocks ending with `0x00`."""
    acc = 0
    bits = 0
    raw = bytearray()
    for code, width in codes:
        assert 0 <= code < (1 << width), f"code {code} exceeds {width}-bit width"
        acc |= code << bits
        bits += width
        while bits >= 8:
            raw.append(acc & 0xFF)
            acc >>= 8
            bits -= 8
    if bits > 0:
        raw.append(acc & 0xFF)

    out = bytearray()
    for off in range(0, len(raw), subblock_size):
        chunk = raw[off : off + subblock_size]
        out.append(len(chunk))
        out.extend(chunk)
    out.append(0)
    return bytes(out)


def encode_gif_lzw_custom(
    pixels: bytes,
    mcs: int,
    *,
    deferred_clear_hold: int | None = None,
    subblock_size: int = 255,
) -> bytes:
    """Reference GIF LZW encoder supporting mcs 1..11 and 4096-full deferred CLEAR.

    Tracks the decoder's exact `(dec_has_prev, dec_next_code, code_bits)` state on every
    emitted code so code-width bumps (including right before CLEAR or EOI, and mcs=1's
    2-bit literal mode) stay 100% synchronized with GIF89a / Pillow `GifDec.c`.
    """
    assert 1 <= mcs <= 11
    clr = 1 << mcs
    eoi = clr + 1
    max_lit = min(255, clr - 1)
    assert all(px <= max_lit for px in pixels)

    codes: list[tuple[int, int]] = []
    code_bits = mcs + 1
    dec_has_prev = False
    dec_next_code = clr + 2

    def emit_code(c: int) -> None:
        nonlocal code_bits, dec_has_prev, dec_next_code
        codes.append((c, code_bits))
        if c == clr:
            code_bits = mcs + 1
            dec_has_prev = False
            dec_next_code = clr + 2
        elif c == eoi:
            pass
        elif not dec_has_prev:
            dec_has_prev = True
        else:
            if dec_next_code < 4096:
                dec_next_code += 1
                if dec_next_code == (1 << code_bits) and code_bits < 12:
                    code_bits += 1

    if mcs == 1:
        # mcs=1 starts with next_code = 4 == (1 << 2), so GIF decoders stay in 2-bit literal mode.
        emit_code(clr)
        for px in pixels:
            emit_code(px)
        emit_code(eoi)
        return pack_lsb_subblocks(codes, subblock_size=subblock_size)

    def fresh_enc_table() -> tuple[dict[bytes, int], int]:
        return {bytes([i]): i for i in range(max_lit + 1)}, clr + 2

    table, enc_next_code = fresh_enc_table()
    emit_code(clr)
    if not pixels:
        emit_code(eoi)
        return pack_lsb_subblocks(codes, subblock_size=subblock_size)

    w_str = bytes([pixels[0]])
    frozen_count = 0
    for b in pixels[1:]:
        cand = w_str + bytes([b])
        if cand in table:
            w_str = cand
        else:
            emit_code(table[w_str])
            if enc_next_code < 4096:
                table[cand] = enc_next_code
                enc_next_code += 1
            else:
                # Table is 4096-full! Either hold without CLEAR (deferred CLEAR) or reset now.
                if deferred_clear_hold is None:
                    emit_code(clr)
                    table, enc_next_code = fresh_enc_table()
                elif deferred_clear_hold > 0:
                    frozen_count += 1
                    if frozen_count >= deferred_clear_hold:
                        emit_code(clr)
                        table, enc_next_code = fresh_enc_table()
                        frozen_count = 0
            w_str = bytes([b])

    emit_code(table[w_str])
    emit_code(eoi)
    return pack_lsb_subblocks(codes, subblock_size=subblock_size)


def build_pillow_written_cases() -> list[tuple[str, bytes, bytes, int]]:
    """Generate diverse GIFs using Pillow's own GIF writer and return `(name, lzw_src, expected, exact_len)`."""
    cases: list[tuple[str, bytes, bytes, int]] = []
    specs = [
        ("pil_1x1_single", 1, 1, 2, lambda i, x, y: 1),
        ("pil_7x5_2col", 7, 5, 2, lambda i, x, y: (x ^ y) & 1),
        ("pil_19x13_4col", 19, 13, 4, lambda i, x, y: (x * 3 + y) % 4),
        ("pil_32x32_16col_checker", 32, 32, 16, lambda i, x, y: ((x // 3) + (y // 3) * 5) % 16),
        ("pil_64x64_solid", 64, 64, 256, lambda i, x, y: 173),
        ("pil_64x64_64col_grad", 64, 64, 64, lambda i, x, y: (x + y) % 64),
        ("pil_97x53_128col_xor", 97, 53, 128, lambda i, x, y: ((x * 17) ^ (y * 29) ^ i) % 128),
        ("pil_128x96_256col_prng", 128, 96, 256, lambda i, x, y: ((i * 1103515245 + 12345) >> 16) & 0xFF),
        (
            "pil_320x240_256col_mixed_76k",
            320,
            240,
            256,
            lambda i, x, y: (y & 0xFF) if (y % 8 < 3) else (((i * 2654435761) >> 24) & 0xFF),
        ),
        (
            "pil_257x199_256col_runs_51k",
            257,
            199,
            256,
            lambda i, x, y: (i // 37) & 0xFF if (i % 200 < 120) else ((x * 53 + y * 97) & 0xFF),
        ),
    ]

    for idx, (name, w, h, ncolors, fn) in enumerate(specs):
        raw_px = bytes(fn(y * w + x, x, y) % ncolors for y in range(h) for x in range(w))
        for interlace_opt in (False, True):
            im = Image.frombytes("P", (w, h), raw_px)
            im.putpalette(DISTINCT_PALETTE)
            buf = io.BytesIO()
            im.save(buf, format="GIF", interlace=interlace_opt)
            gif_bytes = buf.getvalue()

            lzw_slice, exact_len, gw, gh, is_interlaced = extract_gif_lzw_payload(gif_bytes)
            assert (gw, gh) == (w, h)
            expected = pillow_decode_lzw_index_stream(gif_bytes, gw, gh, is_interlaced)
            assert len(expected) == w * h
            tag = "interlaced" if interlace_opt else "seq"
            extra_tail = bytes((0xA0 + k) & 0xFF for k in range((idx * 2 + int(interlace_opt)) % 17))
            cases.append((f"{name}_{tag}", lzw_slice + extra_tail, expected, exact_len))

    return cases


def build_handwritten_valid_cases() -> list[tuple[str, bytes, bytes, int, bool]]:
    """Build hand-written GIFs covering mcs 1..11, 4096-full deferred CLEAR, KwKwK, and framing edges.

    Every single GIF is first decoded by Pillow 12.1.1 and verified 0-byte-diff against `pixels`!
    Returns `(name, lzw_src_with_tail, expected_pixels, exact_lzw_len, run_1byte_and_straddle)`.
    """
    cases: list[tuple[str, bytes, bytes, int, bool]] = []

    # 1. All legal min_code_size values 1..11, verified against Pillow!
    for mcs in range(1, 12):
        max_lit = min(255, (1 << mcs) - 1)
        w, h = (16, 8) if mcs == 1 else (48, 32)
        pixels = bytes(
            ((i // 9) % (max_lit + 1)) if i < 90 else (((i * 41) ^ (i >> 2) ^ (i * 7)) % (max_lit + 1))
            for i in range(w * h)
        )
        sb = encode_gif_lzw_custom(
            pixels, mcs, deferred_clear_hold=0, subblock_size=(7 if mcs <= 3 else 255)
        )
        gif_bytes = make_gif89a(mcs, sb, w, h)
        lzw_slice, exact_len, gw, gh, is_interlaced = extract_gif_lzw_payload(gif_bytes)
        pil_out = pillow_decode_lzw_index_stream(gif_bytes, gw, gh, is_interlaced)
        assert pil_out == pixels, f"Pillow disagreed on hand-written mcs={mcs}"
        tail = bytes(range(mcs))  # 1..11 extra bytes after GIF trailer 0x3B
        cases.append((f"hand_mcs_{mcs}", lzw_slice + tail, pixels, exact_len, True))

    # 2. 4096-full deferred-CLEAR streams:
    #    (a) mcs=8, 20,000 pixels: fill all 4096 entries, hold frozen for 1,500 emissions at 12 bits
    #        without emitting CLEAR, then emit deferred CLEAR, rebuild, and finish!
    w_def, h_def = 200, 100
    px_def = bytes(((i * 73) ^ (i >> 4) ^ ((i * i) >> 7)) & 0xFF for i in range(w_def * h_def))
    sb_def = encode_gif_lzw_custom(px_def, 8, deferred_clear_hold=1500, subblock_size=255)
    gif_def = make_gif89a(8, sb_def, w_def, h_def)
    lzw_def, len_def, gw, gh, inter = extract_gif_lzw_payload(gif_def)
    assert pillow_decode_lzw_index_stream(gif_def, gw, gh, inter) == px_def
    # Run whole + one-shot + 7B/5B straddle on 20k, and 1-byte feed on an 8k 4096-full stream below!
    cases.append(("hand_deferred_clear_4096_then_reset_20k", lzw_def + b"TRAILING12345678", px_def, len_def, False))

    #    (b) mcs=2, 8,000 pixels: climb 3 -> 12 bits to next_code == 4096 and hold frozen until EOI
    #        with NO CLEAR at all after initialization, tested INCLUDING 1-byte src / 1-byte dst!
    w_frz, h_frz = 100, 80
    px_frz = bytes(((i * 37) ^ (i >> 3) ^ ((i * 19) >> 5)) & 0x03 for i in range(w_frz * h_frz))
    sb_frz = encode_gif_lzw_custom(px_frz, 2, deferred_clear_hold=999999, subblock_size=127)
    gif_frz = make_gif89a(2, sb_frz, w_frz, h_frz)
    lzw_frz, len_frz, gw, gh, inter = extract_gif_lzw_payload(gif_frz)
    assert pillow_decode_lzw_index_stream(gif_frz, gw, gh, inter) == px_frz
    cases.append(("hand_deferred_clear_4096_never_clears_mcs2_8k", lzw_frz + b"\xAA\xBB\xCC", px_frz, len_frz, True))

    # 3. Heavy KwKwK (`code == next_code`) chains:
    #    4,096 identical pixels (builds string lengths 1..90 via back-to-back KwKwK codes) +
    #    alternating AB/ABA/ABAB runs, packed in tiny 3-byte sub-blocks!
    w_kw, h_kw = 64, 80
    px_kw = (b"\x2A" * 4096) + (b"\x07\x13" * 512)
    assert len(px_kw) == w_kw * h_kw
    sb_kw = encode_gif_lzw_custom(px_kw, 8, deferred_clear_hold=0, subblock_size=3)
    gif_kw = make_gif89a(8, sb_kw, w_kw, h_kw)
    lzw_kw, len_kw, gw, gh, inter = extract_gif_lzw_payload(gif_kw)
    assert pillow_decode_lzw_index_stream(gif_kw, gw, gh, inter) == px_kw
    cases.append(("hand_kwkwk_deep_runs_3b_subblocks", lzw_kw, px_kw, len_kw, True))

    # 4. Exact width-bump right before EOI (`[0, 1, 2]` at mcs=2 bumps 3 -> 4 bits for EOI)
    #    and consecutive CLEAR codes + trailing padding sub-block after EOI.
    sb_bump = pack_lsb_subblocks([(4, 3), (0, 3), (1, 3), (2, 3), (5, 4)], subblock_size=2)
    gif_bump = make_gif89a(2, sb_bump, 3, 1)
    lzw_bump, len_bump, gw, gh, inter = extract_gif_lzw_payload(gif_bump)
    assert pillow_decode_lzw_index_stream(gif_bump, gw, gh, inter) == b"\x00\x01\x02"
    for extra_n in range(17):
        tail = bytes((0xE0 + j) & 0xFF for j in range(extra_n))
        cases.append((f"hand_bump_before_eoi_tail_{extra_n}", lzw_bump + tail, b"\x00\x01\x02", len_bump, True))

    # Consecutive CLEARs + extra sub-block after EOI before 0x00 terminator:
    sb_multi_clr = pack_lsb_subblocks(
        [(256, 9), (256, 9), (10, 9), (256, 9), (20, 9), (30, 9), (258, 9), (257, 9)]
    )
    # Replace final 0x00 with an unused 3-byte sub-block after EOI + 0x00 terminator
    sb_with_post_eoi = sb_multi_clr[:-1] + b"\x03XYZ\x00"
    gif_mc = make_gif89a(8, sb_with_post_eoi, 5, 1)
    lzw_mc, len_mc, gw, gh, inter = extract_gif_lzw_payload(gif_mc)
    assert pillow_decode_lzw_index_stream(gif_mc, gw, gh, inter) == b"\x0A\x14\x1E\x14\x1E"
    cases.append(("hand_repeated_clear_and_post_eoi_subblock", lzw_mc + b"EXTRA", b"\x0A\x14\x1E\x14\x1E", len_mc, True))

    return cases


def build_error_cases() -> list[tuple[str, bytes, int]]:
    """Malformed & out-of-range GIF LZW streams and their required `classify_err` code:
    `1 = ErrLzwCodeOutOfRange`, `2 = ErrInvalidHeader`, `3 = ErrTruncatedInput`.
    """
    errs: list[tuple[str, bytes, int]] = []

    # Out-of-range LZW codes (`ErrLzwCodeOutOfRange` == 1):
    # 1. Code == next_code + 1 (mcs=2: CLEAR=4, lit 1 -> next_code=6, emit 7 > 6!)
    errs.append(("err_code_gt_next_mcs2", b"\x02" + pack_lsb_subblocks([(4, 3), (1, 3), (7, 3), (5, 3)]), 1))
    # 2. Code == next_code + 1 at mcs=8 (CLEAR=256, lit 42 -> next_code=258, emit 259 > 258!)
    errs.append(("err_code_gt_next_mcs8", b"\x08" + pack_lsb_subblocks([(256, 9), (42, 9), (259, 9), (257, 9)]), 1))
    # 3. Code == 511 at 9-bit start when next_code == 259
    errs.append(("err_code_511_when_next_259", b"\x08" + pack_lsb_subblocks([(256, 9), (1, 9), (2, 9), (511, 9)]), 1))
    # 4. First code at stream start (no CLEAR) is `clear_code + 2` (non-literal with prev_code == NO_LZW_CODE)
    errs.append(("err_first_code_non_literal_no_clear", b"\x08" + pack_lsb_subblocks([(258, 9), (257, 9)]), 1))
    # 5. First code immediately after CLEAR is `clear_code + 2` (`KwKwK` slot without preceding literal)
    errs.append(("err_first_code_after_clear_eq_next", b"\x08" + pack_lsb_subblocks([(256, 9), (258, 9), (257, 9)]), 1))
    # 6. First code after mid-stream CLEAR resets dictionary and immediately references old code 260
    errs.append(
        (
            "err_stale_dict_code_after_midstream_clear",
            b"\x08" + pack_lsb_subblocks([(256, 9), (1, 9), (2, 9), (3, 9), (256, 9), (260, 9), (257, 9)]),
            1,
        )
    )
    # 7. High mcs=9 (CLEAR=512, EOI=513, next_code=514): emit 515 > 514
    errs.append(("err_code_gt_next_mcs9", b"\x09" + pack_lsb_subblocks([(512, 10), (7, 10), (515, 10)]), 1))

    # Invalid `min_code_size` headers (`ErrInvalidHeader` == 2):
    for bad_mcs in (0, 12, 13, 16, 255):
        errs.append((f"err_bad_mcs_{bad_mcs}", bytes([bad_mcs, 0x00]), 2))

    # Truncated GIF LZW streams (`ErrTruncatedInput` == 3):
    errs.append(("err_empty_input", b"", 3))
    errs.append(("err_mcs_only_no_subblocks", b"\x08", 3))
    errs.append(("err_empty_subblock_zero_codes", b"\x08\x00", 3))
    missing_term = b"\x08" + pack_lsb_subblocks([(256, 9), (1, 9), (257, 9)])[:-1]
    errs.append(("err_missing_zero_subblock_terminator", missing_term, 3))
    errs.append(("err_truncated_mid_subblock", b"\x08\x05\x00\x01", 3))

    return errs


def run_batch(exe: str, batch: list[tuple[int, int, bytes]], tmp_dir: Path) -> list[tuple[int, int, int, int, int, bytes]]:
    in_path = tmp_dir / "cases_in.bin"
    out_path = tmp_dir / "cases_out.bin"
    blob = bytearray(struct.pack("<I", len(batch)))
    for mode_bits, out_cap, src in batch:
        blob.extend(struct.pack("<III", mode_bits, out_cap, len(src)))
        blob.extend(src)
    in_path.write_bytes(blob)

    subprocess.run([exe, str(in_path), str(out_path)], check=True)
    res_bytes = out_path.read_bytes()

    results: list[tuple[int, int, int, int, int, bytes]] = []
    pos = 0
    for _ in range(len(batch)):
        scode = res_bytes[pos]
        err_kind = res_bytes[pos + 1]
        parity_ok = res_bytes[pos + 2]
        total_in, total_out = struct.unpack_from("<QQ", res_bytes, pos + 8)
        pos += 24
        emit_len = total_out if scode <= 1 else 0
        payload = res_bytes[pos : pos + emit_len]
        pos += emit_len
        results.append((scode, err_kind, parity_ok, total_in, total_out, payload))
    assert pos == len(res_bytes)
    return results


def main() -> None:
    source = Path(__file__).resolve().with_suffix(".npk")
    scripts = source.parents[1] / "scripts"

    pil_cases = build_pillow_written_cases()
    hand_cases = build_handwritten_valid_cases()
    err_cases = build_error_cases()

    # Build unified batch:
    # - Valid cases run with `NoFlush` (bit 0 = 0) so `StreamDone` proves the GIF sub-block
    #   terminator `0x00` ends the stream without needing EOF, PLUS `1`-byte feed (bit 1),
    #   `7B/5B` stack-straddle feed (bit 3), and `lzw_open_configured` pre-parsed feed (bit 4),
    #   AND a second `Finish` + `lzw_gif_decode_all` entry (`mode_bits = 1 | 4 = 5`)!
    batch: list[tuple[int, int, bytes]] = []
    meta: list[tuple[str, bytes | None, int | None, int | None]] = []

    for name, src, expected, exact_len in pil_cases:
        cap = len(expected) + 64
        run_1b = 2 if len(expected) <= 16384 else 0
        batch.append((run_1b | 8 | 16, cap, src))
        meta.append((f"{name}[stream]", expected, exact_len, None))
        batch.append((1 | 4 | 8, cap, src))
        meta.append((f"{name}[oneshot]", expected, exact_len, None))

    for name, src, expected, exact_len, do_1b in hand_cases:
        cap = len(expected) + 64
        m_stream = (2 if do_1b else 0) | 8 | 16
        batch.append((m_stream, cap, src))
        meta.append((f"{name}[stream]", expected, exact_len, None))
        batch.append((1 | 4 | 8, cap, src))
        meta.append((f"{name}[oneshot]", expected, exact_len, None))

    for name, src, expected_err_kind in err_cases:
        # Exercise every error case under whole, one-shot, 1-byte feed, and 7B/5B straddle!
        batch.append((1 | 2 | 4 | 8, 4096, src))
        meta.append((name, None, None, expected_err_kind))

    with tempfile.TemporaryDirectory() as out_dir:
        out = Path(out_dir)
        prefix = subprocess.check_output(
            [scripts / "build.sh", "-o", str(out), str(source)], text=True
        ).strip()

        results_by_level = {}
        for level in ("O0", "O2"):
            res = run_batch(f"{prefix}.{level}", batch, out)
            results_by_level[level] = res
            for (name, expected, exact_len, exp_err), (
                scode,
                err_kind,
                parity_ok,
                total_in,
                total_out,
                payload,
            ) in zip(meta, res):
                assert parity_ok == 1, f"{level} {name}: streaming/oneshot/straddle parity failed"
                if exp_err is None:
                    assert scode == 0 and err_kind == 0, f"{level} {name}: unexpected failure scode={scode} err={err_kind}"
                    assert payload == expected, f"{level} {name}: pixel index stream mismatch ({len(payload)} vs {len(expected)})"
                    assert total_in == exact_len, f"{level} {name}: total_in={total_in} != exact_len={exact_len}"
                else:
                    assert scode == 2, f"{level} {name}: expected ErrFailed, got scode={scode}"
                    assert err_kind == exp_err, f"{level} {name}: expected err_kind={exp_err}, got {err_kind}"

        assert results_by_level["O0"] == results_by_level["O2"], "-O0 vs -O2 output drift detected"
        subprocess.run([scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)

    print(
        f"AT-CMP-10 (WP-11) PASS: {len(pil_cases)} Pillow GIFs, {len(hand_cases)} hand-written GIFs "
        f"(mcs 1..11, 4096-full deferred CLEAR, KwKwK, 0..16B handback), and {len(err_cases)} "
        f"malformed/out-of-range vectors verified against Pillow {PIL.__version__} at -O0 and -O2 + NIKOS gate passed"
    )


if __name__ == "__main__":
    main()
