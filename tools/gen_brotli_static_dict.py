#!/usr/bin/env python3
"""Generate `src/brotli/static_dict.npk` from `google/brotli` `c/common/dictionary.bin`.

Verifies the exact 122,784-byte RFC 7932 Appendix A static dictionary against its
normative IEEE CRC-32 (`0x5136CB04`) and SHA-256
(`20e42eb1b511c21806d4d227d07e5dd06877d8ce7b3a817f378f313653f35c70`), and embeds
the 121 RFC 7932 Appendix B word transformations (verified against the normative
648-byte serialized CRC-32 `0x3D965F81`). Zero network access.
"""

import argparse
import base64
import ctypes
import hashlib
from pathlib import Path
import sys
import zlib

EXPECTED_DICT_BYTES = 122784
EXPECTED_DICT_CRC32 = 0x5136CB04
EXPECTED_DICT_SHA256 = "20e42eb1b511c21806d4d227d07e5dd06877d8ce7b3a817f378f313653f35c70"

EXPECTED_TRANSFORMS_COUNT = 121
EXPECTED_TRANSFORMS_BYTES = 648
EXPECTED_TRANSFORMS_CRC32 = 0x3D965F81

# RFC 7932 §8 / Appendix A bit-depth partition table for word lengths 0..24.
NDBITS = (
    0, 0, 0, 0, 10, 10, 11, 11, 10, 10,
    10, 10, 10, 9, 9, 8, 7, 7, 8, 7,
    7, 6, 6, 5, 5,
)

# Canonical 648-byte RFC 7932 Appendix B transform table extracted from
# `libbrotlicommon` (`BrotliGetTransforms`), serialized as
# `prefix || 0x00 || rfc_op_code || suffix || 0x00` for IDs `0..120`.
TRANSFORMS_SERIAL_B64 = (
    "AAAAAAAgACAAACAAAAMAAAEgAAAAIHRoZSAAIAAAAHMgAAAgAAAAIG9mIAAAAQAAACBhbmQg"
    "AAAEAAAMACwgAAAgAAAALCAAIAABIAAAACBpbiAAAAAgdG8gAGUgAAAgAAAAIgAAAC4AAAAi"
    "PgAAAAoAAA4AAABdAAAAIGZvciAAAAUAAA0AAAAgYSAAAAAgdGhhdCAAIAABAAAALiAALgAA"
    "ACAAACwgAAAGAAAAIHdpdGggAAAAJwAAACBmcm9tIAAAACBieSAAAAcAAAgAIHRoZSAAAAAA"
    "DwAAAC4gVGhlIAAAAgAAACBvbiAAAAAgYXMgAAAAIGlzIAAAEgAADGluZyAAAAAKCQAAADoA"
    "IAAALiAAAABlZCAAAAsAAAkAABEAAAAoAAABLCAAABMAAAAgYXQgAAAAbHkgACB0aGUgAAAg"
    "b2YgAAAQAAAUACAAASwgAAABIgAuAAAoAAACIAAAASI+AAAAPSIAIAAALgAuY29tLwAAACB0"
    "aGUgAAAgb2YgdGhlIAAAAScAAAAuIFRoaXMgAAAALAAuAAAgAAABKAAAAS4AAAAgbm90IAAg"
    "AAA9IgAAAGVyIAAgAAIgAAAAYWwgACAAAgAAAD0nAAACIgAAAS4gACAAACgAAABmdWwgACAA"
    "AS4gAAAAaXZlIAAAAGxlc3MgAAACJwAAAGVzdCAAIAABLgAAAiI+ACAAAD0nAAABLAAAAGl6"
    "ZSAAAAIuAMKgAAAAIAAALAAAAT0iAAACPSIAAABvdXMgAAACLCAAAAE9JwAgAAEsACAAAj0i"
    "ACAAAiwgAAACLAAAAigAAAIuIAAgAAIuAAACPScAIAACLiAAIAABPSIAIAACPScAIAABPScA"
)


def compute_doffsets() -> list[int]:
    doff = [0] * 25
    for length in range(4, 24):
        doff[length + 1] = doff[length] + length * (1 << NDBITS[length])
    total = doff[24] + 24 * (1 << NDBITS[24])
    if total != EXPECTED_DICT_BYTES:
        raise ValueError(f"DOFFSET recursion gave {total}, expected {EXPECTED_DICT_BYTES}")
    return doff


def load_verified_transforms() -> tuple[bytes, list[tuple[int, int, int, int, int]]]:
    serial = base64.b64decode(TRANSFORMS_SERIAL_B64)
    crc = zlib.crc32(serial) & 0xFFFFFFFF
    if len(serial) != EXPECTED_TRANSFORMS_BYTES or crc != EXPECTED_TRANSFORMS_CRC32:
        raise ValueError(
            f"Transform table check failed: len={len(serial)} crc=0x{crc:08X}"
        )

    # Cross-check against host `libbrotlicommon.so.1` when installed.
    try:
        lib = ctypes.CDLL("libbrotlicommon.so.1")

        class BrotliTransforms(ctypes.Structure):
            _fields_ = [
                ("prefix_suffix_size", ctypes.c_uint16),
                ("prefix_suffix", ctypes.POINTER(ctypes.c_uint8)),
                ("prefix_suffix_map", ctypes.POINTER(ctypes.c_uint16)),
                ("num_transforms", ctypes.c_uint32),
                ("transforms", ctypes.POINTER(ctypes.c_uint8)),
                ("params", ctypes.POINTER(ctypes.c_uint8)),
                ("cutOffTransforms", ctypes.c_int16 * 10),
            ]

        lib.BrotliGetTransforms.restype = ctypes.POINTER(BrotliTransforms)
        tr = lib.BrotliGetTransforms().contents
        ps = bytes(ctypes.string_at(tr.prefix_suffix, tr.prefix_suffix_size))
        live = bytearray()
        for tid in range(tr.num_transforms):
            p_id = tr.transforms[3 * tid]
            c_op = tr.transforms[3 * tid + 1]
            s_id = tr.transforms[3 * tid + 2]
            p_off = tr.prefix_suffix_map[p_id]
            s_off = tr.prefix_suffix_map[s_id]
            pfx = ps[p_off + 1 : p_off + 1 + ps[p_off]]
            sfx = ps[s_off + 1 : s_off + 1 + ps[s_off]]
            if c_op == 0:
                rfc_op = 0
            elif 1 <= c_op <= 9:
                rfc_op = 11 + c_op
            elif c_op == 10:
                rfc_op = 1
            elif c_op == 11:
                rfc_op = 2
            elif 12 <= c_op <= 20:
                rfc_op = c_op - 9
            else:
                raise ValueError(f"Unknown C brotli transform op {c_op}")
            live.extend(pfx + b"\x00" + bytes([rfc_op]) + sfx + b"\x00")
        if bytes(live) != serial:
            raise ValueError("Mismatch against host libbrotlicommon.so.1 transforms")
    except OSError:
        pass

    index_rows: list[tuple[int, int, int, int, int]] = []
    pos = 0
    for _ in range(EXPECTED_TRANSFORMS_COUNT):
        pfx_off = pos
        nul1 = serial.index(0, pos)
        pfx_len = nul1 - pfx_off
        op = serial[nul1 + 1]
        if op > 20:
            raise ValueError(f"Invalid RFC 7932 Appendix B op {op}")
        sfx_off = nul1 + 2
        nul2 = serial.index(0, sfx_off)
        sfx_len = nul2 - sfx_off
        if pfx_len + sfx_len > 13:
            raise ValueError("Transform exceeds RFC 7932 §8 13-byte affix bound")
        index_rows.append((pfx_off, pfx_len, op, sfx_off, sfx_len))
        pos = nul2 + 1
    if pos != len(serial):
        raise ValueError(f"Parsed {pos} transform bytes, expected {len(serial)}")
    return serial, index_rows


def format_array_lines(vals: list[int] | bytes, suffix: str, per_line: int = 16) -> str:
    lines: list[str] = []
    n = len(vals)
    for off in range(0, n, per_line):
        chunk = vals[off : off + per_line]
        items = ", ".join(f"{v}{suffix}" for v in chunk)
        comma = "," if (off + per_line < n) else ""
        lines.append(f"    {items}{comma}")
    return "\n".join(lines)


def render_static_dict_npk(raw_dict: bytes) -> str:
    if len(raw_dict) != EXPECTED_DICT_BYTES:
        raise ValueError(
            f"dictionary.bin length is {len(raw_dict)}, expected {EXPECTED_DICT_BYTES}"
        )
    crc = zlib.crc32(raw_dict) & 0xFFFFFFFF
    if crc != EXPECTED_DICT_CRC32:
        raise ValueError(
            f"dictionary.bin CRC-32 is 0x{crc:08X}, expected 0x{EXPECTED_DICT_CRC32:08X}"
        )
    sha = hashlib.sha256(raw_dict).hexdigest()
    if sha != EXPECTED_DICT_SHA256:
        raise ValueError(
            f"dictionary.bin SHA-256 is {sha}, expected {EXPECTED_DICT_SHA256}"
        )

    doffsets = compute_doffsets()
    serial, rows = load_verified_transforms()

    pfx_offs = [r[0] for r in rows]
    pfx_lens = [r[1] for r in rows]
    ops = [r[2] for r in rows]
    sfx_offs = [r[3] for r in rows]
    sfx_lens = [r[4] for r in rows]

    ndbits_body = format_array_lines(list(NDBITS), "u8", per_line=13)
    doffset_body = format_array_lines(doffsets, "i32", per_line=9)
    serial_body = format_array_lines(serial, "u8", per_line=16)
    pfx_off_body = format_array_lines(pfx_offs, "u16", per_line=16)
    pfx_len_body = format_array_lines(pfx_lens, "u8", per_line=16)
    op_body = format_array_lines(ops, "u8", per_line=16)
    sfx_off_body = format_array_lines(sfx_offs, "u16", per_line=16)
    sfx_len_body = format_array_lines(sfx_lens, "u8", per_line=16)
    dict_body = format_array_lines(raw_dict, "u8", per_line=16)

    return f"""// Generated by `tools/gen_brotli_static_dict.py` from `dictionary.bin`.
// RFC 7932 Appendix A static dictionary (122,784 B, IEEE CRC-32 0x5136CB04,
// SHA-256 20e42eb1b511c21806d4d227d07e5dd06877d8ce7b3a817f378f313653f35c70)
// and Appendix B 121 word transformations (648 B, IEEE CRC-32 0x3D965F81).
// See `NOTICE` for licence notices.

mod:static_dict;

pub fixed int64:BROTLI_STATIC_DICT_BYTES = 122784i64;
pub fixed uint32:BROTLI_STATIC_DICT_CRC32 = 1362545412u32;
pub fixed int64:BROTLI_MIN_DICT_WORD_LEN = 4i64;
pub fixed int64:BROTLI_MAX_DICT_WORD_LEN = 24i64;
pub fixed int64:BROTLI_NUM_TRANSFORMS = 121i64;
pub fixed int64:BROTLI_TRANSFORM_BUF_CAP = 38i64;
pub fixed int64:BROTLI_TRANSFORMS_SERIAL_BYTES = 648i64;
pub fixed uint32:BROTLI_TRANSFORMS_SERIAL_CRC32 = 1033265025u32;

pub fixed uint8[25]:BROTLI_DICT_NDBITS = [
{ndbits_body}
];

pub fixed int32[25]:BROTLI_DICT_DOFFSET = [
{doffset_body}
];

pub fixed uint8[648]:BROTLI_TRANSFORMS_SERIAL = [
{serial_body}
];

fixed uint16[121]:TRANSFORM_PFX_OFF = [
{pfx_off_body}
];

fixed uint8[121]:TRANSFORM_PFX_LEN = [
{pfx_len_body}
];

fixed uint8[121]:TRANSFORM_OP = [
{op_body}
];

fixed uint16[121]:TRANSFORM_SFX_OFF = [
{sfx_off_body}
];

fixed uint8[121]:TRANSFORM_SFX_LEN = [
{sfx_len_body}
];

// Number of static dictionary words of length `word_len` (`0` outside `4..24`).
pub func:brotli_dict_word_count = int64(int64:word_len) pure never fails {{
    if ((word_len < BROTLI_MIN_DICT_WORD_LEN) || (word_len > BROTLI_MAX_DICT_WORD_LEN)) {{
        pass 0i64;
    }}
    int64:ndbits = BROTLI_DICT_NDBITS[word_len] => int64;
    pass (1i64 << ndbits);
}};

// Byte offset of `(word_len, word_idx)` inside `BROTLI_STATIC_DICT`, or `-1` if invalid.
pub func:brotli_dict_word_offset = int64(int64:word_len, int64:word_idx) pure never fails {{
    if ((word_len < BROTLI_MIN_DICT_WORD_LEN) || (word_len > BROTLI_MAX_DICT_WORD_LEN)) {{
        pass -1i64;
    }}
    int64:ndbits = BROTLI_DICT_NDBITS[word_len] => int64;
    int64:nwords = 1i64 << ndbits;
    if ((word_idx < 0i64) || (word_idx >= nwords)) {{
        pass -1i64;
    }}
    int64:base = BROTLI_DICT_DOFFSET[word_len] => int64;
    pass (base + word_idx * word_len);
}};

// RFC 7932 §8 `Ferment(word, word_len, pos)` over `buf[base...(base + body_len)]`.
func:ferment_at = int64(uint8[]:buf, int64:base, int64:body_len, int64:pos) never fails {{
    if ((base < 0i64) || (body_len <= 0i64) || (pos < 0i64) || (pos >= body_len)) {{
        pass 1i64;
    }}
    if (base > buf.len - body_len) {{
        pass 1i64;
    }}
    int64:at = base + pos;
    uint8:b0 = buf[at];
    if (b0 < 192u8) {{
        if ((b0 >= 97u8) && (b0 <= 122u8)) {{
            buf[at] = b0 ^ 32u8;
        }}
        pass 1i64;
    }}
    if (b0 < 224u8) {{
        if (pos + 1i64 < body_len) {{
            buf[at + 1i64] = buf[at + 1i64] ^ 32u8;
        }}
        pass 2i64;
    }}
    if (pos + 2i64 < body_len) {{
        buf[at + 2i64] = buf[at + 2i64] ^ 5u8;
    }}
    pass 3i64;
}};

// Apply RFC 7932 Appendix B transformation `transform_id` (`0..120`) to `word` into `out`.
// Returns the transformed length (`0..37` for <=24-byte words), or `-1` on invalid id or short `out`.
pub func:brotli_apply_transform = int64(fixed uint8[]:word, int64:transform_id, uint8[]:out) never fails {{
    if ((transform_id < 0i64) || (transform_id >= BROTLI_NUM_TRANSFORMS)) {{
        pass -1i64;
    }}
    int64:pfx_off = TRANSFORM_PFX_OFF[transform_id] => int64;
    int64:pfx_len = TRANSFORM_PFX_LEN[transform_id] => int64;
    int64:op = TRANSFORM_OP[transform_id] => int64;
    int64:sfx_off = TRANSFORM_SFX_OFF[transform_id] => int64;
    int64:sfx_len = TRANSFORM_SFX_LEN[transform_id] => int64;

    if ((pfx_off < 0i64) || (pfx_len < 0i64) || (pfx_off > BROTLI_TRANSFORMS_SERIAL_BYTES - pfx_len)) {{
        pass -1i64;
    }}
    if ((sfx_off < 0i64) || (sfx_len < 0i64) || (sfx_off > BROTLI_TRANSFORMS_SERIAL_BYTES - sfx_len)) {{
        pass -1i64;
    }}

    int64:trim_start = 0i64;
    int64:trim_end = word.len;
    if ((op >= 3i64) && (op <= 11i64)) {{
        int64:omit_first = op - 2i64;
        trim_start = is (omit_first < word.len) : omit_first : word.len;
    }} else if ((op >= 12i64) && (op <= 20i64)) {{
        int64:omit_last = op - 11i64;
        trim_end = is (omit_last < word.len) : (word.len - omit_last) : 0i64;
    }}

    int64:body_len = trim_end - trim_start;
    int64:affix_len = pfx_len + sfx_len;
    if ((body_len < 0i64) || (affix_len > out.len) || (body_len > out.len - affix_len)) {{
        pass -1i64;
    }}
    int64:total_len = affix_len + body_len;

    int64:i = 0i64;
    while (i < pfx_len) decreases (pfx_len - i) {{
        out[i] = BROTLI_TRANSFORMS_SERIAL[pfx_off + i];
        i = i + 1i64;
    }}

    int64:j = 0i64;
    while (j < body_len) decreases (body_len - j) {{
        out[pfx_len + j] = word[trim_start + j];
        j = j + 1i64;
    }}

    if ((op == 1i64) && (body_len > 0i64)) {{
        discard(raw ferment_at(out, pfx_len, body_len, 0i64));
    }} else if (op == 2i64) {{
        int64:fpos = 0i64;
        while (fpos < body_len) decreases (body_len - fpos) {{
            int64:step = raw ferment_at(out, pfx_len, body_len, fpos);
            fpos = is (fpos + step < body_len) : (fpos + step) : body_len;
        }}
    }}

    int64:sbase = pfx_len + body_len;
    int64:k = 0i64;
    while (k < sfx_len) decreases (sfx_len - k) {{
        out[sbase + k] = BROTLI_TRANSFORMS_SERIAL[sfx_off + k];
        k = k + 1i64;
    }}

    pass total_len;
}};

// Transform base word `(word_len, word_idx)` from `BROTLI_STATIC_DICT` with `transform_id`.
pub func:brotli_transform_dict_word = int64(int64:word_len, int64:word_idx,
                                            int64:transform_id, uint8[]:out) never fails {{
    int64:off = raw brotli_dict_word_offset(word_len, word_idx);
    if ((off < 0i64) || (word_len < BROTLI_MIN_DICT_WORD_LEN)
        || (word_len > BROTLI_MAX_DICT_WORD_LEN)
        || (off > BROTLI_STATIC_DICT_BYTES - word_len)) {{
        pass -1i64;
    }}
    pass (raw brotli_apply_transform(
        BROTLI_STATIC_DICT[off...(off + word_len)],
        transform_id,
        out
    ));
}};

// Resolve RFC 7932 §8 `<copy_len, word_id>` (`word_id = distance - max_allowed_dist - 1`)
// into `out`, returning transformed length (`0..37`) or `-1` if out of RFC bounds.
pub func:brotli_resolve_static_dict_ref = int64(int64:copy_len, int64:word_id, uint8[]:out) never fails {{
    if ((copy_len < BROTLI_MIN_DICT_WORD_LEN) || (copy_len > BROTLI_MAX_DICT_WORD_LEN) || (word_id < 0i64)) {{
        pass -1i64;
    }}
    int64:ndbits = BROTLI_DICT_NDBITS[copy_len] => int64;
    int64:mask = (1i64 << ndbits) - 1i64;
    int64:word_idx = word_id & mask;
    int64:transform_id = word_id >> ndbits;
    if (transform_id >= BROTLI_NUM_TRANSFORMS) {{
        pass -1i64;
    }}
    pass (raw brotli_transform_dict_word(copy_len, word_idx, transform_id, out));
}};

pub fixed uint8[122784]:BROTLI_STATIC_DICT = [
{dict_body}
];
"""


def main() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    default_out = repo_root / "src/brotli/static_dict.npk"

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "dictionary_bin",
        type=Path,
        help="Path to google/brotli c/common/dictionary.bin (122,784 bytes)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=default_out,
        help="Output Nitpick module path (default: src/brotli/static_dict.npk)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify existing output matches byte-for-byte without writing",
    )
    args = parser.parse_args()

    try:
        raw_dict = args.dictionary_bin.read_bytes()
        rendered = render_static_dict_npk(raw_dict)
    except (OSError, ValueError) as exc:
        sys.exit(f"gen_brotli_static_dict FAIL: {exc}")

    if args.check:
        if not args.output.is_file():
            sys.exit(f"gen_brotli_static_dict FAIL: {args.output} does not exist")
        existing = args.output.read_text(encoding="utf-8")
        if existing != rendered:
            sys.exit(f"gen_brotli_static_dict FAIL: {args.output} differs from generated output")
        print(f"gen_brotli_static_dict CHECK OK: {args.output} (122,784 B, CRC-32 0x5136CB04)")
        return

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(f"Generated {args.output} (122,784 B, CRC-32 0x5136CB04, SHA-256 {EXPECTED_DICT_SHA256})")


if __name__ == "__main__":
    main()
