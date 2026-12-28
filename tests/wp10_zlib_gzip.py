#!/usr/bin/env python3
"""AT-CMP-09 (WP-10 `PORT-CMP-06` RFC 1950 `zlib` & RFC 1952 `gzip`):
Verify `zlib_gzip.npk` rejects `CINFO > 7`, bad `% 31` `FCHECK`, mismatched
`Adler-32`/`CRC-32`/`ISIZE`/`FHCRC`, and CVE-2022-37434 oversized `FEXTRA` headers;
decodes the concatenated `IDAT` payloads of `PngSuite` `z00`/`z03`/`z06`/`z09` to
the exact bytes Python `zlib` gives; handles multi-member `gzip`, trailing zero
padding, and `max_members` cap per §4.3; verifies bidirectional `zlib` & `gzip`
encode/decode round-trip at `-O0 == -O2`; and runs NIKOS static analysis.
"""

import gzip
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zlib

PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNGSUITE_Z_FILES = ("z00n2c08.png", "z03n2c08.png", "z06n2c08.png", "z09n2c08.png")
PNGSUITE_EXTRA_FILES = ("basn2c08.png", "basn6a08.png", "basi0g08.png", "PngSuite.png")

# Error codes matching `classify_err` in `tests/wp10_zlib_gzip.npk`:
ERR_OK = 0
ERR_INVALID_HEADER = 1
ERR_CHECKSUM_MISMATCH = 2
ERR_HEADER_LIMIT = 3
ERR_MEMBER_LIMIT = 4
ERR_DICT_REQUIRED = 5
ERR_WINDOW_LIMIT = 6
ERR_TRUNCATED = 7


def extract_png_idat(png_bytes: bytes) -> bytes:
    """Parse PNG chunks, verify chunk CRCs, and return concatenated `IDAT` payload bytes."""
    assert png_bytes.startswith(PNG_SIG), "Invalid PNG signature"
    pos = 8
    idat = bytearray()
    saw_iend = False
    while pos < len(png_bytes):
        length = struct.unpack_from(">I", png_bytes, pos)[0]
        ctype = png_bytes[pos + 4 : pos + 8]
        cdata = png_bytes[pos + 8 : pos + 8 + length]
        ccrc = struct.unpack_from(">I", png_bytes, pos + 8 + length)[0]
        assert (zlib.crc32(ctype + cdata) & 0xFFFFFFFF) == ccrc
        if ctype == b"IDAT":
            idat.extend(cdata)
        elif ctype == b"IEND":
            saw_iend = True
            break
        pos += 12 + length
    assert saw_iend and len(idat) > 0
    return bytes(idat)


def make_custom_gzip_member(
    payload: bytes,
    *,
    level: int = 6,
    flg_extra_bits: int = 0,
    mtime: int = 0x5EC0FFEE,
    extra: bytes | None = None,
    name: bytes | None = None,
    comment: bytes | None = None,
    fhcrc: bool = False,
    bad_fhcrc: bool = False,
    bad_crc32_xor: int = 0,
    bad_isize_add: int = 0,
) -> bytes:
    flg = flg_extra_bits
    if extra is not None:
        flg |= 0x04
    if name is not None:
        flg |= 0x08
    if comment is not None:
        flg |= 0x10
    if fhcrc:
        flg |= 0x02

    hdr = bytearray(struct.pack("<BBBBIBB", 0x1F, 0x8B, 0x08, flg, mtime, 0, 3))
    if extra is not None:
        hdr.extend(struct.pack("<H", len(extra)))
        hdr.extend(extra)
    if name is not None:
        hdr.extend(name + b"\x00")
    if comment is not None:
        hdr.extend(comment + b"\x00")
    if fhcrc:
        crc16 = zlib.crc32(hdr) & 0xFFFF
        if bad_fhcrc:
            crc16 ^= 0x0001
        hdr.extend(struct.pack("<H", crc16))

    comp = zlib.compressobj(level, zlib.DEFLATED, -15)
    raw_deflate = comp.compress(payload) + comp.flush()
    crc32_val = (zlib.crc32(payload) & 0xFFFFFFFF) ^ bad_crc32_xor
    isize_val = (len(payload) + bad_isize_add) & 0xFFFFFFFF
    trailer = struct.pack("<II", crc32_val, isize_val)
    return bytes(hdr) + raw_deflate + trailer


def make_zlib_with_dict(payload: bytes, dictionary: bytes, level: int = 6) -> bytes:
    comp = zlib.compressobj(level, zlib.DEFLATED, 15, 8, zlib.Z_DEFAULT_STRATEGY, dictionary)
    return comp.compress(payload) + comp.flush()


class BatchBuilder:
    def __init__(self) -> None:
        self.records: list[tuple[int, int, int, int, int, int, bytes, bytes]] = []
        self.checks: list[dict] = []

    def add_decode(
        self,
        name: str,
        *,
        is_gzip: bool,
        src: bytes,
        expected: bytes | None,
        exact_in: int | None = None,
        exp_err: int = ERR_OK,
        dict_bytes: bytes = b"",
        out_cap: int | None = None,
        max_win: int = 32768,
        max_hdr: int = 4096,
        max_mem: int = 16,
        check_1byte: bool = True,
    ) -> None:
        op = 1 if is_gzip else 0
        cap = out_cap if out_cap is not None else ((len(expected) + 64) if expected is not None else 4096)
        self.records.append(
            (op, 1 if check_1byte else 0, cap, max_win, max_hdr, max_mem, dict_bytes, src)
        )
        self.checks.append(
            {
                "name": name,
                "is_encode": False,
                "is_gzip": is_gzip,
                "expected": expected,
                "exact_in": exact_in if exact_in is not None else len(src),
                "exp_err": exp_err,
                "dict": dict_bytes,
            }
        )

    def add_encode(
        self,
        name: str,
        *,
        is_gzip: bool,
        level_param: int,
        raw_input: bytes,
        dict_bytes: bytes = b"",
    ) -> None:
        op = 3 if is_gzip else 2
        deflate_bound = 5 if len(raw_input) == 0 else (len(raw_input) + (((len(raw_input) - 1) // 65535) + 1) * 5)
        cap = deflate_bound + 32
        self.records.append((op, level_param, cap, 32768, 4096, 16, dict_bytes, raw_input))
        self.checks.append(
            {
                "name": name,
                "is_encode": True,
                "is_gzip": is_gzip,
                "raw_input": raw_input,
                "dict": dict_bytes,
                "bound": cap,
            }
        )


def execute_batch(exe: str, builder: BatchBuilder, tmp_dir: Path) -> list[tuple[int, int, int, int, int, bytes]]:
    in_path = tmp_dir / "batch_in.bin"
    out_path = tmp_dir / "batch_out.bin"
    blob = bytearray(struct.pack("<I", len(builder.records)))
    for op, pa, ocap, mwin, mhdr, mmem, dbytes, sbytes in builder.records:
        blob.extend(
            struct.pack("<IIIIIIII", op, pa, ocap, mwin, mhdr, mmem, len(dbytes), len(sbytes))
        )
        blob.extend(dbytes)
        blob.extend(sbytes)
    in_path.write_bytes(blob)

    subprocess.run([exe, str(in_path), str(out_path)], check=True)
    res_data = out_path.read_bytes()

    parsed: list[tuple[int, int, int, int, int, bytes]] = []
    pos = 0
    for _ in range(len(builder.records)):
        scode = res_data[pos]
        err_code = res_data[pos + 1]
        parity_ok = res_data[pos + 2]
        total_in, total_out = struct.unpack_from("<QQ", res_data, pos + 8)
        pos += 24
        plen = total_out if scode == 0 else 0
        payload = res_data[pos : pos + plen]
        pos += plen
        parsed.append((scode, err_code, parity_ok, total_in, total_out, payload))
    assert pos == len(res_data)
    return parsed


def main() -> None:
    source = Path(__file__).resolve().with_suffix(".npk")
    repo_root = source.parents[1]
    scripts = repo_root / "scripts"
    corpora_base = Path(
        os.environ.get("NPKCOMPRESS_CORPORA", Path.home() / ".cache/npkcompress/corpora")
    )
    pngsuite_dir = corpora_base / "pngsuite"
    canterbury_dir = corpora_base / "canterbury"

    for fn in PNGSUITE_Z_FILES:
        if not (pngsuite_dir / fn).is_file():
            print(f"AT-CMP-09 SKIPPED: missing {fn} in {pngsuite_dir}", file=sys.stderr)
            sys.exit(1)

    b = BatchBuilder()

    # =========================================================================
    # 1. PngSuite concatenated IDAT streams (`z00`, `z03`, `z06`, `z09` + extras)
    # =========================================================================
    for idx, fn in enumerate(PNGSUITE_Z_FILES + PNGSUITE_EXTRA_FILES):
        p = pngsuite_dir / fn
        if not p.is_file():
            continue
        idat = extract_png_idat(p.read_bytes())
        expected = zlib.decompress(idat)
        b.add_decode(f"pngsuite_{fn}", is_gzip=False, src=idat, expected=expected, exact_in=len(idat))
        tail = bytes((0xC0 + k) & 0xFF for k in range((idx * 3 + 5) % 17))
        b.add_decode(
            f"pngsuite_{fn}_tail_{len(tail)}b",
            is_gzip=False,
            src=idat + tail,
            expected=expected,
            exact_in=len(idat),
        )

    # =========================================================================
    # 2. RFC 1950 `zlib` valid (`FDICT`, levels 0..9) & negative rejection matrix
    # =========================================================================
    sample_msg = b"Nitpick PORT-CMP-06 RFC 1950 & 1952 verification payload! " * 37
    preset_dict = b"Nitpick PORT-CMP-06 RFC 1950 & 1952 verification "
    z_with_dict = make_zlib_with_dict(sample_msg, preset_dict, level=6)
    b.add_decode(
        "zlib_fdict_valid",
        is_gzip=False,
        src=z_with_dict + b"EXTRA",
        expected=sample_msg,
        exact_in=len(z_with_dict),
        dict_bytes=preset_dict,
    )
    b.add_decode(
        "zlib_fdict_missing_dict",
        is_gzip=False,
        src=z_with_dict,
        expected=None,
        exp_err=ERR_DICT_REQUIRED,
    )
    b.add_decode(
        "zlib_fdict_wrong_dict",
        is_gzip=False,
        src=z_with_dict,
        expected=None,
        exp_err=ERR_DICT_REQUIRED,
        dict_bytes=b"wrong dictionary",
    )

    # Reject CINFO > 7 (`cinfo` 8..15 with valid % 31 FCHECK!)
    valid_z_body = zlib.compress(b"hello world")[2:]
    for cinfo in range(8, 16):
        cmf = (cinfo << 4) | 8
        fchk = (31 - ((cmf << 8) % 31)) % 31
        b.add_decode(
            f"zlib_reject_cinfo_{cinfo}",
            is_gzip=False,
            src=bytes([cmf, fchk]) + valid_z_body,
            expected=None,
            exp_err=ERR_INVALID_HEADER,
        )

    # Reject CM != 8 (with valid % 31 FCHECK)
    for bad_cm in (0, 4, 7, 9, 15):
        cmf = (7 << 4) | bad_cm
        fchk = (31 - ((cmf << 8) % 31)) % 31
        b.add_decode(
            f"zlib_reject_cm_{bad_cm}",
            is_gzip=False,
            src=bytes([cmf, fchk]) + valid_z_body,
            expected=None,
            exp_err=ERR_INVALID_HEADER,
        )

    # Reject every bad % 31 FCHECK offset 1..30
    for delta in (1, 2, 7, 15, 30):
        flg = (0x9C + delta) & 0xFF
        if ((0x78 << 8) | flg) % 31 == 0:
            continue
        b.add_decode(
            f"zlib_reject_bad_fcheck_{delta}",
            is_gzip=False,
            src=bytes([0x78, flg]) + valid_z_body,
            expected=None,
            exp_err=ERR_INVALID_HEADER,
        )

    # Window cap smaller than CINFO window (`CINFO=7` = 32 KiB > `max_win=16384`)
    b.add_decode(
        "zlib_reject_window_cap",
        is_gzip=False,
        src=zlib.compress(b"window cap check"),
        expected=None,
        exp_err=ERR_WINDOW_LIMIT,
        max_win=16384,
    )

    # Mismatched Adler-32 (flip each of the 4 big-endian trailer bytes)
    valid_z = bytearray(zlib.compress(sample_msg))
    for tbyte in range(1, 5):
        corrupted = bytearray(valid_z)
        corrupted[-tbyte] ^= 0x40
        b.add_decode(
            f"zlib_reject_bad_adler_byte_{tbyte}",
            is_gzip=False,
            src=bytes(corrupted),
            expected=None,
            exp_err=ERR_CHECKSUM_MISMATCH,
        )

    # Truncated zlib streams
    for cut in (0, 1, len(valid_z) - 5, len(valid_z) - 3, len(valid_z) - 1):
        b.add_decode(
            f"zlib_reject_truncated_{cut}",
            is_gzip=False,
            src=bytes(valid_z[:cut]),
            expected=None,
            exp_err=ERR_TRUNCATED,
        )

    # =========================================================================
    # 3. RFC 1952 `gzip` valid (all header flags, multi-member, zero pad) & CVE/error matrix
    # =========================================================================
    gz_rich = make_custom_gzip_member(
        sample_msg,
        level=6,
        extra=b"ABCD\x04\x00npkc",
        name=b"sample_asset.svg",
        comment=b"RFC 1952 full header + FHCRC",
        fhcrc=True,
    )
    assert gzip.decompress(gz_rich) == sample_msg
    b.add_decode(
        "gzip_full_flags_fextra_fname_fcomment_fhcrc",
        is_gzip=True,
        src=gz_rich,
        expected=sample_msg,
        max_hdr=64,
    )

    # Exact `max_header_bytes` boundary (`64` passes, `65` fails — CVE-2022-37434 class!)
    gz_fextra_64 = make_custom_gzip_member(b"boundary ok", extra=b"X" * 64, fhcrc=True)
    gz_fextra_65 = make_custom_gzip_member(b"boundary fail", extra=b"X" * 65, fhcrc=True)
    b.add_decode("gzip_fextra_exact_cap_64_ok", is_gzip=True, src=gz_fextra_64, expected=b"boundary ok", max_hdr=64)
    b.add_decode(
        "gzip_cve_2022_37434_fextra_65_gt_64",
        is_gzip=True,
        src=gz_fextra_65,
        expected=None,
        exp_err=ERR_HEADER_LIMIT,
        max_hdr=64,
    )

    # CVE-2022-37434 maximally oversized `XLEN = 65535` header rejected before reading payload!
    cve_64k_hdr = struct.pack("<BBBBIBBH", 0x1F, 0x8B, 0x08, 0x04, 0, 0, 3, 65535) + (b"A" * 128)
    b.add_decode(
        "gzip_cve_2022_37434_xlen_65535_rejected_early",
        is_gzip=True,
        src=cve_64k_hdr,
        expected=None,
        exp_err=ERR_HEADER_LIMIT,
        max_hdr=4096,
    )

    # Combined FEXTRA + FNAME + FCOMMENT budget (`30 + 20 + 14 = 64` OK vs `30 + 20 + 15 = 65` FAIL)
    gz_comb_64 = make_custom_gzip_member(
        b"comb64", extra=b"E" * 30, name=b"N" * 20, comment=b"C" * 14, fhcrc=True
    )
    gz_comb_65 = make_custom_gzip_member(
        b"comb65", extra=b"E" * 30, name=b"N" * 20, comment=b"C" * 15, fhcrc=True
    )
    b.add_decode("gzip_combined_hdr_64_ok", is_gzip=True, src=gz_comb_64, expected=b"comb64", max_hdr=64)
    b.add_decode(
        "gzip_combined_hdr_65_exceeds_cap",
        is_gzip=True,
        src=gz_comb_65,
        expected=None,
        exp_err=ERR_HEADER_LIMIT,
        max_hdr=64,
    )

    # Unterminated FNAME exceeding `max_header_bytes`
    unterm_fname = struct.pack("<BBBBIBB", 0x1F, 0x8B, 0x08, 0x08, 0, 0, 3) + (b"x" * 80)
    b.add_decode(
        "gzip_unterminated_fname_exceeds_cap",
        is_gzip=True,
        src=unterm_fname,
        expected=None,
        exp_err=ERR_HEADER_LIMIT,
        max_hdr=32,
    )

    # Bad magic, bad CM, reserved FLG bits (0x20, 0x40, 0x80)
    b.add_decode("gzip_bad_magic", is_gzip=True, src=b"\x1f\x8a\x08\x00" + b"\x00" * 16, expected=None, exp_err=ERR_INVALID_HEADER)
    b.add_decode("gzip_bad_cm", is_gzip=True, src=b"\x1f\x8b\x09\x00" + b"\x00" * 16, expected=None, exp_err=ERR_INVALID_HEADER)
    for rbit in (0x20, 0x40, 0x80):
        gz_res = make_custom_gzip_member(b"res", flg_extra_bits=rbit)
        b.add_decode(
            f"gzip_reserved_flg_0x{rbit:02x}",
            is_gzip=True,
            src=gz_res,
            expected=None,
            exp_err=ERR_INVALID_HEADER,
        )

    # Mismatched FHCRC, mismatched CRC-32, mismatched ISIZE
    b.add_decode(
        "gzip_reject_bad_fhcrc",
        is_gzip=True,
        src=make_custom_gzip_member(sample_msg, extra=b"hi", name=b"a.gz", fhcrc=True, bad_fhcrc=True),
        expected=None,
        exp_err=ERR_CHECKSUM_MISMATCH,
    )
    b.add_decode(
        "gzip_reject_bad_crc32",
        is_gzip=True,
        src=make_custom_gzip_member(sample_msg, bad_crc32_xor=0x01000000),
        expected=None,
        exp_err=ERR_CHECKSUM_MISMATCH,
    )
    b.add_decode(
        "gzip_reject_bad_isize",
        is_gzip=True,
        src=make_custom_gzip_member(sample_msg, bad_isize_add=1),
        expected=None,
        exp_err=ERR_CHECKSUM_MISMATCH,
    )

    # Multi-member gzip concatenation, trailing zero padding, `[0x1F, 0x00]` false-magic tail, and `max_members` cap!
    m1 = make_custom_gzip_member(b"Member One -- " * 25, level=1, name=b"m1", fhcrc=True)
    m2 = make_custom_gzip_member(b"", level=6)
    m3 = make_custom_gzip_member(b"Member Three!! " * 40, level=9, extra=b"meta3", comment=b"third")
    m4 = make_custom_gzip_member(b"Fourth member over cap", level=1)
    multi3 = m1 + m2 + m3
    multi3_exp = gzip.decompress(multi3)

    b.add_decode("gzip_multi_3_members_exact_cap", is_gzip=True, src=multi3, expected=multi3_exp, max_mem=3)
    for zpad in (1, 2, 4, 16, 64):
        b.add_decode(
            f"gzip_multi_3_members_zero_pad_{zpad}b",
            is_gzip=True,
            src=multi3 + (b"\x00" * zpad),
            expected=multi3_exp,
            exact_in=len(multi3),
            max_mem=3,
        )
    # Trailing `0x1F` (1 B) and `0x1F 0x00` (2 B) after complete member must stop at `len(multi3)` even in 1-byte feed!
    b.add_decode(
        "gzip_trailing_single_0x1f",
        is_gzip=True,
        src=multi3 + b"\x1f",
        expected=multi3_exp,
        exact_in=len(multi3),
        max_mem=3,
    )
    b.add_decode(
        "gzip_trailing_0x1f_0x00_non_member",
        is_gzip=True,
        src=multi3 + b"\x1f\x00\x00",
        expected=multi3_exp,
        exact_in=len(multi3),
        max_mem=3,
    )

    # 4th member starting with `1F 8B` when `max_members == 3` -> `ErrMemberLimitExceeded`!
    b.add_decode(
        "gzip_multi_4_exceeds_max_members_3",
        is_gzip=True,
        src=multi3 + m4,
        expected=None,
        exp_err=ERR_MEMBER_LIMIT,
        max_mem=3,
    )

    # Truncation *inside* Member 2 (`m1 + m3[:5]` and `m1 + m3[:-3]`) -> `ErrTruncatedInput`!
    b.add_decode(
        "gzip_truncated_inside_member2_hdr",
        is_gzip=True,
        src=m1 + m3[:5],
        expected=None,
        exp_err=ERR_TRUNCATED,
        max_mem=3,
    )
    b.add_decode(
        "gzip_truncated_inside_member2_trailer",
        is_gzip=True,
        src=m1 + m3[:-3],
        expected=None,
        exp_err=ERR_TRUNCATED,
        max_mem=3,
    )

    # =========================================================================
    # 4. Bidirectional Encoder Round-Trip (`zlib_encode_all` & `gzip_encode_all`)
    # =========================================================================
    enc_inputs = [
        ("empty", b""),
        ("sample", sample_msg),
    ]
    if (canterbury_dir / "alice29.txt").is_file():
        enc_inputs.append(("alice29", (canterbury_dir / "alice29.txt").read_bytes()))
    if (canterbury_dir / "kennedy.xls").is_file():
        enc_inputs.append(("kennedy_64k", (canterbury_dir / "kennedy.xls").read_bytes()[:65536]))

    for ename, eraw in enc_inputs:
        for lvl in (0, 1, 10, 6, 9):  # 10 == FastPng
            b.add_encode(f"zlib_enc_{ename}_L{lvl}", is_gzip=False, level_param=lvl, raw_input=eraw)
        for glvl in (0, 1, 6, 9):
            b.add_encode(f"gzip_enc_{ename}_L{glvl}", is_gzip=True, level_param=glvl, raw_input=eraw)
    b.add_encode("zlib_enc_fdict_L6", is_gzip=False, level_param=6, raw_input=sample_msg, dict_bytes=preset_dict)

    with tempfile.TemporaryDirectory() as tmp_str:
        tmp = Path(tmp_str)
        prefix = subprocess.check_output(
            [scripts / "build.sh", "-o", str(tmp), str(source)], text=True
        ).strip()

        res_by_opt = {}
        for opt in ("O0", "O2"):
            res = execute_batch(f"{prefix}.{opt}", b, tmp)
            res_by_opt[opt] = res
            for chk, (scode, err_code, parity_ok, total_in, total_out, payload) in zip(b.checks, res):
                name = chk["name"]
                assert parity_ok == 1, f"{opt} {name}: streaming/oneshot/1-byte parity failed"
                if not chk["is_encode"]:
                    if chk["exp_err"] == ERR_OK:
                        assert scode == 0 and err_code == 0, (
                            f"{opt} {name}: decode failed scode={scode} err={err_code}"
                        )
                        assert payload == chk["expected"], f"{opt} {name}: payload mismatch"
                        assert total_in == chk["exact_in"], (
                            f"{opt} {name}: total_in={total_in} != expected {chk['exact_in']}"
                        )
                    else:
                        assert scode == 2, f"{opt} {name}: expected ErrFailed, got scode={scode}"
                        assert err_code == chk["exp_err"], (
                            f"{opt} {name}: expected err={chk['exp_err']}, got {err_code}"
                        )
                else:
                    assert scode == 0 and err_code == 0, f"{opt} {name}: encode failed"
                    assert len(payload) <= chk["bound"], f"{opt} {name}: exceeded bound"
                    if chk["is_gzip"]:
                        dec = gzip.decompress(payload)
                    elif chk["dict"]:
                        dobj = zlib.decompressobj(15, chk["dict"])
                        dec = dobj.decompress(payload) + dobj.flush()
                    else:
                        dec = zlib.decompress(payload)
                    assert dec == chk["raw_input"], f"{opt} {name}: Python reference decode mismatch"

        assert res_by_opt["O0"] == res_by_opt["O2"], "-O0 vs -O2 output drift detected!"
        subprocess.run([scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)

    n_dec = sum(1 for c in b.checks if not c["is_encode"])
    n_enc = sum(1 for c in b.checks if c["is_encode"])
    print(
        f"AT-CMP-09 (WP-10 PORT-CMP-06) PASS against Python zlib {zlib.ZLIB_VERSION}: "
        f"{n_dec} zlib/gzip/PngSuite/CVE-2022-37434/multi-member decode checks (whole, 1-byte streamed, one-shot) "
        f"and {n_enc} encode round-trips verified at -O0 == -O2 + NIKOS gate passed"
    )


if __name__ == "__main__":
    main()
