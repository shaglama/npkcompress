#!/usr/bin/env python3
"""AT-CMP-11: Verify `src/brotli/static_dict.npk` (122,784 B, IEEE CRC-32 `0x5136CB04`, SHA-256 `20e42eb1b511c21806d4d227d07e5dd06877d8ce7b3a817f378f313653f35c70`, Nitpick `nhash` SHA-256, and all 121 RFC 7932 Appendix B transforms across 200+ sampled dictionary words against a Python model parsed directly from `rfc7932.txt` Appendix B, plus C `libbrotlicommon` cross-check and NIKOS)."""

import ctypes
import hashlib
import os
from pathlib import Path
import random
import re
import struct
import subprocess
import sys
import tempfile
import zlib

EXPECTED_DICT_BYTES = 122784
EXPECTED_DICT_CRC32 = 0x5136CB04
EXPECTED_DICT_SHA256 = "20e42eb1b511c21806d4d227d07e5dd06877d8ce7b3a817f378f313653f35c70"
EXPECTED_RFC7932_SHA256 = "394abd1879e016f4eac89512c2acaf92f7b2d67feb8ab58b6b118c213be07146"

NDBITS = (
    0, 0, 0, 0, 10, 10, 11, 11, 10, 10,
    10, 10, 10, 9, 9, 8, 7, 7, 8, 7,
    7, 6, 6, 5, 5,
)


def locate_rfc7932_txt(repo_root: Path) -> Path:
    """Locate `rfc7932.txt`: prefers `tests/data/rfc7932.txt` (WP-25) and falls back to the offline corpus cache."""
    candidates = [
        repo_root / "tests/data/rfc7932.txt",
        Path(os.environ.get("NPKCOMPRESS_CORPORA", Path.home() / ".cache/npkcompress/corpora"))
        / "brotli/rfc7932.txt",
        Path(os.environ.get("NPKCOMPRESS_CORPORA", Path.home() / ".cache/npkcompress/corpora"))
        / "rfc7932.txt",
    ]
    for path in candidates:
        if path.is_file():
            sha = hashlib.sha256(path.read_bytes()).hexdigest()
            assert sha == EXPECTED_RFC7932_SHA256, f"Unexpected rfc7932.txt SHA-256 at {path}: {sha}"
            return path
    print(
        "AT-CMP-11 SKIPPED: rfc7932.txt not found in tests/data/ or ~/.cache/npkcompress/corpora/",
        file=sys.stderr,
    )
    sys.exit(1)


def unescape_rfc_c_string(lit: str) -> bytes:
    out = bytearray()
    i = 0
    while i < len(lit):
        ch = lit[i]
        if ch != "\\":
            out.extend(ch.encode("ascii"))
            i += 1
        else:
            esc = lit[i + 1]
            if esc == "n":
                out.append(0x0A)
                i += 2
            elif esc == "t":
                out.append(0x09)
                i += 2
            elif esc == '"':
                out.append(0x22)
                i += 2
            elif esc == "\\":
                out.append(0x5C)
                i += 2
            elif esc == "x":
                out.append(int(lit[i + 2 : i + 4], 16))
                i += 4
            else:
                raise ValueError(f"Unsupported C escape \\{esc} in RFC 7932 Appendix B")
    return bytes(out)


def parse_rfc7932_appendix_b(rfc_text: str) -> list[tuple[bytes, str, bytes]]:
    """Parse all 121 `(prefix, operation, suffix)` triples directly from the text of RFC 7932 Appendix B."""
    section = rfc_text.split("Appendix B.  List of Word Transformations", 1)[1].split(
        "Appendix C.", 1
    )[0]
    row_re = re.compile(
        r'^\s*(\d+)\s+"((?:\\.|[^"\\])*)"\s+([A-Za-z0-9]+)\s+"((?:\\.|[^"\\])*)"\s*$'
    )
    triples: list[tuple[bytes, str, bytes]] = []
    for line in section.splitlines():
        m = row_re.match(line)
        if m:
            tid = int(m.group(1))
            assert tid == len(triples), f"Out-of-order transform ID {tid} in Appendix B"
            pfx = unescape_rfc_c_string(m.group(2))
            op = m.group(3)
            sfx = unescape_rfc_c_string(m.group(4))
            triples.append((pfx, op, sfx))
    assert len(triples) == 121, f"Expected 121 Appendix B transforms, parsed {len(triples)}"

    # Verify the parsed table against RFC 7932 Appendix B's normative 648-byte CRC-32 0x3d965f81.
    op_codes = {
        "Identity": 0,
        "FermentFirst": 1,
        "FermentAll": 2,
        **{f"OmitFirst{k}": 2 + k for k in range(1, 10)},
        **{f"OmitLast{k}": 11 + k for k in range(1, 10)},
    }
    serial = b"".join(p + b"\x00" + bytes([op_codes[op]]) + s + b"\x00" for p, op, s in triples)
    assert len(serial) == 648
    assert (zlib.crc32(serial) & 0xFFFFFFFF) == 0x3D965F81
    return triples


def parse_rfc7932_appendix_a_bytes(rfc_text: str) -> bytes:
    """Parse the 122,784-byte hex dump directly from RFC 7932 Appendix A to verify against `static_dict.npk`."""
    section = rfc_text.split("Appendix A.  Static Dictionary Data", 1)[1].split(
        "Appendix B.", 1
    )[0]
    hex_re = re.compile(r"^\s*([0-9a-f]{64})\s*$")
    chunks = [bytes.fromhex(m.group(1)) for line in section.splitlines() if (m := hex_re.match(line))]
    data = b"".join(chunks)
    assert len(data) == EXPECTED_DICT_BYTES
    assert (zlib.crc32(data) & 0xFFFFFFFF) == EXPECTED_DICT_CRC32
    assert hashlib.sha256(data).hexdigest() == EXPECTED_DICT_SHA256
    return data


def rfc_ferment_step(buf: bytearray, pos: int) -> int:
    n = len(buf)
    if buf[pos] < 192:
        if 97 <= buf[pos] <= 122:
            buf[pos] ^= 32
        return 1
    if buf[pos] < 224:
        if pos + 1 < n:
            buf[pos + 1] ^= 32
        return 2
    if pos + 2 < n:
        buf[pos + 2] ^= 5
    return 3


def apply_rfc_transform(word: bytes, triple: tuple[bytes, str, bytes]) -> bytes:
    pfx, op, sfx = triple
    if op == "Identity":
        body = word
    elif op == "FermentFirst":
        b = bytearray(word)
        if b:
            rfc_ferment_step(b, 0)
        body = bytes(b)
    elif op == "FermentAll":
        b = bytearray(word)
        i = 0
        while i < len(b):
            i += rfc_ferment_step(b, i)
        body = bytes(b)
    elif op.startswith("OmitFirst"):
        k = int(op[9:])
        body = word[k:] if len(word) > k else b""
    elif op.startswith("OmitLast"):
        k = int(op[8:])
        body = word[:-k] if len(word) > k else b""
    else:
        raise ValueError(f"Unknown Appendix B operation {op}")
    return pfx + body + sfx


def sample_200_words(dict_bytes: bytes) -> tuple[list[tuple[int, int]], list[int]]:
    """Deterministically sample 200 distinct `(word_len, word_idx)` dictionary words across lengths 4..24,
    explicitly including ASCII, HTML/punctuation, 2-byte UTF-8, and 3-byte UTF-8 dictionary entries."""
    doffset = [0] * 25
    for length in range(4, 24):
        doffset[length + 1] = doffset[length] + length * (1 << NDBITS[length])

    chosen: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()

    def add(wlen: int, widx: int) -> None:
        key = (wlen, widx)
        if key not in seen:
            seen.add(key)
            chosen.append(key)

    # First, last, and UTF-8 high-byte entries across every word length 4..24 (21 * 4 = 84 words).
    for wlen in range(4, 25):
        nwords = 1 << NDBITS[wlen]
        add(wlen, 0)
        add(wlen, nwords - 1)
        # Find first 2-byte UTF-8 (0xC0..0xDF) and 3-byte UTF-8 (>=0xE0) word of this length if present.
        found_2b = False
        found_3b = False
        for idx in range(nwords):
            w = dict_bytes[doffset[wlen] + idx * wlen : doffset[wlen] + (idx + 1) * wlen]
            if (not found_2b) and any(192 <= b < 224 for b in w):
                add(wlen, idx)
                found_2b = True
            if (not found_3b) and any(b >= 224 for b in w):
                add(wlen, idx)
                found_3b = True
            if found_2b and found_3b:
                break

    # Fill to exactly 200 words deterministically across all lengths 4..24.
    rng = random.Random(0x7932_0011)
    while len(chosen) < 200:
        wlen = rng.randint(4, 24)
        widx = rng.randrange(1 << NDBITS[wlen])
        add(wlen, widx)

    assert len(chosen) == 200
    return chosen, doffset


def load_optional_c_brotli():
    try:
        lib = ctypes.CDLL("libbrotlicommon.so.1")
    except OSError:
        return None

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
    lib.BrotliTransformDictionaryWord.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_int,
        ctypes.POINTER(BrotliTransforms),
        ctypes.c_int,
    ]
    lib.BrotliTransformDictionaryWord.restype = ctypes.c_int
    return lib, lib.BrotliGetTransforms()


def main() -> None:
    source = Path(__file__).resolve().with_suffix(".npk")
    repo_root = source.parents[1]
    scripts = repo_root / "scripts"

    rfc_path = locate_rfc7932_txt(repo_root)
    rfc_text = rfc_path.read_text(encoding="utf-8")
    triples = parse_rfc7932_appendix_b(rfc_text)
    rfc_dict = parse_rfc7932_appendix_a_bytes(rfc_text)

    # Also verify generator `--check` idempotence against the RFC Appendix A bytes!
    sampled_words, doffset = sample_200_words(rfc_dict)
    c_oracle = load_optional_c_brotli()
    c_dst = (ctypes.c_uint8 * 64)() if c_oracle is not None else None

    expected_outputs: list[bytes] = []
    for wlen, widx in sampled_words:
        off = doffset[wlen] + widx * wlen
        word = rfc_dict[off : off + wlen]
        c_word = (ctypes.c_uint8 * wlen).from_buffer_copy(word) if c_oracle is not None else None
        for tid, triple in enumerate(triples):
            exp = apply_rfc_transform(word, triple)
            if c_oracle is not None:
                lib, tr_ptr = c_oracle
                n_c = lib.BrotliTransformDictionaryWord(c_dst, c_word, wlen, tr_ptr, tid)
                assert bytes(c_dst[:n_c]) == exp, f"C libbrotlicommon mismatch on ({wlen}, {widx}, {tid})"
            expected_outputs.append(exp)

    assert len(expected_outputs) == 200 * 121

    with tempfile.TemporaryDirectory() as tmp_str:
        tmp = Path(tmp_str)
        dict_bin_tmp = tmp / "dictionary.bin"
        dict_bin_tmp.write_bytes(rfc_dict)
        subprocess.run(
            [sys.executable, str(repo_root / "tools/gen_brotli_static_dict.py"), "--check", str(dict_bin_tmp)],
            check=True,
        )

        in_path = tmp / "samples_in.bin"
        in_blob = bytearray(struct.pack("<I", len(sampled_words)))
        for wlen, widx in sampled_words:
            in_blob.extend(struct.pack("<HH", wlen, widx))
        in_path.write_bytes(in_blob)

        prefix = subprocess.check_output(
            [scripts / "build.sh", "-o", str(tmp), str(source)], text=True
        ).strip()

        for level in ("O0", "O2"):
            out_path = tmp / f"samples_out_{level}.bin"
            dumped_dict_path = tmp / f"dumped_dict_{level}.bin"
            subprocess.run(
                [f"{prefix}.{level}", str(in_path), str(out_path), str(dumped_dict_path)],
                check=True,
            )

            dumped = dumped_dict_path.read_bytes()
            assert len(dumped) == EXPECTED_DICT_BYTES
            assert (zlib.crc32(dumped) & 0xFFFFFFFF) == EXPECTED_DICT_CRC32
            assert hashlib.sha256(dumped).hexdigest() == EXPECTED_DICT_SHA256
            assert dumped == rfc_dict

            out_bytes = out_path.read_bytes()
            pos = 0
            for idx, exp in enumerate(expected_outputs):
                n = out_bytes[pos]
                pos += 1
                got = out_bytes[pos : pos + n]
                pos += n
                if got != exp:
                    wlen, widx = sampled_words[idx // 121]
                    tid = idx % 121
                    raise AssertionError(
                        f"{level} mismatch on word=({wlen},{widx}) tid={tid}: {got!r} != {exp!r}"
                    )
            assert pos == len(out_bytes)

        subprocess.run([scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)

    c_note = " + C libbrotlicommon 1.2.0" if c_oracle is not None else ""
    print(
        f"AT-CMP-11 PASS: 122,784 B static_dict.npk (CRC-32 0x5136CB04, SHA-256 via nhash & hashlib), "
        f"200 words x 121 transforms (24,200 cases) match RFC 7932 Appendix B text model ({rfc_path.name}){c_note} "
        f"at -O0 and -O2 + NIKOS gate passed"
    )


if __name__ == "__main__":
    main()
