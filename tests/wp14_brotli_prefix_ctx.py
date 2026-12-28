#!/usr/bin/env python3
"""AT-CMP-12: Verify RFC 7932 Simple/Complex prefix codes (accumulated 16/17 repeats), Kraft-32768 & ENOUGH bounds, RLE0+IMTF context maps, 4-mode context LUTs, 704 IAC LUT, C libbrotlicommon/libbrotlidec cross-oracle parity, -O0 == -O2 parity, and NIKOS safety."""

import ctypes
from functools import lru_cache
from pathlib import Path
import random
import struct
import subprocess
import tempfile

ERR_OK = 0
ERR_OVERSUBSCRIBED = 1
ERR_INCOMPLETE = 2
ERR_OVERRUN = 3
ERR_INVALID_HEADER = 4
ERR_INVALID_CTX_MAP = 5
ERR_TRUNCATED = 6

CODELEN_ORDER = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15]

# RFC 7932 §3.5 fixed VLC for code-length code lengths 0..5 (LSB-first integer, bit width)
CODELEN_VLC_ENC = {
    0: (0b00, 2),
    1: (0b0111, 4),
    2: (0b011, 3),
    3: (0b10, 2),
    4: (0b01, 2),
    5: (0b1111, 4),
}


class BitPacker:
    """LSB-first integer & MSB-first prefix-code packer matching RFC 7932 §1.5.1."""

    def __init__(self) -> None:
        self.bits = 0
        self.nbits = 0

    def put_int(self, val: int, width: int) -> None:
        if width > 0:
            self.bits |= (val & ((1 << width) - 1)) << self.nbits
            self.nbits += width

    def put_prefix(self, msb_code: int, width: int) -> None:
        for i in range(width - 1, -1, -1):
            self.put_int((msb_code >> i) & 1, 1)

    def put_varlen_uint8(self, count_1_to_256: int) -> None:
        """RFC 7932 §9.2 1..11-bit encoding for NBLTYPES / NTREES (1..256)."""
        assert 1 <= count_1_to_256 <= 256
        if count_1_to_256 == 1:
            self.put_int(0, 1)
            return
        v = count_1_to_256 - 1
        nbits = v.bit_length() - 1  # 0..7 for v in 1..255
        self.put_int(1, 1)
        self.put_int(nbits, 3)
        self.put_int(v - (1 << nbits), nbits)

    def to_bytes(self, trailing: bytes = b"") -> bytes:
        nbytes = (self.nbits + 7) // 8
        return self.bits.to_bytes(nbytes, "little") + trailing


def alphabet_bits(alpha: int) -> int:
    if alpha <= 1:
        return 0
    k = 1
    while (1 << k) < alpha:
        k += 1
    return k


def canonical_codes(lens: list[int]) -> dict[int, tuple[int, int]]:
    """RFC 7932 §3.2 canonical MSB codes: sym -> (msb_code, bit_len)."""
    max_b = max(lens, default=0)
    if max_b == 0:
        return {}
    bl_count = [0] * (max_b + 1)
    for l in lens:
        if l > 0:
            bl_count[l] += 1
    next_code = [0] * (max_b + 1)
    code = 0
    for b in range(1, max_b + 1):
        code = (code + bl_count[b - 1]) << 1
        next_code[b] = code
    out: dict[int, tuple[int, int]] = {}
    for sym, l in enumerate(lens):
        if l > 0:
            out[sym] = (next_code[l], l)
            next_code[l] += 1
    return out


@lru_cache(maxsize=None)
def _enough_dp(syms: int, left: int, code_len: int, root: int, max_bits: int) -> int:
    if left > syms:
        return -1
    if code_len == max_bits:
        return 0
    best = 0
    lo_use = max(0, 2 * left - syms)
    hi_use = left - 1
    # Note: As `rem = left - use` increases (`use` decreases), both `added` and `rem * 2` grow,
    # and in Adler's canonical `enough.c`, `use = lo_use` (maximizing `rem`, minimizing leaves at shallow depth!)
    # or `use` making `rem` a multiple + 1 of `span` achieves the maximum! Check those key `use` candidates
    # when `(hi_use - lo_use) > 16`, or all `use` when small — wait: let's check why `enough.c` itself runs in 1 ms!
    # In `enough.c` (Mark Adler): at `code_len < root`, `added == 0` AND `dp(s1, l1)` vs `dp(s2, l2)`:
    # Wait: for `code_len < root`, `left <= 1 << code_len <= 128`, so `hi_use - lo_use <= 128`!
    # For `code_len >= root`, `span = 1 << (code_len - root)` (`1..128`): within each bucket of `ceil(rem / span)`,
    # `added` is CONSTANT, and smaller `rem` (larger `use`? Wait: `syms - use = syms - left + rem`)!
    for use in range(lo_use, hi_use + 1):
        rem = left - use
        if code_len < root:
            added = 0
        elif code_len == root:
            added = rem * 2
        else:
            span = 1 << (code_len - root)
            added = ((rem + span - 1) // span) * span
        sub = _enough_dp(syms - use, rem * 2, code_len + 1, root, max_bits)
        if sub >= 0 and added + sub > best:
            best = added + sub
    return best


def enough_max_and_lens(max_syms: int, root: int, max_bits: int) -> tuple[int, bytes]:
    """Mark Adler's canonical 2-level table maximum and a concrete code-length vector reaching it."""
    extra = _enough_dp(max_syms, 2, 1, root, max_bits)
    assert extra >= 0
    counts: list[int] = []
    syms, left, code_len, rem_target = max_syms, 2, 1, extra
    while True:
        if code_len == max_bits or (left <= syms and rem_target == 0):
            counts.append(left)
            break
        lo_use = max(0, 2 * left - syms)
        hi_use = min(left - 1, syms)
        picked = -1
        picked_added = 0
        for use in range(lo_use, hi_use + 1):
            rem = left - use
            if code_len < root:
                added = 0
            elif code_len == root:
                added = rem * 2
            else:
                span = 1 << (code_len - root)
                added = ((rem + span - 1) // span) * span
            if _enough_dp(syms - use, rem * 2, code_len + 1, root, max_bits) == rem_target - added:
                picked = use
                picked_added = added
                break
        assert picked >= 0
        counts.append(picked)
        syms -= picked
        left = (left - picked) * 2
        rem_target -= picked_added
        code_len += 1

    lens = bytearray(max_syms)
    pos = 0
    for idx, cnt in enumerate(counts):
        l = idx + 1
        for _ in range(cnt):
            lens[pos] = l
            pos += 1
    return (1 << root) + extra, bytes(lens)


def random_complete_lens(rng: random.Random, alpha: int, max_bits: int = 15) -> list[int]:
    """Generate a random Kraft-complete length array of size `alpha` with 2..min(alpha, 128) active symbols."""
    target = min(alpha, rng.randint(2, min(alpha, 96)))
    depths = [1, 1]
    while len(depths) < target:
        candidates = [i for i, d in enumerate(depths) if d < max_bits]
        if not candidates:
            break
        pick_i = rng.choice(candidates)
        d = depths[pick_i]
        depths[pick_i] = d + 1
        depths.append(d + 1)
    chosen = rng.sample(range(alpha), len(depths))
    lens = [0] * alpha
    for sym, d in zip(chosen, depths):
        lens[sym] = d
    assert sum(32768 >> l for l in lens if l > 0) == 32768
    return lens


def encode_simple_tree(
    bp: BitPacker, alpha: int, syms: list[int], tree_select: int = 0
) -> dict[int, tuple[int, int]]:
    abits = alphabet_bits(alpha)
    nsym = len(syms)
    assert 1 <= nsym <= 4
    bp.put_int(1, 2)  # HSKIP = 1 -> Simple
    bp.put_int(nsym - 1, 2)
    for s in syms:
        bp.put_int(s, abits)
    if nsym == 1:
        return {syms[0]: (0, 0)}
    lens = [0] * alpha
    if nsym == 2:
        lens[syms[0]] = 1
        lens[syms[1]] = 1
    elif nsym == 3:
        lens[syms[0]] = 1
        lens[syms[1]] = 2
        lens[syms[2]] = 2
    else:
        bp.put_int(tree_select, 1)
        if tree_select == 0:
            for s in syms:
                lens[s] = 2
        else:
            lens[syms[0]] = 1
            lens[syms[1]] = 2
            lens[syms[2]] = 3
            lens[syms[3]] = 3
    return canonical_codes(lens)


def make_dyadic_codelen_tree(used_cl_syms: list[int]) -> list[int]:
    """Assign valid lengths in 1..5 summing to 32 across `used_cl_syms` (or length 3 if single symbol)."""
    cl_lens = [0] * 18
    u = sorted(set(used_cl_syms))
    assert 1 <= len(u) <= 18
    if len(u) == 1:
        cl_lens[u[0]] = 3  # single non-zero code-length symbol (0-bit code in §3.5!)
        return cl_lens
    depths = [1, 1]
    while len(depths) < len(u):
        # split smallest depth (< 5) so max depth never exceeds 5 (2^5 = 32 >= 18)!
        depths.sort()
        d = depths.pop(0)
        assert d < 5
        depths.extend([d + 1, d + 1])
    for s, d in zip(u, depths):
        cl_lens[s] = d
    assert sum(32 >> l for l in cl_lens if l > 0) == 32
    return cl_lens


def encode_complex_tree_from_ops(
    bp: BitPacker,
    alpha: int,
    cl_lens: list[int],
    ops: list[tuple[int, int]],
    hskip: int = 0,
) -> list[int]:
    """Encode an explicit RFC 7932 §3.5 Complex tree from `(cl_sym, extra)` operations and return expanded `lens`."""
    assert hskip in (0, 2, 3)
    for idx in range(hskip):
        assert cl_lens[CODELEN_ORDER[idx]] == 0
    bp.put_int(hskip, 2)

    nonzero = sum(1 for l in cl_lens if l > 0)
    space = 32
    for idx in range(hskip, 18):
        sym = CODELEN_ORDER[idx]
        l = cl_lens[sym]
        vlc_bits, vlc_w = CODELEN_VLC_ENC[l]
        bp.put_int(vlc_bits, vlc_w)
        if l > 0:
            space -= 32 >> l
            if nonzero >= 2 and space == 0:
                break

    cl_codes = {cl_lens.index(next(l for l in cl_lens if l > 0)): (0, 0)} if nonzero == 1 else canonical_codes(cl_lens)

    # Expand ops using RFC 7932 §3.5 rules to verify our expected `lens` array independently!
    lens = [0] * alpha
    pos = 0
    prev_len = 8
    last_rep_sym = 0
    rep_cnt = 0
    kraft = 32768
    for csym, extra in ops:
        c_msb, c_w = cl_codes[csym]
        bp.put_prefix(c_msb, c_w)
        if csym <= 15:
            last_rep_sym = 0
            rep_cnt = 0
            lens[pos] = csym
            pos += 1
            if csym > 0:
                prev_len = csym
                kraft -= 32768 >> csym
        elif csym == 16:
            bp.put_int(extra, 2)
            old = rep_cnt if last_rep_sym == 16 else 0
            new_r = (3 + extra) if old == 0 else (((old - 2) << 2) + (3 + extra))
            delta = new_r - old
            for _ in range(delta):
                lens[pos] = prev_len
                pos += 1
            kraft -= delta * (32768 >> prev_len)
            last_rep_sym = 16
            rep_cnt = new_r
        elif csym == 17:
            bp.put_int(extra, 3)
            old = rep_cnt if last_rep_sym == 17 else 0
            new_r = (3 + extra) if old == 0 else (((old - 2) << 3) + (3 + extra))
            delta = new_r - old
            pos += delta
            last_rep_sym = 17
            rep_cnt = new_r
        else:
            raise ValueError(csym)
    assert kraft == 0
    return lens


def encode_lens_as_complex_ops(lens: list[int]) -> list[tuple[int, int]]:
    """Compress any Kraft-32768 `lens` vector into RFC 7932 §3.5 ops exercising RLE 16 & 17."""
    # Trim trailing zeros per §3.5 ("Any trailing 0 or 17 must be omitted")
    last_nz = max(i for i, l in enumerate(lens) if l > 0)
    trimmed = lens[: last_nz + 1]
    ops: list[tuple[int, int]] = []
    i = 0
    prev_nz = 8
    while i < len(trimmed):
        val = trimmed[i]
        run = 1
        while i + run < len(trimmed) and trimmed[i + run] == val:
            run += 1
        if val == 0:
            if run >= 3:
                # Decompose `run` into chained 17s in base-8!
                # Wait: even simpler, emit chunks or exact chained 17s!
                rem = run
                while rem >= 3:
                    # Emit a single 17 (3..10) followed by next run, or chain when exact!
                    # Note two consecutive 17s accumulate! To avoid unintended accumulation when splitting,
                    # compute exact chained base-8 digits for `rem`!
                    digits: list[int] = []
                    x = rem
                    while x > 10:
                        # x = 8*(prev - 2) + d, d in 3..10 -> (x - 3) % 8 + 3 gives d!
                        d = ((x - 3) % 8) + 3
                        digits.append(d - 3)
                        x = (x - d) // 8 + 2
                    digits.append(x - 3)
                    digits.reverse()
                    # Verify forward expansion equals `rem`!
                    acc = 0
                    for idx_d, e in enumerate(digits):
                        acc = (3 + e) if idx_d == 0 else (((acc - 2) << 3) + (3 + e))
                    assert acc == rem
                    for e in digits:
                        ops.append((17, e))
                    rem = 0
                for _ in range(rem):
                    ops.append((0, 0))
            else:
                for _ in range(run):
                    ops.append((0, 0))
            i += run
        else:
            rem = run
            if val != prev_nz:
                ops.append((val, 0))
                prev_nz = val
                rem -= 1
            if rem >= 3:
                digits16: list[int] = []
                x = rem
                while x > 6:
                    d = ((x - 3) % 4) + 3
                    digits16.append(d - 3)
                    x = (x - d) // 4 + 2
                digits16.append(x - 3)
                digits16.reverse()
                acc = 0
                for idx_d, e in enumerate(digits16):
                    acc = (3 + e) if idx_d == 0 else (((acc - 2) << 2) + (3 + e))
                assert acc == rem
                for e in digits16:
                    ops.append((16, e))
            else:
                for _ in range(rem):
                    ops.append((val, 0))
            i += run
    return ops


def forward_mtf_encode(cmap: list[int]) -> list[int]:
    """Forward Move-To-Front transform (exact inverse of RFC 7932 §7.3 InverseMoveToFrontTransform)."""
    mtf = list(range(256))
    out: list[int] = []
    for v in cmap:
        idx = mtf.index(v)
        out.append(idx)
        mtf.pop(idx)
        mtf.insert(0, v)
    return out


def inverse_mtf_ref(v: list[int]) -> list[int]:
    mtf = list(range(256))
    out = list(v)
    for i, index in enumerate(out):
        val = mtf[index]
        out[i] = val
        for j in range(index, 0, -1):
            mtf[j] = mtf[j - 1]
        mtf[0] = val
    return out


def encode_context_map_bits(
    bp: BitPacker,
    ntrees: int,
    cmap_target: list[int],
    rlemax: int,
    use_imtf: bool,
    use_complex_tree: bool,
) -> None:
    """Encode `cmap_target` using RFC 7932 §7.3 RLE0 + Simple/Complex prefix tree + IMTF."""
    pre = forward_mtf_encode(cmap_target) if use_imtf else list(cmap_target)
    assert all(0 <= x < ntrees for x in pre)

    if rlemax == 0:
        bp.put_int(0, 1)
    else:
        assert 1 <= rlemax <= 16
        bp.put_int(1, 1)
        bp.put_int(rlemax - 1, 4)

    # Tokenize `pre` with RLE0 codes 1..rlemax
    tokens: list[tuple[int, int, int]] = []  # (sym, extra_val, extra_bits)
    i = 0
    while i < len(pre):
        if pre[i] != 0 or rlemax == 0:
            sym = 0 if pre[i] == 0 else (pre[i] + rlemax)
            tokens.append((sym, 0, 0))
            i += 1
        else:
            zrun = 1
            while i + zrun < len(pre) and pre[i + zrun] == 0:
                zrun += 1
            rem = zrun
            while rem >= 2:
                k = min(rlemax, rem.bit_length() - 1)
                take = min(rem, (1 << (k + 1)) - 1)
                extra = take - (1 << k)
                tokens.append((k, extra, k))
                rem -= take
            if rem == 1:
                tokens.append((0, 0, 0))
            i += zrun

    alpha = ntrees + rlemax
    used_syms = sorted({t[0] for t in tokens})
    if not use_complex_tree and len(used_syms) <= 4:
        codes = encode_simple_tree(bp, alpha, used_syms, tree_select=1 if len(used_syms) == 4 else 0)
    else:
        # Build dyadic/complete lengths over used_syms (padding to >= 2 symbols if only 1 used)
        active = list(used_syms)
        if len(active) == 1:
            other = 1 if active[0] == 0 else 0
            active.append(other)
        depths = [1, 1]
        while len(depths) < len(active):
            depths.sort()
            d = depths.pop(0)
            assert d < 15
            depths.extend([d + 1, d + 1])
        cm_lens = [0] * alpha
        for s, d in zip(active, depths):
            cm_lens[s] = d
        ops = encode_lens_as_complex_ops(cm_lens)
        cl_lens = make_dyadic_codelen_tree([op[0] for op in ops])
        encode_complex_tree_from_ops(bp, alpha, cl_lens, ops, hskip=0)
        codes = canonical_codes(cm_lens)

    for sym, extra_val, extra_bits in tokens:
        msb, w = codes[sym]
        bp.put_prefix(msb, w)
        if extra_bits > 0:
            bp.put_int(extra_val, extra_bits)

    bp.put_int(1 if use_imtf else 0, 1)


def verify_tables_against_rfc_and_c(tables_blob: bytes, common_dll: ctypes.CDLL) -> None:
    expected_len = 262144 + 704 * 20 + 26 * 8 + 8
    assert len(tables_blob) == expected_len, (len(tables_blob), expected_len)

    # 1. Cross-check all 262,144 literal context IDs against libbrotlicommon._kBrotliContextLookupTable!
    c_ctx = bytes((ctypes.c_uint8 * 2048).in_dll(common_dll, "_kBrotliContextLookupTable"))
    exp_ctx = bytearray(262144)
    idx = 0
    for mode in range(4):
        base = mode * 512
        t0 = c_ctx[base : base + 256]
        t1 = c_ctx[base + 256 : base + 512]
        for p1 in range(256):
            a = t0[p1]
            for p2 in range(256):
                exp_ctx[idx] = a | t1[p2]
                idx += 1
    assert tables_blob[:262144] == bytes(exp_ctx), "Literal context ID mismatch vs libbrotlicommon!"

    # 2. Cross-check all 704 IAC entries against RFC 7932 §5!
    ins_extra = [0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24]
    ins_base = [0]
    for b in ins_extra[:-1]:
        ins_base.append(ins_base[-1] + (1 << b))
    copy_extra = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24]
    copy_base = [2]
    for b in copy_extra[:-1]:
        copy_base.append(copy_base[-1] + (1 << b))
    range_ins_hi = [0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16]
    range_copy_hi = [0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16]

    off = 262144
    for cmd in range(704):
        ib, cb, ie, ce, dz = struct.unpack_from("<5I", tables_blob, off)
        off += 20
        cell = cmd >> 6
        icode = range_ins_hi[cell] + ((cmd >> 3) & 7)
        ccode = range_copy_hi[cell] + (cmd & 7)
        assert (ib, cb, ie, ce, dz) == (
            ins_base[icode],
            copy_base[ccode],
            ins_extra[icode],
            copy_extra[ccode],
            1 if cmd < 128 else 0,
        ), f"IAC mismatch at cmd {cmd}"

    # 3. Cross-check all 26 block-count entries against libbrotlicommon._kBrotliPrefixCodeRanges!
    class Range16(ctypes.Structure):
        _fields_ = [("offset", ctypes.c_uint16), ("nbits", ctypes.c_uint16)]

    c_ranges = (Range16 * 26).in_dll(common_dll, "_kBrotliPrefixCodeRanges")
    for bc in range(26):
        bb_val, be_val = struct.unpack_from("<2I", tables_blob, off)
        off += 8
        assert (bb_val, be_val) == (c_ranges[bc].offset, c_ranges[bc].nbits), f"Block-count {bc} mismatch"

    # 4. Distance context IDs for copy_len 0..7
    dist_ctx = list(tables_blob[off : off + 8])
    assert dist_ctx == [0, 0, 0, 1, 2, 3, 3, 3], dist_ctx


def verify_literal_tree_with_libbrotlidec(
    dec_dll: ctypes.CDLL,
    encode_tree_fn,
    codes: dict[int, tuple[int, int]],
    msg: bytes,
) -> None:
    """Wrap a literal prefix tree inside a real RFC 7932 meta-block and verify libbrotlidec decodes `msg`."""
    assert 1 <= len(msg) <= 255
    bp = BitPacker()
    bp.put_int(0, 1)  # WBITS = 16
    bp.put_int(1, 1)  # ISLAST = 1
    bp.put_int(0, 1)  # ISLASTEMPTY = 0
    bp.put_int(0, 2)  # MNIBBLES = 4
    bp.put_int(len(msg) - 1, 16)  # MLEN - 1
    bp.put_int(0, 1)  # NBLTYPESL = 1
    bp.put_int(0, 1)  # NBLTYPESI = 1
    bp.put_int(0, 1)  # NBLTYPESD = 1
    bp.put_int(0, 2)  # NPOSTFIX = 0
    bp.put_int(0, 4)  # NDIRECT = 0
    bp.put_int(0, 2)  # LSB6
    bp.put_int(0, 1)  # NTREESL = 1
    bp.put_int(0, 1)  # NTREESD = 1

    # Literal prefix tree under test:
    encode_tree_fn(bp)

    # IAC tree: Simple NSYM=1 choosing a code whose insert range covers len(msg)!
    ins_extra = [0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24]
    ins_base = [0]
    for b in ins_extra[:-1]:
        ins_base.append(ins_base[-1] + (1 << b))
    icode = max(i for i, b in enumerate(ins_base) if b <= len(msg))
    iextra_val = len(msg) - ins_base[icode]
    # Use copy_code = 0 (copy len 2, 0 extra bits):
    # icode 0..7 -> cell 0 (base 0); icode 8..15 -> cell 4 (base 256); icode 16..23 -> cell 7 (base 448)
    cell_base = 0 if icode < 8 else (256 if icode < 16 else 448)
    cmd_code = cell_base + ((icode & 7) << 3)
    encode_simple_tree(bp, 704, [cmd_code])

    # Distance tree: Simple NSYM=1 sym 0
    encode_simple_tree(bp, 64, [0])

    # Command: 0 bits for IAC symbol, then ins_extra[icode] extra bits, then len(msg) literals!
    bp.put_int(iextra_val, ins_extra[icode])
    for b in msg:
        msb, w = codes[b]
        bp.put_prefix(msb, w)

    raw_br = bp.to_bytes()
    out = ctypes.create_string_buffer(len(msg) + 16)
    olen = ctypes.c_size_t(len(msg) + 16)
    rc = dec_dll.BrotliDecoderDecompress(len(raw_br), raw_br, ctypes.byref(olen), out)
    assert rc == 1 and out.raw[: olen.value] == msg, f"libbrotlidec failed rc={rc}"


def verify_ctxmap_with_libbrotlidec(
    dec_dll: ctypes.CDLL,
    ntrees: int,
    cmap: list[int],
    rlemax: int,
    use_imtf: bool,
    use_complex_tree: bool,
) -> None:
    """Embed a 64-entry literal context map in a real Brotli stream and verify libbrotlidec agrees on every context!"""
    assert len(cmap) == 64 and 2 <= ntrees <= 64
    bp = BitPacker()
    msg_len = 64
    bp.put_int(0, 1)  # WBITS = 16
    bp.put_int(1, 1)  # ISLAST = 1
    bp.put_int(0, 1)  # ISLASTEMPTY = 0
    bp.put_int(0, 2)  # MNIBBLES = 4
    bp.put_int(msg_len - 1, 16)
    bp.put_int(0, 1)  # NBLTYPESL = 1 (so map_size = 64!)
    bp.put_int(0, 1)  # NBLTYPESI = 1
    bp.put_int(0, 1)  # NBLTYPESD = 1
    bp.put_int(0, 2)  # NPOSTFIX = 0
    bp.put_int(0, 4)  # NDIRECT = 0
    bp.put_int(0, 2)  # Context mode 0 = LSB6 (context_id = prev_byte & 0x3F!)
    bp.put_varlen_uint8(ntrees)  # NTREESL >= 2
    encode_context_map_bits(bp, ntrees, cmap, rlemax, use_imtf, use_complex_tree)
    bp.put_int(0, 1)  # NTREESD = 1

    # Give each literal tree `t in 0..ntrees-1` a distinct 0-bit constant byte `(t * 3 + 17) & 0xFF`
    # so the decoded byte at each step directly reveals which tree `cmap[p1 & 0x3F]` selected!
    tree_byte = [((t * 3 + 17) & 0xFF) for t in range(ntrees)]
    for bval in tree_byte:
        encode_simple_tree(bp, 256, [bval])

    # IAC: insert 64 -> icode = 13 (base 50, 4 extra bits -> 50 + 14 = 64), cell 4 (base 256)
    cmd_code = 256 + ((13 - 8) << 3)
    encode_simple_tree(bp, 704, [cmd_code])
    encode_simple_tree(bp, 64, [0])
    bp.put_int(64 - 50, 4)  # 64 literals, each 0 bits!

    expected = bytearray()
    p1 = 0
    for _ in range(msg_len):
        cid = p1 & 0x3F
        b = tree_byte[cmap[cid]]
        expected.append(b)
        p1 = b

    raw_br = bp.to_bytes()
    out = ctypes.create_string_buffer(msg_len + 16)
    olen = ctypes.c_size_t(msg_len + 16)
    rc = dec_dll.BrotliDecoderDecompress(len(raw_br), raw_br, ctypes.byref(olen), out)
    assert rc == 1 and out.raw[: olen.value] == bytes(expected), f"libbrotlidec ctxmap rc={rc}"


def main() -> None:
    repo = Path(__file__).resolve().parents[1]
    source = Path(__file__).resolve().with_suffix(".npk")
    scripts = repo / "scripts"

    common_dll = ctypes.CDLL("/usr/lib/x86_64-linux-gnu/libbrotlicommon.so.1")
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

    rng = random.Random(0x7932_0014)
    cases: list[tuple[int, int, int, bytes, dict]] = []

    def add_prefix_case(
        name: str,
        alpha: int,
        payload: bytes,
        exp_err: int,
        exp_syms: list[int] | None = None,
        exp_consumed: int | None = None,
    ) -> None:
        nsyms = len(exp_syms) if exp_syms is not None else 0
        cases.append(
            (
                0,
                alpha,
                nsyms,
                payload,
                {
                    "name": name,
                    "err": exp_err,
                    "syms": exp_syms or [],
                    "consumed": exp_consumed,
                },
            )
        )

    def add_ctxmap_case(
        name: str,
        ntrees: int,
        map_size: int,
        payload: bytes,
        exp_err: int,
        exp_cmap: list[int] | None = None,
        exp_consumed: int | None = None,
    ) -> None:
        cases.append(
            (
                1,
                ntrees,
                map_size,
                payload,
                {
                    "name": name,
                    "err": exp_err,
                    "cmap": exp_cmap or [],
                    "consumed": exp_consumed,
                },
            )
        )

    def add_direct_table_case(
        name: str,
        alpha: int,
        lens_bytes: bytes,
        exp_err: int,
        exp_entries: int | None = None,
        max_entries: int | None = None,
    ) -> None:
        cases.append(
            (
                2,
                alpha,
                0,
                lens_bytes,
                {
                    "name": name,
                    "err": exp_err,
                    "entries": exp_entries,
                    "max_entries": max_entries,
                },
            )
        )

    # =========================================================================
    # 1. Simple Prefix Codes (NSYM = 1..4, unsorted symbols, trailing handback)
    # =========================================================================
    for alpha in (26, 256, 258, 272, 520, 704):
        for nsym in (1, 2, 3, 4):
            tsel_opts = (0, 1) if nsym == 4 else (0,)
            for tsel in tsel_opts:
                syms = rng.sample(range(alpha), nsym)
                syms.sort(reverse=True)  # Deliberately unsorted!
                msg_syms = [rng.choice(syms) for _ in range(32)]
                for trail_len in (0, 5):
                    bp = BitPacker()
                    codes = encode_simple_tree(bp, alpha, syms, tree_select=tsel)
                    for s in msg_syms:
                        msb, w = codes[s]
                        bp.put_prefix(msb, w)
                    true_bytes = (bp.nbits + 7) // 8
                    raw = bp.to_bytes(bytes([0xAC] * trail_len))
                    add_prefix_case(
                        f"simple_a{alpha}_n{nsym}_ts{tsel}_tr{trail_len}",
                        alpha,
                        raw,
                        ERR_OK,
                        msg_syms,
                        true_bytes,
                    )
                if alpha == 256:
                    verify_literal_tree_with_libbrotlidec(
                        dec_dll,
                        lambda b, s=syms, t=tsel: encode_simple_tree(b, 256, s, tree_select=t),
                        codes,
                        bytes(msg_syms),
                    )

    # Simple code error vectors: duplicate symbol & symbol >= alphabet_size
    for bad_syms, alpha, tag in (
        ([12, 12], 26, "dup2"),
        ([7, 3, 7], 256, "dup3"),
        ([100, 20, 30, 20], 704, "dup4"),
        ([26], 26, "oob_26"),
        ([10, 704], 704, "oob_704"),
    ):
        bp = BitPacker()
        bp.put_int(1, 2)
        bp.put_int(len(bad_syms) - 1, 2)
        ab = alphabet_bits(alpha)
        for s in bad_syms:
            bp.put_int(s, ab)
        if len(bad_syms) == 4:
            bp.put_int(0, 1)
        add_prefix_case(f"simple_err_{tag}", alpha, bp.to_bytes(), ERR_INVALID_HEADER)

    # =========================================================================
    # 2. RFC 7932 §3.5 Accumulated `16` and `17` Repeat Vectors & C Cross-Oracle
    # =========================================================================
    # Vector 2A: Exact RFC 7932 §3.5 p.14 example:
    #   Codes `7, 16(+2b 11), 16(+2b 10)` -> 22 code lengths of 7 (Kraft = 22 * 256 = 5632),
    #   completed by lengths 1 (16384), 2 (8192), 4 (2048), 6 (512) -> total = 32768!
    rfc_ops_2a = [(7, 0), (16, 3), (16, 2), (1, 0), (2, 0), (4, 0), (6, 0)]
    cl_2a = make_dyadic_codelen_tree([op[0] for op in rfc_ops_2a])

    # Vector 2B: Initial prev_len = 8 with 3 chained 16s at index 0 (`16(0)->3, 16(1)->8, 16(3)->30` eights = 3840),
    #   then 17(2)->5 zeros + 17(0)->8*3+3=27 zeros (confirming 17 after 16 resets & 17->17 accumulates!),
    #   then 16(0)->3 MORE eights (confirming prev_len stayed 8 across 17s! total 33 eights = 4224),
    #   completed by 1(16384), 2(8192), 3(4096 -> wait 4224+16384+8192 = 28800; 32768-28800 = 3968 = 2048+1024+512+256+128 -> lengths 4,5,6,7,8)!
    rfc_ops_2b = [
        (16, 0),
        (16, 1),
        (16, 3),  # 30 eights at [0..29]
        (17, 2),
        (17, 0),  # 27 zeros at [30..56]
        (16, 0),  # 3 eights at [57..59] (prev_len is STILL 8!)
        (1, 0),
        (2, 0),
        (4, 0),
        (5, 0),
        (6, 0),
        (7, 0),
        (8, 0),
    ]
    cl_2b = make_dyadic_codelen_tree([op[0] for op in rfc_ops_2b])

    # Vector 2C: Single non-zero code-length symbol `16` (0-bit code-length tree, RFC 7932 §3.5 p.15-16)
    #   4 chained 16s: e=2(5) -> e=2(17) -> e=2(65) -> e=1(256) producing all 256 length-8 literals!
    rfc_ops_2c = [(16, 2), (16, 2), (16, 2), (16, 1)]
    cl_2c = [0] * 18
    cl_2c[16] = 4  # single non-zero code-length code with non-1 VLC value 4!

    # Vector 2D: 3 chained 17s at start (`17(0)->3, 17(1)->12, 17(2)->85` zeros), then `5`, `0`, `16(1)` (4 fives -> 5 fives = 5120),
    #   `17(0)` (3 zeros, reset!), `16(0)` (3 MORE fives = 3072, total 8 fives = 8192), plus `1` (16384) and `2` (8192) = 32768!
    rfc_ops_2d = [
        (17, 0),
        (17, 1),
        (17, 2),  # 85 zeros
        (5, 0),
        (0, 0),
        (16, 1),  # 4 fives (prev_len=5 preserved across 0!)
        (17, 0),  # 3 zeros (does NOT accumulate with 16!)
        (16, 0),  # 3 fives (does NOT accumulate with 17, prev_len=5 preserved across 17!)
        (1, 0),
        (2, 0),
    ]
    cl_2d = make_dyadic_codelen_tree([op[0] for op in rfc_ops_2d])

    # Vector 2E: HSKIP = 2 (skips symbols 1, 2) and HSKIP = 3 (skips symbols 1, 2, 3)!
    rfc_ops_2e_h2 = [(3, 0), (16, 2), (4, 0), (4, 0), (4, 0), (4, 0)]  # six 3s (24576) + four 4s (8192) = 32768
    cl_2e_h2 = make_dyadic_codelen_tree([3, 4, 16])  # uses no 1 or 2!
    rfc_ops_2e_h3 = [(4, 0), (16, 1), (16, 0)]  # 1 + (4*(4-2)+3) = 1 + 11? Wait: 16 total 4s = 32768 -> 1 + 15 fours: e1=2(5), e2=0(4*3+3=15) -> 16 fours!
    rfc_ops_2e_h3 = [(4, 0), (16, 2), (16, 0)]
    cl_2e_h3 = make_dyadic_codelen_tree([4, 16])  # uses no 1, 2, or 3!

    for tag, cl_vec, ops_vec, hskip_val in (
        ("rfc_22_sevens", cl_2a, rfc_ops_2a, 0),
        ("chain16_3x_then_17_2x_init8", cl_2b, rfc_ops_2b, 0),
        ("single_sym16_flat256", cl_2c, rfc_ops_2c, 0),
        ("chain17_3x_and_alternating_16_17", cl_2d, rfc_ops_2d, 0),
        ("hskip2", cl_2e_h2, rfc_ops_2e_h2, 2),
        ("hskip3", cl_2e_h3, rfc_ops_2e_h3, 3),
    ):
        bp = BitPacker()
        lens = encode_complex_tree_from_ops(bp, 256, cl_vec, ops_vec, hskip=hskip_val)
        if tag == "rfc_22_sevens":
            assert lens[:22] == [7] * 22
        if tag == "single_sym16_flat256":
            assert lens == [8] * 256
        codes = canonical_codes(lens)
        active = sorted(codes.keys())
        msg = [active[i % len(active)] for i in range(64)]
        for s in msg:
            msb, w = codes[s]
            bp.put_prefix(msb, w)
        true_bytes = (bp.nbits + 7) // 8
        add_prefix_case(tag, 256, bp.to_bytes(b"\x5A\xA5\x3C"), ERR_OK, msg, true_bytes)
        verify_literal_tree_with_libbrotlidec(
            dec_dll,
            lambda b, c=cl_vec, o=ops_vec, h=hskip_val: encode_complex_tree_from_ops(b, 256, c, o, hskip=h),
            codes,
            bytes(msg),
        )

    # 300 random Complex prefix trees across all Brotli alphabets (plus 40 cross-checked via libbrotlidec)
    for r_i in range(300):
        alpha = (26, 256, 258, 272, 520, 704)[r_i % 6]
        lens = random_complete_lens(rng, alpha)
        ops = encode_lens_as_complex_ops(lens)
        used_cl = {op[0] for op in ops}
        cl_lens = make_dyadic_codelen_tree(list(used_cl))
        hskip = 3 if (1 not in used_cl and 2 not in used_cl and 3 not in used_cl) else (
            2 if (1 not in used_cl and 2 not in used_cl) else 0
        )
        bp = BitPacker()
        exp_lens = encode_complex_tree_from_ops(bp, alpha, cl_lens, ops, hskip=hskip)
        assert exp_lens == lens
        codes = canonical_codes(lens)
        active = list(codes.keys())
        msg = [rng.choice(active) for _ in range(24)]
        for s in msg:
            msb, w = codes[s]
            bp.put_prefix(msb, w)
        true_bytes = (bp.nbits + 7) // 8
        add_prefix_case(f"rand_complex_{r_i}", alpha, bp.to_bytes(b"\xEE"), ERR_OK, msg, true_bytes)
        if alpha == 256 and r_i < 180:
            verify_literal_tree_with_libbrotlidec(
                dec_dll,
                lambda b, c=cl_lens, o=ops, h=hskip: encode_complex_tree_from_ops(b, 256, c, o, hskip=h),
                codes,
                bytes(msg),
            )

    # Complex prefix error vectors
    # (a) All-zero code-length code lengths -> ErrIncompleteTree
    bp = BitPacker()
    bp.put_int(0, 2)
    for _ in range(18):
        bp.put_int(CODELEN_VLC_ENC[0][0], CODELEN_VLC_ENC[0][1])
    add_prefix_case("complex_err_cl_all_zero", 256, bp.to_bytes(), ERR_INCOMPLETE)

    # (b) Two non-zero code-length codes with Kraft sum 16 + 8 = 24 < 32 -> ErrIncompleteTree
    bp = BitPacker()
    bp.put_int(0, 2)
    bp.put_int(*CODELEN_VLC_ENC[1])  # weight 16
    bp.put_int(*CODELEN_VLC_ENC[2])  # weight 8
    for _ in range(16):
        bp.put_int(*CODELEN_VLC_ENC[0])
    add_prefix_case("complex_err_cl_incomplete", 256, bp.to_bytes(), ERR_INCOMPLETE)

    # (c) Code-length Kraft oversubscribed: 16 + 8 + 16 = 40 > 32 -> ErrOversubscribedTree
    bp = BitPacker()
    bp.put_int(0, 2)
    bp.put_int(*CODELEN_VLC_ENC[1])  # 16
    bp.put_int(*CODELEN_VLC_ENC[2])  # 8
    bp.put_int(*CODELEN_VLC_ENC[1])  # 16 -> 40 > 32!
    add_prefix_case("complex_err_cl_oversub", 256, bp.to_bytes(), ERR_OVERSUBSCRIBED)

    # (d) Main Kraft oversubscribed: lengths 1 (16384), 2 (8192), 1 (16384) -> 40960 > 32768
    cl_12 = make_dyadic_codelen_tree([1, 2])
    c_12 = canonical_codes(cl_12)
    bp = BitPacker()
    bp.put_int(0, 2)
    sp = 32
    for idx in range(18):
        l = cl_12[CODELEN_ORDER[idx]]
        bp.put_int(*CODELEN_VLC_ENC[l])
        if l > 0:
            sp -= 32 >> l
            if sp == 0:
                break
    for s in (1, 2, 1):
        bp.put_prefix(*c_12[s])
    add_prefix_case("complex_err_main_oversub", 256, bp.to_bytes(), ERR_OVERSUBSCRIBED)

    # (e) Main Kraft incomplete: 26 symbols all length 5 (26 * 1024 = 26624 < 32768)
    cl_5 = [0] * 18
    cl_5[5] = 2  # single non-zero code-length symbol 5 (0 bits per symbol, runs 26 times -> incomplete!)
    bp = BitPacker()
    bp.put_int(0, 2)
    for idx in range(18):
        bp.put_int(*CODELEN_VLC_ENC[cl_5[CODELEN_ORDER[idx]]])
    add_prefix_case("complex_err_main_incomplete", 26, bp.to_bytes(), ERR_INCOMPLETE)

    # (f) Repeat 16 overrun past alphabet_size (26): 3 chained 16s -> 30 > 26 -> ErrCodeLengthOverrun
    cl_16_only = [0] * 18
    cl_16_only[16] = 3
    bp = BitPacker()
    bp.put_int(0, 2)
    for idx in range(18):
        bp.put_int(*CODELEN_VLC_ENC[cl_16_only[CODELEN_ORDER[idx]]])
    bp.put_int(0, 2)  # 3
    bp.put_int(1, 2)  # 8
    bp.put_int(3, 2)  # 30 > 26!
    add_prefix_case("complex_err_rle16_overrun", 26, bp.to_bytes(), ERR_OVERRUN)

    # (g) Repeat 17 overrun past alphabet_size (26): 2 chained 17s -> 17(1)=4, 17(7)=8*2+10=26, +1 earlier -> 27 > 26!
    cl_1_17 = make_dyadic_codelen_tree([2, 17])
    c_1_17 = canonical_codes(cl_1_17)
    bp = BitPacker()
    bp.put_int(0, 2)
    sp = 32
    for idx in range(18):
        l = cl_1_17[CODELEN_ORDER[idx]]
        bp.put_int(*CODELEN_VLC_ENC[l])
        if l > 0:
            sp -= 32 >> l
            if sp == 0:
                break
    bp.put_prefix(*c_1_17[2])
    bp.put_prefix(*c_1_17[17])
    bp.put_int(1, 3)  # 4
    bp.put_prefix(*c_1_17[17])
    bp.put_int(7, 3)  # 26 -> 1 + 26 = 27 > 26!
    add_prefix_case("complex_err_rle17_overrun", 26, bp.to_bytes(), ERR_OVERRUN)

    # (h) Truncated empty / partial prefix code -> ErrTruncatedInput
    add_prefix_case("prefix_err_truncated_empty", 256, b"", ERR_TRUNCATED)
    add_prefix_case("prefix_err_truncated_1byte", 704, b"\x05", ERR_TRUNCATED)

    # =========================================================================
    # 3. Context Map Decoding (`RLE0` + `IMTF`) & C `libbrotlidec` Cross-Oracle
    # =========================================================================
    for rlemax in range(0, 17):
        for use_imtf in (False, True):
            ntrees = 2 + (rlemax % 15)
            cmap = [0 if rng.random() < 0.72 else rng.randrange(ntrees) for _ in range(64)]
            use_complex = (rlemax % 2) == 1
            bp = BitPacker()
            encode_context_map_bits(bp, ntrees, cmap, rlemax, use_imtf, use_complex)
            true_bytes = (bp.nbits + 7) // 8
            add_ctxmap_case(
                f"ctxmap_rle{rlemax}_imtf{int(use_imtf)}",
                ntrees,
                64,
                bp.to_bytes(b"\x99\x77"),
                ERR_OK,
                cmap,
                true_bytes,
            )
            verify_ctxmap_with_libbrotlidec(dec_dll, ntrees, cmap, rlemax, use_imtf, use_complex)

    # Large multi-block context maps (up to 64 * 32 = 2048 entries, NTREES up to 64, RLEMAX up to 16)
    for cm_i in range(80):
        ntrees = rng.choice([2, 3, 4, 8, 16, 32, 64])
        map_size = rng.choice([4, 16, 64, 128, 256, 512, 2048])
        rlemax = rng.randint(0, 16)
        use_imtf = rng.choice([False, True])
        use_complex = rng.choice([False, True])
        zero_prob = rng.choice([0.1, 0.5, 0.9, 0.99])
        cmap = [0 if rng.random() < zero_prob else rng.randrange(ntrees) for _ in range(map_size)]
        bp = BitPacker()
        encode_context_map_bits(bp, ntrees, cmap, rlemax, use_imtf, use_complex)
        true_bytes = (bp.nbits + 7) // 8
        add_ctxmap_case(f"rand_ctxmap_{cm_i}", ntrees, map_size, bp.to_bytes(b"\x42"), ERR_OK, cmap, true_bytes)
        if map_size == 64:
            verify_ctxmap_with_libbrotlidec(dec_dll, ntrees, cmap, rlemax, use_imtf, use_complex)

    # Context map error vectors: RLE0 overrun by 1, corrupted tree, truncated stream
    bp_over = BitPacker()
    encode_context_map_bits(bp_over, 4, [0] * 17, rlemax=4, use_imtf=False, use_complex_tree=False)
    add_ctxmap_case("ctxmap_err_rle_overrun_by_1", 4, 16, bp_over.to_bytes(), ERR_INVALID_CTX_MAP)

    bp_bad_tree = BitPacker()
    bp_bad_tree.put_int(0, 1)  # RLEMAX = 0
    bp_bad_tree.put_int(1, 2)  # Simple
    bp_bad_tree.put_int(1, 2)  # NSYM = 2
    bp_bad_tree.put_int(1, 2)  # sym 1
    bp_bad_tree.put_int(1, 2)  # duplicate sym 1 -> invalid context map!
    add_ctxmap_case("ctxmap_err_bad_tree", 4, 16, bp_bad_tree.to_bytes(), ERR_INVALID_CTX_MAP)
    add_ctxmap_case("ctxmap_err_truncated", 4, 64, b"", ERR_TRUNCATED)

    # =========================================================================
    # 4. Exact Worst-Case `ENOUGH` Maxima (396, 630, 632, 646, 896, 920, 1080)
    #    and 5,000 Random Kraft-32768 + Malformed Length Vectors
    # =========================================================================
    expected_enough = {
        26: 396,
        256: 630,
        258: 632,
        272: 646,
        520: 896,
        544: 920,
        704: 1080,
    }
    for alpha, exp_max in expected_enough.items():
        got_max, worst_lens = enough_max_and_lens(alpha, 8, 15)
        assert got_max == exp_max, (alpha, got_max, exp_max)
        add_direct_table_case(f"enough_exact_{alpha}", alpha, worst_lens, ERR_OK, exp_entries=exp_max)

    cap_for_alpha = {26: 396, 256: 630, 258: 632, 272: 646, 520: 920, 544: 920, 704: 1080}
    for k_i in range(5000):
        alpha = (26, 256, 258, 272, 520, 544, 704)[k_i % 7]
        lens = random_complete_lens(rng, alpha)
        add_direct_table_case(
            f"rand_kraft_{k_i}",
            alpha,
            bytes(lens),
            ERR_OK,
            max_entries=cap_for_alpha[alpha],
        )

    # Oversubscribed and incomplete direct length vectors
    for k_i in range(200):
        alpha = (26, 256, 704)[k_i % 3]
        lens = random_complete_lens(rng, alpha)
        nz = [idx for idx, l in enumerate(lens) if l > 1]
        if k_i % 2 == 0 and nz:
            # Shorten one symbol -> oversubscribed (> 32768)
            lens[nz[0]] -= 1
            add_direct_table_case(f"bad_oversub_{k_i}", alpha, bytes(lens), ERR_OVERSUBSCRIBED)
        else:
            # Zero out one symbol -> incomplete (< 32768)
            any_nz = next(idx for idx, l in enumerate(lens) if l > 0)
            lens[any_nz] = 0
            add_direct_table_case(f"bad_incomp_{k_i}", alpha, bytes(lens), ERR_INCOMPLETE)

    # Pack batch cases blob
    blob = bytearray(struct.pack("<I", len(cases)))
    for kind, p1, p2, payload, _ in cases:
        blob.extend(struct.pack("<4I", kind, p1, p2, len(payload)))
        blob.extend(payload)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        prefix = subprocess.check_output([scripts / "build.sh", "-o", tmp, source], text=True).strip()
        in_file = tmp_path / "cases.bin"
        in_file.write_bytes(blob)

        out_o0 = tmp_path / "out_o0.bin"
        out_o2 = tmp_path / "out_o2.bin"
        tab_o0 = tmp_path / "tab_o0.bin"
        tab_o2 = tmp_path / "tab_o2.bin"

        subprocess.run([f"{prefix}.O0", str(in_file), str(out_o0), str(tab_o0)], check=True)
        subprocess.run([f"{prefix}.O2", str(in_file), str(out_o2), str(tab_o2)], check=True)

        res_o0 = out_o0.read_bytes()
        res_o2 = out_o2.read_bytes()
        t_o0 = tab_o0.read_bytes()
        t_o2 = tab_o2.read_bytes()
        assert res_o0 == res_o2, "-O0 vs -O2 drift in batch decode results!"
        assert t_o0 == t_o2, "-O0 vs -O2 drift in LUT dump!"

        verify_tables_against_rfc_and_c(t_o2, common_dll)

        off = 0
        for kind, p1, p2, _, meta in cases:
            err_code, parity, rem_bits, _, entries_used, bytes_consumed, count_out = struct.unpack_from(
                "<4B3I", res_o2, off
            )
            off += 16
            assert parity == 1, f"1-byte / 3-byte streaming parity failure on {meta['name']}"
            assert err_code == meta["err"], f"{meta['name']}: got err={err_code}, expected {meta['err']}"

            if kind == 0:
                got_syms = list(struct.unpack_from(f"<{count_out}H", res_o2, off))
                off += count_out * 2
                if err_code == ERR_OK:
                    assert got_syms == meta["syms"], f"{meta['name']}: symbol mismatch"
                    if meta["consumed"] is not None:
                        assert bytes_consumed == meta["consumed"], (
                            f"{meta['name']}: consumed {bytes_consumed} != {meta['consumed']}"
                        )
            elif kind == 1:
                got_cmap = list(res_o2[off : off + count_out])
                off += count_out
                if err_code == ERR_OK:
                    assert got_cmap == meta["cmap"], f"{meta['name']}: context map mismatch"
                    if meta["consumed"] is not None:
                        assert bytes_consumed == meta["consumed"], (
                            f"{meta['name']}: consumed {bytes_consumed} != {meta['consumed']}"
                        )
            else:
                if err_code == ERR_OK:
                    if meta["entries"] is not None:
                        assert entries_used == meta["entries"], (
                            f"{meta['name']}: entries_used={entries_used} != {meta['entries']}"
                        )
                    if meta["max_entries"] is not None:
                        assert 256 <= entries_used <= meta["max_entries"], (
                            f"{meta['name']}: entries_used={entries_used} > {meta['max_entries']}"
                        )

        assert off == len(res_o2), (off, len(res_o2))
        subprocess.run([scripts / "verify_nikos.sh", f"{prefix}.ll"], check=True)

    print(
        f"AT-CMP-12 PASS: {len(cases)} prefix/context/Kraft cases (whole, 1-B & 3-B streamed), "
        f"ENOUGH maxima (396/630/632/646/896/920/1080), 262,144 ctx IDs & 704 IAC entries vs "
        f"libbrotlicommon/libbrotlidec {ver_str}, -O0 == -O2, and NIKOS gate passed"
    )


if __name__ == "__main__":
    main()
