Model: Neon
Date: 2026-12-27
Project: `npkcompress` — Zero-Float, Memory-Safe Multi-Codec Compression, Checksum & Bounded-Stream Engine in Nitpick
Target Repository: `https://github.com/shaglama/npkcompress` (initial commit `e934f11183b3607cf9dbd0e9a4787675e396b600`, `Apache-2.0`)
Companion Repositories: `npkimg` (`91ed846`, `PORT-IMG-03`), `npktext-shape` (`c7bd6c3`, `PORT-SHAPE-03`), `npkgui` (`80aed38`), `npkg` / `npkdb`
Mandate: `safety > correctness > performance > all else` (`100% --extra-picky=no-wildx`, zero-libc, zero-float deterministic core, Sans-I/O bounded ring-buffer state machines, Z3/`npkprove` + NIKOS `SAFE`)

# `npkcompress` Master Engineering Blueprint & Agent Execution Plan

## 1. Executive Architectural Mandate & Live Ecosystem Role

`npkcompress` is Nitpick's foundational, zero-libc, formally verified lossless compression, decompression, and non-cryptographic integrity-checksum library (`https://github.com/shaglama/npkcompress`, initial commit `e934f11183b3607cf9dbd0e9a4787675e396b600`, `Apache-2.0`). It is the direct upstream provider for the two external adapter ports already frozen in the GUI foundation blueprints—**`PORT-IMG-03` in `npkimg`** and **`PORT-SHAPE-03` in `npktext-shape`**—as well as `npkgui` asset bundles, `npkg` package tarballs/archives, and `npkdb` storage blocks:

| Codec / Primitive Family | Authoritative Specification | Direct Nitpick Ecosystem Consumers |
| :--- | :--- | :--- |
| **Integrity Checksums (`CRC-32` IEEE, `Adler-32`, `XXH32`, `XXH64`)** | RFC 1952 §8, RFC 1950 §2.2/§9, RFC 8878 §3.1.1, LZ4 Frame Spec | PNG chunk CRCs (`npkimg`), `zlib` trailers, `gzip` trailers/headers (`FHCRC`), `Zstandard` low-32-bit `XXH64(seed=0)`, `LZ4` `XXH32` block/frame/header checksums. |
| **DEFLATE (`raw`), `zlib`, and `gzip`** | **IETF RFC 1951**, **RFC 1950**, **RFC 1952** | `npkimg` (`PNG`/`APNG` `IDAT`, `fdAT`, `iCCP`, `zTXt`, `iTXt`), `npktext-shape` (`WOFF1` SFNT tables, gzipped `SVG ` color-emoji documents), `npkg` `.tar.gz` archives. |
| **Unified 12-Bit `LZW` (`GIF` LSB & `TIFF`/`PDF` MSB)** | CompuServe GIF89a, Adobe TIFF 6.0 / PDF `/EarlyChange` | `npkimg` (`GIF87a`/`89a` sub-block LZW & future TIFF strikes in `sbix`). |
| **Brotli (`br` Decoder + Levels 0–6 Encoder + `122,784`-B Static Dict)** | **IETF RFC 7932** (July 2016) & **W3C WOFF 2.0** (Aug 2024) | `npktext-shape` (`WOFF2` web/GUI variable & static fonts—mandatory full RFC 7932 static dictionary + 121 transforms so real Google Fonts `.woff2` files never fail!), HTTP/web assets. |
| **Zstandard (`zstd` Decoder + Tiered Levels 1–9 Encoder + Dicts)** | **IETF RFC 8878** (Feb 2021 + `facebook/zstd` 2025–2026 errata) | `npkgui` fast UI theme/icon bundles, `npkg` native `.npkpkg` archives, `npkmake` / `npkprove` cached proof artifacts. |
| **LZ4 (`Block` & `Frame`)** | Yann Collet LZ4 Block & Frame v1.6.5 (`0x184D2204`) | `npkgui` zero-latency decoded glyph/atlas RAM cache, `npkdb` page compression (`> 3 GB/s` class). |

### Why C Compression Libraries Keep Failing—and How `npkcompress` Eliminates Those Classes

Through late 2026, legacy C compression codebases have continued to suffer severe memory-corruption and info-leak vulnerabilities:
- **`zlib` / `apple-zlib`**: **CVE-2022-37434** (CVSS 9.8 heap buffer overflow in `inflateGetHeader` `extra` copy), **CVE-2023-45853** (CVSS 9.8 integer overflow in `MiniZip`), **CVE-2018-25032** (`deflate` overlaid `pending_buf`/`d_buf`/`l_buf` heap overrun), **CVE-2026-85091** (`zlib` `1.2.11` through `1.3.2`: after a failed `write()`, `gz_write()` left `strm.next_in` pointing at the caller's buffer, and the next `gz*` write ran past a heap allocation), and **CVE-2026-28920** (documented by Google Project Zero in Dec 2026: `apple-zlib`'s fast loop checked signed `(int32_t)match_pos < (int32_t)win_top` instead of `win_distance > state->whave`, leaking 3,870 bytes of uninitialized 32 KiB window heap memory over WebSockets and bypassing MIE/EMTE!).
- **`google/brotli`**: **CVE-2020-8927** (one-shot API integer overflow) and **CVE-2026-111497** ("Node2Shell", Oct 2026, CISA KEV: `c/dec/decode.c` in `1.0.3–1.2.0` reported an invalid block switch with the same return value as "needs more input", so the decoder kept appending input to its 8-byte internal buffer -> OOB write into decoder state).
- **`lz4` & `ruzstd`**: **CVE-2021-3520** (CVSS 9.8 integer overflow passing negative size to `memmove` in C `lz4`), and **RUSTSEC-2026-0344** (Oct 2026: `< 128 KB` crafted `.zst` frame triggering multi-GB OOM allocation in pure-Rust `ruzstd < 0.9.1`).

`npkcompress` combines the **compile-time bounds proofs of Google's `Wuffs`**, the **L1-resident combined literal+extra lookup tables of `fdeflate` and `zlib-rs` (0.6.9)**, and **Nitpick's `--extra-picky=no-wildx` + NIKOS formal verification**:
1. **Sans-I/O Coroutine-Free Pull/Push State Machines (`0` Unbounded Allocations)**: Every decoder and encoder operates over fixed, pre-zeroed `CompressSession` ring buffers (`32 KiB` for DEFLATE, `<= max_window_bytes` capped for Brotli/Zstd). Callers (`npkimg` scanline unfiltering, `npktext-shape` WOFF2 reader) pull exact bounded byte slices (`StepStatus.NeedsMoreInput`, `StepStatus.HasMoreOutput`, `StepStatus.StreamDone`, or typed `Err*`), making zip bombs (`42.zip`, Fifield overlapping bombs, `RUSTSEC-2026-0344` Zstd OOM bombs) incapable of exhausting memory.
2. **Pre-Zeroed Windows + Strict `dist <= whave` High-Water Invariant (`CVE-2026-28920` Proof)**: Every sliding window is zero-initialized on allocation/reset *and* tracks `window_have: int64` (total valid bytes written so far, clamped to `window_cap`). Every back-reference—in both fast 64-bit bitbuffer loops and slow boundary loops across DEFLATE, Brotli, Zstd, and LZ4—explicitly checks `1 <= dist && dist <= window_have` before reading.
3. **Proved Worst-Case Static Lookup Tables (`CVE-2005-1849` & `CVE-2023-4863` Proof)**: All 2-level Huffman and FSE tables validate exact Kraft completeness (`sum == 2^max_bits`, handling single-symbol/empty RFC special cases explicitly) *before* table population, size backing arrays to Mark Adler's `enough` mathematical maxima (`852` lit/len + `592` dist for DEFLATE at `9`-bit / `6`-bit roots; `1080` for Brotli's 704-symbol insert-and-copy alphabet at an `8`-bit root, `630` for literals and `920` for distances; `512`/`256`/`512` states for Zstd `LL`/`OF`/`ML` FSE), and retain Nitpick's slice bounds checks on every write.
4. **Separate Typed Encoder Buffers (`CVE-2018-25032` Proof) & Zero Floating Point**: Never overlays `sym_buf` (`LitLenDist[]`) onto `pending_bit_buf` (`uint8[]`). All entropy cost estimates, package-merge length-limited Huffman trees, and FSE state normalizations use 100% deterministic integer math (`-O0 == -O2` bit-exact compressed output!).

---

## 2. Mandatory Nitpick Language, Build & Verification Rules for Agents

Agents implementing Work Packages in `shaglama/npkcompress` MUST follow these verified `npkc` (`--extra-picky=no-wildx`, commit `3f8b455` / `2ab8d2c`) rules:
1. **Module & Type Syntax**: Start every `.npk` file with `mod:<module_name>;`; include `=` and trailing `;` on every `struct`, `enum`, `trait`, and `impl`; end **every** `enum` variant inside `{ ... }` with `;`; annotate every `enum` embedded inside a `#[derive(Copy)]` struct with `#[derive(Copy)]` (`D-327` / `NITPICK-TYPE-087`).
2. **Function Signatures & Unwrapping**: Return `NIL(...)` + `pass NIL;` when returning no value (`void` is strictly illegal outside `extern`); **never** write `Result<T>` explicitly in return signatures (all functions not marked `never fails` are implicitly `Result<T>`); unwrap `never fails` calls with `raw fn(...)` and propagate fallible calls with `relay fn(...)`.
3. **Arithmetic, Control Flow & `REACH-002`**:
   - Single variable per line; pointer arrow adjacent to type (`wild uint8->:buf`); zero implicit casts (`x => uint64` widen; `x =>! uint32` explicit modular truncation per `D-210.3`, matching `lib/nhash.npk`!). Plain `+ - *` trap on overflow; hashes and other modular math use `+% -% *%`.
   - Hex literals are digit-first with a `hex` suffix (`0FFFFhexu32`); `0x...` is `NITPICK-LEX-003`. The `0x` constants in this document are prose notation, not source.
   - Ternaries: `is (cond) : a : b` (parenthesize nested `is`).
   - Pattern matching (`pick`): qualified `(CodecKind.Zstd) { ... },` arms and **`(*) { ... }`** wildcard (**never** `_` or `(_)`).
   - **Zero Recursion & Mandatory `decreases`**: Every `while` loop MUST carry `decreases <non_negative_int64_expr>`. Tree construction, package-merge, LZ77 chain walks, and LZW string reversal use flat iterative arrays/stacks (`0` recursion).
   - **Exhaustive `failsafe` (`D-179` / `NITPICK-REACH-002`)**: Every test/CLI binary's `func:failsafe = int32(Error:e)` MUST name all 14 reachable runtime `Error` variants explicitly before `(*)`. `exit` is legal **only** in `main` and `failsafe`. Avoid reserved keyword `limit` (use `max_ticks` / `limits`).
4. **NIKOS Two-Stage Bitcode Gate (`SROA -> ikos-pp -> ikos-analyzer`)**:
   - Run `opt --passes="function(sroa,instcombine<no-verify-fixpoint>,early-cse,instcombine<no-verify-fixpoint>,simplifycfg,lower-switch),dce"` -> `ikos-pp -opt=basic` -> `ikos-analyzer -d=var-pack-dbm-congruence -a=boa -a=dbz -a=nullity -a=prover`, requiring **`0` definite unsafe checks, `0` warnings, and `The program is SAFE`**.

---

## 3. Repository Architecture & Frozen 11-Port Interface Contract (`PORT-CMP-01..11`)

### 3.1 Repository Directory Tree (`shaglama/npkcompress`)

```text
npkcompress/
├── LICENSE                              # Existing Apache-2.0 (commit e934f11) + NOTICE for RFC 7932 Appendix A BSD notice
├── README.md                            # Codec matrix, throughput tiers & PORT-IMG-03 / PORT-SHAPE-03 wiring guide
├── nitpick.toml                         # Pinned LLVM 20.1.8, Z3 4.16.0 / npkprove
├── tools/
│   └── gen_brotli_static_dict.py        # Offline generator: verifies SHA-256 (20e42eb1..53f35c70) & CRC-32 (0x5136cb04) of 122,784-B RFC 7932 dict -> src/brotli/static_dict.npk
├── scripts/
│   ├── build.sh                         # Out-of-tree --extra-picky=no-wildx static builder
│   ├── verify_seed.sh                   # Phase-0 seed + -O0/-O2 parity + NIKOS SAFE gate
│   └── verify_nikos.sh                  # Full library NIKOS + obligation verifier
├── src/
│   ├── contracts/
│   │   ├── handles.npk                  # PORT-CMP-01: StreamId, DictId, RingId (int64, 0 = NO_*)
│   │   ├── stream_types.npk             # PORT-CMP-01: CodecKind, FlushMode, StepStatus, StepOutcome, CompressLimits, TickBudget, GzipHeaderMeta
│   │   └── errors.npk                   # PORT-CMP-01: CmpStatus (30+ granular RFC error codes, zero panics)
│   ├── session/
│   │   ├── cmp_session.npk              # Single CompressSession arena + quota accounting + pre-zeroed sliding window allocator
│   │   ├── bit_io.npk                   # PORT-CMP-02: 64-bit LSB-first forward BitReader/BitWriter + Zstd sentinel-checked BackwardBitReader!
│   │   └── ring_window.npk              # PORT-CMP-02: Zero-initialized RingWindow (`window_have` guard, fast RLE dist==1 / dist<16 SIMD/word copy)
│   ├── checksum/
│   │   ├── adler_crc32.npk              # PORT-CMP-03: NMAX=5552 deferred-mod Adler-32 + 8-KiB slice-by-8 IEEE CRC-32 (`0xEDB88320`) + CRC-16 (`FHCRC`)
│   │   └── xxhash.npk                   # PORT-CMP-03: Exact RFC 8878 XXH64 (4-lane PRIME64_1..5 + low-32 Zstd helper) & LZ4 XXH32
│   ├── deflate/
│   │   ├── huff_tables.npk              # PORT-CMP-04: Kraft validator, combined lit+extra 2-level (9/6-bit roots, `ENOUGH` 852/592) decoder + 15-bit length-limited package-merge builder
│   │   ├── inflate.npk                  # PORT-CMP-04: Sans-I/O RFC 1951 streaming inflater (64-bit refill fast loop + tail state machine, cross-alphabet RLE carry, illegal 286/287/30/31 guard)
│   │   ├── deflate_enc.npk              # PORT-CMP-05: Levels 0..9 RFC 1951 encoder (Stored, fdeflate-style ultra-fast PNG L1, greedy L2-3, hash-chain lazy + dynamic Huffman L4-9; disjoint sym/bit buffers!)
│   │   └── zlib_gzip.npk                # PORT-CMP-06: RFC 1950 zlib (`CINFO<=7`, `FDICT`) & RFC 1952 gzip (`FEXTRA`/`FNAME`/`FCOMMENT`/`FHCRC` bounded, multi-member cap) dec/enc
│   ├── lzw/
│   │   └── lzw_codec.npk                # PORT-CMP-07: Unified iterative 4096-slot 12-bit LZW decoder & encoder (GIF LSB-first sub-blocks w/ deferred CLEAR + TIFF/PDF MSB-first w/ `early_change`)
│   ├── brotli/
│   │   ├── static_dict.npk              # Generated 122,784-B `fixed uint8[]` RFC 7932 Appendix A dictionary + Appendix B 121 word transforms
│   │   ├── brotli_prefix_ctx.npk        # Simple (1..4) & complex (0..17 RLE16/17) Kraft-32768 prefix codes, RLE0+IMTF context maps, 4-mode (`LSB6`/`MSB6`/`UTF8`/`Signed`) context LUTs, 704 Insert-Copy LUT
│   │   ├── brotli_dec.npk               # PORT-CMP-08: Sans-I/O RFC 7932 meta-block streaming decoder (`WBITS 10..24`, 3 block-switch streams, 4-entry dist ring `0..15`, `NPOSTFIX`/`NDIRECT`, static dict)
│   │   └── brotli_enc.npk               # PORT-CMP-08: Deterministic RFC 7932 Brotli encoder (Levels 0–6: uncompressed meta-blocks, fast two-table LZ77 + static-dict matcher + dynamic context/prefix coding)
│   ├── zstd/
│   │   ├── fse_huf.npk                  # RFC 8878 §4 FSE (tANS) normalized distribution parser/builder (`LL<=9`, `OF<=8`, `ML<=9`) & 11-bit 1-stream/4-stream backward `HUF` literal codec
│   │   ├── zstd_dec.npk                 # PORT-CMP-09: Sans-I/O RFC 8878 frame/skippable decoder (`0xFD2FB528`, Raw/RLE/Compressed blocks `<=128 KiB`, `zeroSeq` rule, `rep1..3` `ll==0` rule, `0xEC30A437` dicts, XXH64 low-32 check)
│   │   └── zstd_enc.npk                 # PORT-CMP-09: Tiered RFC 8878 Zstd encoder (Raw/RLE auto-fallback, L1-3 Predefined FSE fast hash, L4-9 custom FSE + 11-bit HUF + Repeat_Mode)
│   ├── lz4/
│   │   └── lz4_codec.npk                # PORT-CMP-10: CVE-2021-3520-proof LZ4 Block (last-5-lit / 12-B tail rules) & LZ4 Frame (`0x184D2204`, `XXH32` header/block/content checksums) dec/enc
│   ├── api/
│   │   └── npkcompress_api.npk          # PORT-CMP-11: Unified streaming & one-shot facade + drop-in `PORT-IMG-03` (`npkimg`) & `PORT-SHAPE-03` (`npktext-shape`) exports!
│   ├── seed/
│   │   └── npkcompress_seed.npk            # Phase-0 executable contract & NIKOS proof harness
│   └── bin/
│       └── npkcompress_cli.npk          # Standalone transcode / verify / benchmark CLI (`deflate`, `zlib`, `gzip`, `lzw`, `brotli`, `zstd`, `lz4`)
└── tests/
    ├── check_npkcompress_plan.py        # Contract, port, and zero-collision track checker
    ├── differential_corpus_oracle.py    # 0-byte-diff round-trip & cross-oracle harness vs zlib 1.4, libdeflate, google/brotli 1.2.1, zstd 1.6.0, lz4 (Silesia, Canterbury, WOFF2, PngSuite)
    └── cve_zipbomb_fuzzer.py            # Regression suite for CVE-2026-28920, CVE-2026-111497, CVE-2022-37434, CVE-2018-25032, CVE-2021-3520, RUSTSEC-2026-0344, 42.zip/Fifield bombs & ZForge edge trees
```

### 3.2 Frozen 11-Port Contract Table (`PORT-CMP-01..11`)

| Port ID | Subsystem Boundary | Owner WP | Contract Surface (`src/` Path) | Downstream Consumers |
| :--- | :--- | :--- | :--- | :--- |
| `PORT-CMP-01` | Core `int64` Handles, `CompressLimits`, `TickBudget`, `StepOutcome`, `CmpStatus`, `CompressSession` | `WP-01` | `src/contracts/{handles,stream_types,errors}.npk`, `src/session/cmp_session.npk` | All tracks, `npkimg`, `npktext-shape`, `npkgui` |
| `PORT-CMP-02` | 64-Bit Forward LSB `BitIo`, Zstd Sentinel `BackwardBitReader`, and Zero-Init `RingWindow` (`window_have`) | `WP-03` | `src/session/{bit_io,ring_window}.npk` | DEFLATE, LZW, Brotli, Zstd, LZ4 |
| `PORT-CMP-03` | Pure-Integer Checksums: `Adler-32` (`NMAX=5552`), Slice-by-8 `CRC-32` IEEE, `CRC-16`, `XXH32`, `XXH64` | `WP-05` | `src/checksum/{adler_crc32,xxhash}.npk` | `zlib`, `gzip`, `Zstd`, `LZ4`, `npkimg` (`PORT-IMG-03`) |
| `PORT-CMP-04` | Sans-I/O RFC 1951 `Inflate` Engine (`ENOUGH` `852`/`592` Kraft Tables + 64-Bit Fast Loop + Tail FSM) | `WP-07` | `src/deflate/{huff_tables,inflate}.npk` | `zlib`/`gzip`, `npkimg`, `npktext-shape` |
| `PORT-CMP-05` | RFC 1951 `Deflate` Encoder (Levels `0..9` + `fdeflate`-Style Fast PNG Mode + Package-Merge 15-Bit Trees) | `WP-09` | `src/deflate/deflate_enc.npk` | `zlib`/`gzip`, `npkimg` PNG export |
| `PORT-CMP-06` | RFC 1950 `zlib` (`CINFO<=7`, `FDICT`) & RFC 1952 `gzip` (Bounded Headers + Multi-Member Cap) | `WP-10` | `src/deflate/zlib_gzip.npk` | `npkimg` (`IDAT`/`iCCP`), `npktext-shape` (`WOFF1`/`SVG `) |
| `PORT-CMP-07` | Unified 4096-Slot 12-Bit `LZW` Codec (`GIF` LSB Deferred-Clear & `TIFF`/`PDF` MSB `early_change`) | `WP-12` | `src/lzw/lzw_codec.npk` | `npkimg` (`GIF87a`/`89a`, `sbix` TIFF; replaces the stand-in decoder of `npkimg` `WP-15`) |
| `PORT-CMP-08` | **RFC 7932 `Brotli`** Streaming Decoder (`122,784`-B Dict + 121 Transforms) & Levels `0..6` Encoder | `WP-17` | `src/brotli/{static_dict,brotli_prefix_ctx,brotli_dec,brotli_enc}.npk` | `npktext-shape` (`WOFF2` fonts, `PORT-SHAPE-03`) |
| `PORT-CMP-09` | **RFC 8878 `Zstandard`** Streaming Decoder (`FSE`+`HUF`, `rep1..3` `ll==0`, Dicts) & Levels `1..9` Encoder | `WP-21` | `src/zstd/{fse_huf,zstd_dec,zstd_enc}.npk` | `npkgui` asset packs, `npkg` packages |
| `PORT-CMP-10` | Ultra-Fast `LZ4` Block & Frame (`0x184D2204` + `XXH32`) Decoder & Encoder (`CVE-2021-3520` Proof) | `WP-23` | `src/lz4/lz4_codec.npk` | `npkterm` cold scrollback, `npkvideo` `QOI+LZ4` recorder (and `npktest-ui` `.npkreplay` through it), `npkgui` glyph/atlas RAM cache, `npkdb` |
| `PORT-CMP-11` | Unified Facade & Drop-In `PORT-IMG-03` / `PORT-SHAPE-03` Adapter Surface | `WP-24` | `src/api/npkcompress_api.npk` | `npkimg`, `npktext-shape`, `npkgui`, `npkg` |

---

## 4. Deep Technical Specifications, RFC Edge Cases & CVE Defenses

### 4.1 Universal Sans-I/O Streaming Contract & Anti-Bomb Firewall (`PORT-CMP-01..02`)

```nitpick
#[derive(Copy)]
pub enum:FlushMode = {
    NoFlush;
    SyncFlush;
    Finish;
};

#[derive(Copy)]
pub enum:StepStatus = {
    NeedsMoreInput;    // All available `src` consumed; provide next input chunk
    HasMoreOutput;     // `dst` filled; flush `dst` and call `step` again
    StreamDone;        // Frame/stream and trailing checksum verified cleanly!
    ErrFailed;         // Inspect `outcome.err` (`CmpStatus.*`) — zero panics/traps
};

#[derive(Copy)]
pub struct:StepOutcome = {
    StepStatus:status;
    CmpStatus:err;
    int64:bytes_read;
    int64:bytes_written;
    int64:total_in;
    int64:total_out;
};
```

- **Anti-Bomb Budget Enforcement on Every `step()`**:
  1. **Hard Output Ceiling (`max_output_bytes`)**: Checked *before* writing literals or executing an LZ77 match copy (`remaining_out_budget = lim.max_output_bytes - st.total_out`). For PNG `IDAT` (`npkimg`), `max_output_bytes` is set to the exact `IHDR` filtered image byte size; `1` extra decompressed byte immediately returns `CmpStatus.ErrOutputLimitExceeded`.
  2. **Dynamic Expansion-Ratio Guard (`max_expansion_ratio`)**: Once `st.total_out >= 65536i64` (grace threshold for tiny headers), if `(lim.max_expansion_ratio > 0i64) && (st.total_out > (st.total_in + 1i64) * lim.max_expansion_ratio)`, abort with `CmpStatus.ErrCompressionBombDetected` (neutralizing `42.zip`, Fifield overlapping bombs, and `1032:1` DEFLATE / `>10000:1` Brotli/Zstd zero-run bombs on untrusted inputs).
  3. **Pre-Allocation Window Cap (`max_window_bytes`)**: Rejects `zlib` `CINFO > 7` (`> 32 KiB`), caps Brotli `WBITS` (`<= min(16 MiB, lim.max_window_bytes)`—rejecting non-RFC Large-Window Brotli unless explicitly raised), and caps Zstd `Window_Descriptor` (`<= lim.max_window_bytes`, defaulting to `16 MiB` for GUI assets, because a `Window_Descriptor` byte can ask for up to `3.75 TB`). The window cap alone does not stop **`RUSTSEC-2026-0344`**; the per-block output cap in Section 4.6 does.
- **`CVE-2026-28920` Uninitialized-Window Leak Elimination (`ring_window.npk`)**:
  - `RingWindow` stores `{ int64:arena_off; int64:cap_mask; int64:write_pos; int64:window_have; }`.
  - On `ring_reset`, the backing `cap` (`2^k`) bytes are zero-filled **and** `window_have = 0i64`. Every `ring_copy_match(dist, copy_len)` enforces `(dist <= 0i64) || (dist > rw.window_have) -> CmpStatus.ErrDistanceBeforeWindowStart`. Fast `dist == 1` (`memset` byte replication) and `2 <= dist < 16` (repeating pattern pre-expanded into a 16-byte register/stack lane) execute only after `dist <= rw.window_have` succeeds.

### 4.2 Pure-Integer High-Throughput Checksums (`PORT-CMP-03`, `WP-04..05`)

1. **`Adler-32` (`RFC 1950 §2.2 & §9`)**:
   - `MOD_ADLER = 65521u64`, `NMAX = 5552i64`. Processes input in `5552`-byte blocks (unrolled 16 bytes/iter in `uint64` / `uint32` without a single division inside the inner loop, taking `% 65521u64` only once every `5552` bytes!). Verified against `"abc" -> 0x024D0127` in our Phase-0 seed.
2. **Slice-by-8 IEEE 802.3 `CRC-32` (`RFC 1952 §8`, Reflected Poly `0xEDB88320`)**:
   - Precomputes `CRC32_SLICE8: fixed uint32[2048]` (`8 * 256` entries = `8 KiB` RODATA). Processes 8 bytes per loop iteration using pure `uint32` table XORs (`0` `wildx`, `0` inline assembly, matching `zlib-rs 0.6.9`'s word-table design). Verified against `"123456789" -> 0xCBF43926` in our Phase-0 seed. Also provides `crc16_gzip_fhcrc(crc32_val) = (crc32_val & 65535u32) =>! uint16`.
3. **`XXH64` (`RFC 8878 §3.1.1`) & `XXH32` (`LZ4 Frame`)**:
   - Exact `PRIME64_1 = 11400714785074694791u64` (`0x9E3779B185EBCA87`), `PRIME64_2 = 14029467366897019727u64` (`0xC2B2AE3D27D4EB4F`), `PRIME64_3 = 1609587929392839161u64` (`0x165667B19E3779F9`), `PRIME64_4 = 9650029242287828579u64` (`0x85EBCA77C2B2AE63`), `PRIME64_5 = 2870177450012600261u64` (`0x27D4EB2F165667C5`), using wrapping `add64` / `mul64` (`((a => uint128) * (b => uint128)) =>! uint64`) and `rotl64`.
   - `zstd_content_checksum(xxh64_digest) = (xxh64_digest & 4294967295u64) =>! uint32` (stored little-endian at end of frame per RFC 8878 §3.1.1).

### 4.3 DEFLATE, `zlib` & `gzip` (`PORT-CMP-04..06`, `WP-06..10`)

- **Exact RFC 1951 Edge-Case Matrix (ZForge / Wuffs Conformance)**:
  - **Stored blocks (`BTYPE=00`)**: Discard remaining `< 8` bits in bit-buffer to byte boundary; verify `(len_u16 ^ nlen_u16) == 65535u16` (verified in Phase-0 seed).
  - **Dynamic Huffman (`BTYPE=10`)**:
    - `HLIT = read_bits(5) + 257` and `HDIST = read_bits(5) + 1`: **reject `HLIT > 286` or `HDIST > 30`** at header parse (a dynamic block defines at most lit/len symbols `0..285` and distance symbols `0..29`). The Fixed (`BTYPE=01`) tables do assign codes to lit/len `286, 287` and distance `30, 31`: mark those entries `ILLEGAL_SYM_FLAG` so decoding them from the bitstream aborts immediately with `ErrInvalidDeflateSymbol`!
    - **Cross-Alphabet RLE Carry**: Decode `HLIT + HDIST` code lengths into a single contiguous `lens[318]` array so a code-length RLE instruction (`16`, `17`, `18`) starting at the end of `HLIT` legally carries across into `HDIST` (checking `idx + repeat_count <= hlit + hdist`). Reject `sym == 16` at `idx == 0` (`ErrRepeatWithNoPrevCodeLen`).
    - **Empty / Single-Symbol Trees (RFC 1951 §3.2.7)**: All-zero distance lengths (normally `HDIST == 1` with `dist_len[0] == 0`) are **valid** and mean the block holds *only* literals and `EOB` (`256`): mark the distance table `dist_empty = true` so any match symbol cleanly returns `ErrDistanceInLiteralOnlyBlock`. A single distance code of length `1` (incomplete Kraft sum `0.5`) is also **valid, and matches use it**: bit `0` decodes to that symbol, bit `1` is the unused code and returns `ErrInvalidDeflateSymbol`. The lit/len alphabet gets the same exemption for one code of length `1` (a block holding only `EOB`), as in zlib `inftrees.c`; every other incomplete set, and any incomplete code-length code, is rejected.
    - **Fast Combined Lookup Table (`fdeflate` / `libdeflate` Hybrid)**: Use a `9`-bit (`512`-entry) primary lit/len table and a `6`-bit (`64`-entry) primary distance table, with subtables up to `15` bits. The frozen `ENOUGH` sizes `852` / `592` are the maxima for exactly these roots (a `10`-bit lit/len root would need `1332`). Lit/len entries pack `(symbol_or_base_len: 16, extra_bits: 4, total_bits: 5, flags: 7)` into one `uint32` word, paired with a `64`-bit LSB bit-accumulator (`bitbuf: uint64`, `bitcnt: int32`) refilled via 8-byte unaligned-safe LE load whenever `src_rem >= 8 && dst_rem >= 258`.
- **Disjoint-Buffer `Deflate` Encoder (`PORT-CMP-05`)**:
  - Separate `sym_arena: uint32[]` (packing literal or `(len, dist)`) and `bit_out_arena: uint8[]` (**eliminates CVE-2018-25032**).
  - **Level 0**: Stored `65,535`-byte blocks.
  - **Level 1 (`FastPng` / `FastGen`)**: Single-pass 32K 4-byte multiplicative hash table (`(u32_val *% 506832829u32) >> 17u32`, multiplier `0x1E35A7BD`; plain `*` would trap) emitting dynamic Huffman via iterative **Katajainen / Package-Merge 15-bit length-limited canonical code construction** (`0` heap allocations, `0` tree-overflow past 15 bits!).
  - **Levels 4–9**: Hash-head + `32,768`-slot prev-chain lazy matching (`nice_len`, `max_chain` scaled by level) with block-splitting heuristic every `16,384` symbols.
- **`zlib` (RFC 1950) & `gzip` (RFC 1952) (`PORT-CMP-06`)**:
  - `zlib`: Enforce `(cmf & 0x0F) == 8`, `(cmf >> 4) <= 7`, `((cmf << 8) | flg) % 31 == 0`, optional `FDICT` 4-byte Adler-32 match against caller-supplied preset dictionary, and big-endian trailing 4-byte `Adler-32`.
  - `gzip`: Enforce `1F 8B 08`, reserved `FLG & 0xE0 == 0`, bounded `FEXTRA`/`FNAME`/`FCOMMENT` (`<= lim.max_header_bytes`, **eliminating CVE-2022-37434**), optional `FHCRC` 16-bit header CRC, trailing little-endian `CRC-32` + `ISIZE` (`total_member_out & 0xFFFFFFFF`), and concatenated multi-member loop capped at `lim.max_members`.

### 4.4 Unified 12-Bit `LZW` Engine (`PORT-CMP-07`, `WP-11..12`)

- Parameterized by `LzwConfig { BitOrder:bit_order; uint8:min_code_size; bool:early_change; bool:sub_block_framed; }`:
  - **`LzwMode.Gif`**: `LSB-first`, `min_code_size in 2..8`, `early_change = false`, `sub_block_framed = true`, **deferred `CLEAR` code enabled** (when `next_code == 4096`, keep decoding at 12 bits without inserting into `table[4096]` until `CLEAR` arrives).
  - **`LzwMode.Tiff` / `Pdf`**: `MSB-first`, `min_code_size = 8` (`9`-bit start, `CLEAR = 256`, `EOI = 257`), `early_change = true` (TIFF 6.0 / default PDF: the decoder bumps the bit width when its next free slot `next_code == (1 << code_bits) - 1`, against `== (1 << code_bits)` for GIF; the encoder's table runs one entry ahead of the decoder's, so its test is one higher in both modes), `sub_block_framed = false`.
  - Uses a flat `4096`-entry `{ uint16:prefix; uint8:first_byte; uint8:last_byte; uint16:str_len; }` table and iterative `4096`-byte reverse-output stack (`0` recursion, handles `KwKwK` `code == next_code` special case with explicit `prev_code != NO_LZW_CODE` validation!).

### 4.5 IETF RFC 7932 `Brotli` for `WOFF2` & Web Assets (`PORT-CMP-08`, `WP-13..17`)

- **Why Full RFC 7932 Is Mandatory**: `W3C WOFF 2.0` (`npktext-shape` `PORT-SHAPE-03`) compresses the data of all font tables as a single RFC 7932 Brotli payload (`CompressedFontData`; the table directory in front of it is not compressed). Any subset decoder lacking context maps, complex 704-command tables, or the `122,784`-byte static dictionary fails on valid Google Fonts `.woff2` files.
- **Verified Static Dictionary Integrity (`tools/gen_brotli_static_dict.py` -> `src/brotli/static_dict.npk`)**:
  - Generates the exact **`122,784`-byte** RFC 7932 Appendix A static dictionary as `pub fixed uint8[122784]:BROTLI_STATIC_DICT` and asserts at generation & test time:
    - **Byte length**: `122,784` (`ndbits[4..24]` word-length partitions).
    - **IEEE CRC-32**: **`0x5136CB04`** (RFC 7932 Appendix A normative check).
    - **SHA-256**: **`20e42eb1b511c21806d4d227d07e5dd06877d8ce7b3a817f378f313653f35c70`** (verified via Nitpick's own `lib/nhash.npk`!).
  - Implements all **121 Appendix B word transforms** (`Identity`, `OmitLast1..9`, `OmitFirst1..9`, `FermentFirst` / `FermentAll` UTF-8 1/2/3-byte XOR rule per RFC 7932 §8 (uppercasing), plus prefix/suffix string table) into a bounded `38`-byte transform scratch buffer (RFC 7932 §8: `24`-byte word + at most `13` added bytes + a terminating zero).
- **Meta-Block & Prefix-Code Safety (`CVE-2026-111497` & `CVE-2020-8927` Elimination)**:
  - Parse `WBITS` (`10..24` -> `(1 << WBITS) - 16` bytes; reject `0x11` Large-Window extension unless `lim.allow_large_window`), `ISLAST`, `ISLASTEMPTY`, `MNIBBLES` (`4..6` nibbles -> `MLEN - 1`, or bit pattern `11` = `0` nibbles, the metadata skip block), and `ISUNCOMPRESSED`.
  - Pre-check `MLEN` and window budget against `CompressLimits` *before* allocating or decoding; **every** decode step propagates its `CmpStatus` via `relay`. `CVE-2026-111497` is the case to keep apart: a block switch in a category that has only one block type (`NBLTYPESx == 1`) is a format error, and must never come back as `NeedsMoreInput`.
  - Exact RFC 7932 §3.5 complex prefix code RLE rule: consecutive `16` codes (repeat previous non-zero length, `8` if there is none yet) replace the repeat count with `((prev_rep - 2) << 2) + (3..6)` (`17` similarly gives `((prev_rep - 2) << 3) + (3..10)` zeros, and `16` followed by `17` resets the accumulator!), requiring exact Kraft sum **`32768`** (`1 << 15`).
  - Full 3-category block-type/block-count switching (Literal `256`, Insert-and-Copy `704`, Distance), `RLE0` + `IMTF` context maps, `LSB6`/`MSB6`/`UTF8`/`Signed` 64-context LUTs, and 4-entry recent-distance ring buffer (`d[-1]..d[-4]`, initial `4, 11, 15, 16`! Note RFC 7932 §4 initializes the 4-distance ring buffer to `16, 15, 11, 4` from oldest to newest so `d[-1]=4, d[-2]=11, d[-3]=15, d[-4]=16`!) + `NPOSTFIX`/`NDIRECT` extra bits + static dictionary trigger when `distance > max_allowed_backward_dist` (`min(window_size, total_out)`).

### 4.6 IETF RFC 8878 `Zstandard` & `LZ4` (`PORT-CMP-09..10`, `WP-18..23`)

- **Exact RFC 8878 Zstandard Corner Cases Verified from `rfc8878.txt`**:
  - **Magic & Frames**: Standard frame `0xFD2FB528`, Skippable `0x184D2A50..0x184D2A5F`, Reserved `Frame_Header_Descriptor` bit 3 **must be `0`** (reject if `1` per §3.1.1.1.1.4!).
  - **Block Size Cap (`facebook/zstd#5128` Dec 2026 Errata)**: Every `Block_Header` validates `Block_Type != 3` and `Block_Size <= Block_Maximum_Size = min(Window_Size, 131072)`, and the **decompressed** size of every `Compressed_Block` is held to the same `Block_Maximum_Size`, checked before each literal and match copy (**`RUSTSEC-2026-0344`**: `ruzstd < 0.9.1` checked only the compressed size, so one block under `128 KB` expanded to gigabytes) (handling `Single_Segment_Flag == 1 && Frame_Content_Size == 0` where `Window_Size == 0` -> only `Block_Size == 0` `Last_Block` is legal!).
  - **Backward Bitstream Sentinel Guard**: Both 1-stream/4-stream `HUF` (`max_bits <= 11`) and `FSE` sequence streams locate the highest set `1` bit in their final byte (`last_byte == 0` -> immediate `ErrCorruptedBackwardBitstream`!) and track exact remaining bit count down to `0` so bit-refill underflow or trailing non-zero garbage bits are rejected cleanly.
  - **`Number_of_Sequences == 0` Rule (`facebook/zstd#1379`)**: When `seq_byte0 == 0`, there are `0` sequences, **no** compression-modes byte follows, `src_cursor` must equal `block_end` (`zeroSeq_extraneous.zst` rejected!), the entire Literals section is emitted directly as the block output, and `Repeated_Offset1..3` remain unchanged.
  - **FSE Accuracy-Log Caps (RFC 8878 §3.1.1.3.2)**: Enforce `accuracy_log <= 9` (`<= 512` states) for `Literals_Lengths` and `Match_Lengths`, and `accuracy_log <= 8` (`<= 256` states) for `Offsets` (`Predefined_Mode` uses `6`, `6`, `5` respectively).
  - **Repeat-Offset `literals_length == 0` Rule (RFC 8878 §3.1.1.5, Verified in Phase-0 Seed)**:
    - Initial history: `rep1 = 1, rep2 = 4, rep3 = 8` (updated only by `Compressed_Block`s; `Raw` and `RLE` blocks do **not** touch `rep1..3`!).
    - When `offset_value <= 3` and `literals_length == 0`, indices shift by `+1` so `offset_value == 3` resolves to **`rep1 - 1`**. If `rep1 == 1`, `rep1 - 1 == 0` is **corrupted** and MUST return `CmpStatus.ErrZeroZstdRepeatOffset` (proved `SAFE` in Section 7!).
  - **Trailing Content Checksum**: When `Content_Checksum_Flag == 1`, verify low 32 bits LE of `XXH64(decoded_frame_bytes, 0u64)`.
- **`LZ4` Block & Frame (`PORT-CMP-10`, `CVE-2021-3520` Proof)**:
  - All varint length chains (`byte == 255` accumulation) accumulate in `int64` capped immediately against `lim.max_output_bytes - out_pos` (preventing 32-bit signed overflow / `CVE-2021-3520`!).
  - Rejects `offset == 0`, `offset > window_have`, and non-final sequences violating the LZ4 end-of-block rule, and validates `XXH32` descriptor (`(xxh32 >> 8) & 0xFF`), block, and content checksums in Frame mode (`0x184D2204`).

---

## 5. Master Granular Execution Plan (`26` WPs, `11` Ports, `22` Acceptance Gates)

### 5.1 Execution Topologies: 5-Way Parallel Swarm OR Single-Writer Linear Duet

- **Stage 0 (`WP-00..WP-03`, Sequential)**: Build/NIKOS scripts, frozen `PORT-CMP-01..02` contracts, `CompressSession` arena, 64-bit forward/backward `BitIo`, zero-init `RingWindow`, and NIKOS-verified Phase-0 seed.
- **Stages 1–3 (`WP-04..WP-23`, 5 Zero-Collision Parallel Worker Tracks `A..E`)**:
  - **Track A (`src/checksum/*`)**: `WP-04..WP-05` (`PORT-CMP-03` `Adler-32`, Slice-by-8 `CRC-32` / `CRC-16`, `XXH32` & `XXH64`).
  - **Track B (`src/deflate/*`)**: `WP-06..WP-10` (`PORT-CMP-04..06` RFC 1951 `Inflate` & `Deflate` L0–9 + RFC 1950 `zlib` + RFC 1952 `gzip`).
  - **Track C (`src/lzw/*`, `src/lz4/*`)**: `WP-11..WP-12`, `WP-22..WP-23` (`PORT-CMP-07` unified GIF/TIFF 12-bit `LZW` + `PORT-CMP-10` `LZ4` Block & Frame).
  - **Track D (`tools/*`, `src/brotli/*`)**: `WP-13..WP-17` (`PORT-CMP-08` RFC 7932 `Brotli` `122,784`-B dictionary generator, streaming decoder for `WOFF2`, and L0–6 encoder).
  - **Track E (`src/zstd/*`)**: `WP-18..WP-21` (`PORT-CMP-09` RFC 8878 `Zstandard` FSE/HUF engine, streaming frame/dict decoder, and L1–9 encoder).
- **Stage 4 (`WP-24..WP-25`, Convergence)**: Unified `npkcompress_api.npk` exporting `PORT-IMG-03` (`npkimg`) & `PORT-SHAPE-03` (`npktext-shape`) adapters + `npkcompress_cli.npk`, multi-oracle differential sweep (`Silesia`, `Canterbury`, `PngSuite`, Google Fonts `.woff2`, `zstd` `decodecorpus`/golden errors), CVE/zip-bomb suite, and NIKOS `SAFE` signoff.

### 5.2 Master Work-Package Table (`WP-00..WP-25`)

| WP ID | Stage / Track | Model Tier | Owned Paths (Zero Collision) | Ports (`Consumes -> Provides`) | Granular Deliverable & Verification Gate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `WP-00` | `Stage 0` | `TIER-S` | `nitpick.toml`, `scripts/build.sh`, `scripts/verify_seed.sh`, `scripts/verify_nikos.sh`, `tests/check_npkcompress_plan.py` | `NONE -> NONE` | Out-of-tree `npkc --extra-picky=no-wildx` builder + SROA->`ikos-pp`->`ikos-analyzer` NIKOS script + port/track plan checker (`AT-CMP-01`, `AT-CMP-02`). |
| `WP-01` | `Stage 0` | `TIER-M` | `src/contracts/handles.npk`, `src/contracts/stream_types.npk`, `src/contracts/errors.npk`, `src/session/cmp_session.npk`, `src/seed/npkcompress_seed.npk` | `NONE -> PORT-CMP-01` | Frozen `int64` handles, `CompressLimits`, `TickBudget`, `StepOutcome`, `CmpStatus`, `CompressSession` arena, and NIKOS-verified Phase-0 seed (`AT-CMP-01..03`). |
| `WP-02` | `Stage 0` | `TIER-M` | `src/session/bit_io.npk` | `PORT-CMP-01 -> NONE` | 64-bit LSB-first forward `BitReader`/`BitWriter` + sentinel-checked RFC 8878 `BackwardBitReader` (`AT-CMP-04`). |
| `WP-03` | `Stage 0` | `TIER-M` | `src/session/ring_window.npk` | `PORT-CMP-01 -> PORT-CMP-02` | Pre-zeroed `RingWindow` enforcing `1 <= dist <= window_have` (**CVE-2026-28920** proof) + fast `dist == 1` / `dist < 16` pattern copy (`AT-CMP-04`). |
| `WP-04` | `Stage 1 / Track A` | `TIER-M` | `src/checksum/adler_crc32.npk` | `PORT-CMP-01 -> NONE` | `NMAX=5552` deferred-modulo `Adler-32` + `8 KiB` slice-by-8 IEEE 802.3 `CRC-32` (`0xEDB88320`) + `CRC-16` (`FHCRC`) (`AT-CMP-05`). |
| `WP-05` | `Stage 1 / Track A` | `TIER-M` | `src/checksum/xxhash.npk` | `PORT-CMP-01 -> PORT-CMP-03` | Exact 4-lane `XXH64` (`PRIME64_1..5` + Zstd low-32 LE helper) & `XXH32` (`LZ4` descriptor/block/content helper) (`AT-CMP-05`). |
| `WP-06` | `Stage 1 / Track B` | `TIER-H` | `src/deflate/huff_tables.npk` | `PORT-CMP-01, PORT-CMP-02 -> NONE` | Kraft-completeness validator, combined 2-level decode tables (`9`/`6`-bit roots, `ENOUGH` `852`/`592`) + iterative 15-bit Katajainen package-merge tree builder (`AT-CMP-06`). |
| `WP-07` | `Stage 1 / Track B` | `TIER-H` | `src/deflate/inflate.npk` | `PORT-CMP-01, PORT-CMP-02 -> PORT-CMP-04` | Sans-I/O RFC 1951 streaming inflater: 64-bit fast loop + boundary FSM, cross-alphabet RLE carry, empty-dist tree, illegal `286/287/30/31` guard (`AT-CMP-06`, `AT-CMP-07`). |
| `WP-08` | `Stage 2 / Track B` | `TIER-H` | `src/deflate/deflate_enc.npk` (Part 1: L0–L3 & FastPng) | `PORT-CMP-01, PORT-CMP-02, PORT-CMP-04 -> NONE` | Disjoint-buffer (**CVE-2018-25032** proof) Stored L0, `fdeflate`-style ultra-fast PNG L1, and greedy hash-table L2–3 RFC 1951 encoder (`AT-CMP-08`). |
| `WP-09` | `Stage 2 / Track B` | `TIER-H` | `src/deflate/deflate_enc.npk` (Part 2: L4–L9 Lazy) | `PORT-CMP-01, PORT-CMP-02, PORT-CMP-04 -> PORT-CMP-05` | 32K hash-chain lazy matcher (Levels 4–9) with dynamic block splitting & 15-bit package-merge dynamic Huffman emission (`AT-CMP-08`). |
| `WP-10` | `Stage 2 / Track B` | `TIER-M` | `src/deflate/zlib_gzip.npk` | `PORT-CMP-01..05 -> PORT-CMP-06` | RFC 1950 `zlib` (`CINFO<=7`, `FDICT`) & RFC 1952 `gzip` (**CVE-2022-37434**-safe bounded headers, `FHCRC`, `ISIZE`, multi-member cap) dec/enc (`AT-CMP-09`). |
| `WP-11` | `Stage 1 / Track C` | `TIER-M` | `src/lzw/lzw_codec.npk` (Part 1: Decoder) | `PORT-CMP-01, PORT-CMP-02 -> NONE` | Iterative 4096-slot 12-bit LZW decoder: GIF LSB sub-blocks w/ deferred `CLEAR`, TIFF/PDF MSB w/ `early_change`, `KwKwK` safety (`AT-CMP-10`). |
| `WP-12` | `Stage 1 / Track C` | `TIER-M` | `src/lzw/lzw_codec.npk` (Part 2: Encoder) | `PORT-CMP-01, PORT-CMP-02 -> PORT-CMP-07` | Open-addressed hash-trie 4096-slot LZW encoder for GIF89a sub-blocks and TIFF MSB streams (`AT-CMP-10`). |
| `WP-13` | `Stage 1 / Track D` | `TIER-M` | `tools/gen_brotli_static_dict.py`, `src/brotli/static_dict.npk` | `PORT-CMP-01, PORT-CMP-03 -> NONE` | SHA-256 (`20e42eb1..53f35c70`) & CRC-32 (`0x5136cb04`) verified `122,784`-B RFC 7932 Appendix A RODATA dictionary + 121 Appendix B word transforms (`AT-CMP-11`). |
| `WP-14` | `Stage 2 / Track D` | `TIER-H` | `src/brotli/brotli_prefix_ctx.npk` | `PORT-CMP-01, PORT-CMP-02 -> NONE` | RFC 7932 simple (`1..4`) & complex (`0..17` accumulated `16`/`17` RLE) Kraft-`32768` prefix codes, `RLE0`+`IMTF` context maps, 4 context LUTs, 704 Insert-Copy LUT (`AT-CMP-12`). |
| `WP-15` | `Stage 2 / Track D` | `TIER-H` | `src/brotli/brotli_dec.npk` (Part 1: Meta-Blocks) | `PORT-CMP-01, PORT-CMP-02 -> NONE` | Sans-I/O RFC 7932 meta-block header, uncompressed/metadata blocks, and 3-category block-type/block-count switch decoder (`AT-CMP-12`, `AT-CMP-13`). |
| `WP-16` | `Stage 3 / Track D` | `TIER-H` | `src/brotli/brotli_dec.npk` (Part 2: Dist & Dict) | `PORT-CMP-01, PORT-CMP-02 -> NONE` | 4-distance ring (`16,15,11,4`), `NPOSTFIX`/`NDIRECT` distance decoder, static-dictionary transform trigger, and **CVE-2026-111497**-proof block-switch status handling (`AT-CMP-13`). |
| `WP-17` | `Stage 3 / Track D` | `TIER-H` | `src/brotli/brotli_enc.npk` | `PORT-CMP-01, PORT-CMP-02 -> PORT-CMP-08` | Deterministic RFC 7932 Brotli encoder (Levels 0–6: uncompressed meta-blocks, hash-table LZ77 + static-dict word matcher + canonical prefix emission) (`AT-CMP-14`). |
| `WP-18` | `Stage 2 / Track E` | `TIER-H` | `src/zstd/fse_huf.npk` | `PORT-CMP-01, PORT-CMP-02 -> NONE` | RFC 8878 §4 FSE (tANS) table parser/builder (`LL<=9`, `OF<=8`, `ML<=9` + Predefined `6/5/6`) & 11-bit 1-stream/4-stream backward `HUF` literal codec (`AT-CMP-15`). |
| `WP-19` | `Stage 2 / Track E` | `TIER-H` | `src/zstd/zstd_dec.npk` (Part 1: Frames & Blocks) | `PORT-CMP-01..03 -> NONE` | RFC 8878 frame (`0xFD2FB528`) & skippable parser, window cap, `Block_Size` and decompressed block size `<= min(Window, 128 KiB)` (`zstd#5128`, **RUSTSEC-2026-0344**), Raw/RLE/Literals decoding (`AT-CMP-15`, `AT-CMP-16`). |
| `WP-20` | `Stage 3 / Track E` | `TIER-H` | `src/zstd/zstd_dec.npk` (Part 2: Sequences & Dicts) | `PORT-CMP-01..03 -> NONE` | `zeroSeq` rule (`zstd#1379`), FSE sequence executor, `rep1..3` (`1,4,8`) `ll==0` resolver, `0xEC30A437` formatted dicts, and `XXH64` low-32 checksum check (`AT-CMP-16`). |
| `WP-21` | `Stage 3 / Track E` | `TIER-H` | `src/zstd/zstd_enc.npk` | `PORT-CMP-01..03 -> PORT-CMP-09` | Tiered RFC 8878 Zstd encoder: Raw/RLE incompressible fallback, L1–3 Predefined FSE fast hash, L4–9 custom FSE + 11-bit HUF + `Repeat_Mode` (`AT-CMP-17`). |
| `WP-22` | `Stage 2 / Track C` | `TIER-M` | `src/lz4/lz4_codec.npk` (Part 1: LZ4 Block) | `PORT-CMP-01, PORT-CMP-02 -> NONE` | **CVE-2021-3520**-proof LZ4 Block decoder & fast 16-bit-hash encoder enforcing last-5-literal / 12-byte tail rules (`AT-CMP-18`). |
| `WP-23` | `Stage 2 / Track C` | `TIER-M` | `src/lz4/lz4_codec.npk` (Part 2: LZ4 Frame) | `PORT-CMP-01..03 -> PORT-CMP-10` | LZ4 Frame (`0x184D2204`) & skippable streaming decoder/encoder with `XXH32` descriptor, block, and content checksum verification (`AT-CMP-18`). |
| `WP-24` | `Stage 4` | `TIER-M` | `src/api/npkcompress_api.npk`, `src/bin/npkcompress_cli.npk` | `PORT-CMP-01..10 -> PORT-CMP-11` | Unified auto-detecting streaming/one-shot facade, exact `PORT-IMG-03` (`npkimg`) & `PORT-SHAPE-03` (`npktext-shape`) adapter exports, and CLI (`AT-CMP-19`, `AT-CMP-20`). |
| `WP-25` | `Stage 4` | `TIER-H` | `tests/differential_corpus_oracle.py`, `tests/cve_zipbomb_fuzzer.py` | `PORT-CMP-01..11 -> NONE` | Full differential sweep (`Silesia`, `Canterbury`, `PngSuite`, Google Fonts `.woff2`, `zstd` golden tests), CVE/zip-bomb fuzzer, `npkc --obligations` & NIKOS `SAFE` signoff (`AT-CMP-21`, `AT-CMP-22`). |

---

## 6. Machine-Checkable Acceptance Gates (`AT-CMP-01..22`)

| Gate ID | Stage | Concrete Pass / Fail Verification Criterion |
| :--- | :--- | :--- |
| `AT-CMP-01` | `Stage 0` | `scripts/verify_seed.sh` compiles `src/seed/npkcompress_seed.npk` (`--extra-picky=no-wildx`) to zero-libc static ELFs with `-O0 == -O2` exit `0`. |
| `AT-CMP-02` | `Stage 0` | `check_npkcompress_plan.py` verifies `0` file collisions across Tracks `A..E` and 100% port ownership parity across `WP-00..WP-25`. |
| `AT-CMP-03` | `Stage 0` | NIKOS (`SROA -> ikos-pp -> ikos-analyzer`) proves `npk.npkcompress_seed.nikos_proof_harness` `SAFE` (`0` unsafe checks, `0` warnings). |
| `AT-CMP-04` | `Stage 0` | `RingWindow` rejects `dist > window_have` across 1-byte and 4-KiB chunked streaming boundaries (**CVE-2026-28920** regression), leaking `0` uninitialized bytes. |
| `AT-CMP-05` | `Stage 1` | `Adler-32`, Slice-by-8 `CRC-32`, `XXH32`, and `XXH64` match Python `zlib` / `xxhash` bit-for-bit across `0 B..10 MiB` alignments (`0..15`-byte offsets). |
| `AT-CMP-06` | `Stage 1` | `huff_tables.npk` passes Mark Adler's worst-case `ENOUGH` (`852`/`592`) tree vectors (**CVE-2005-1849**) and rejects oversubscribed Kraft trees before writing a single table slot. |
| `AT-CMP-07` | `Stage 1` | `inflate.npk` passes 100% of Wuffs DEFLATE vectors + ZForge edge vectors (`LEN != ~NLEN`, cross-alphabet `HLIT->HDIST` RLE carry, empty distance tree, illegal `286/287/30/31` bitstream codes). |
| `AT-CMP-08` | `Stage 2` | `deflate_enc.npk` Levels `0..9` + `FastPng` round-trip **0-byte-diff** through both `npkcompress` and C `zlib 1.4` / `libdeflate` across all 12 Silesia & 11 Canterbury files (`0` `-O0` vs `-O2` output drift, **CVE-2018-25032** distant-match stress pass). |
| `AT-CMP-09` | `Stage 2` | `zlib_gzip.npk` rejects `CINFO > 7`, bad `% 31` `FCHECK`, mismatched `Adler-32`/`CRC-32`/`ISIZE`/`FHCRC`, and **CVE-2022-37434** oversized `FEXTRA` headers; decodes `PngSuite` `z00`/`z03`/`z06`/`z09` 100%. |
| `AT-CMP-10` | `Stage 1` | `lzw_codec.npk` round-trips 0-byte-diff in both GIF89a LSB sub-block mode (including 4096-full deferred-`CLEAR` streams) and TIFF 6.0 MSB `early_change` mode. |
| `AT-CMP-11` | `Stage 1` | `static_dict.npk` equals `122,784` bytes with IEEE CRC-32 `0x5136CB04` and SHA-256 `20e42eb1b511c21806d4d227d07e5dd06877d8ce7b3a817f378f313653f35c70`, and all 121 Appendix B transforms match `google/brotli` 1.2.1 byte-for-byte. |
| `AT-CMP-12` | `Stage 2` | Brotli prefix/context engine passes RFC 7932 §3.5 accumulated `16`/`17` repeat vectors, Kraft-`32768` checks, and `RLE0`+`IMTF` context map decoding. |
| `AT-CMP-13` | `Stage 3` | `brotli_dec.npk` decodes `100%` of `google/brotli/tests/testdata/*` **0-byte-diff**, rejects **CVE-2026-111497** invalid block-switch streams with a format error, and holds every length in `int64` (**CVE-2020-8927** needed chunks above `2 GiB`). |
| `AT-CMP-14` | `Stage 3` | `brotli_enc.npk` Levels `0..6` round-trip **0-byte-diff** through both `brotli_dec.npk` and C `google/brotli` 1.2.1 across Canterbury & Silesia slices. |
| `AT-CMP-15` | `Stage 2` | Zstd `FSE` & 1-stream/4-stream backward `HUF` enforce `accuracy_log` caps (`9/8/9` & `11`-bit `HUF`) and reject `0x00` missing-sentinel backward bitstreams. |
| `AT-CMP-16` | `Stage 3` | `zstd_dec.npk` decodes `100%` of `facebook/zstd` `decodecorpus` (including `0xEC30A437` dictionaries & `rep1..3` `ll==0` shifts) **0-byte-diff**, and rejects `golden-decompression-errors/*` (`zeroSeq_extraneous.zst`, `zstd#5128` block cap, **RUSTSEC-2026-0344** block-expansion bomb). |
| `AT-CMP-17` | `Stage 3` | `zstd_enc.npk` Levels `1..9` round-trip **0-byte-diff** through both `zstd_dec.npk` and C `zstd` 1.6.0 with verified low-32 `XXH64` content checksums. |
| `AT-CMP-18` | `Stage 2` | `lz4_codec.npk` Block & Frame (`0x184D2204`) round-trip **0-byte-diff** against C `lz4` across `< 12 B .. 16 MiB` inputs and reject **CVE-2021-3520** overflow & `offset == 0` payloads. |
| `AT-CMP-19` | `Stage 4` | **Cross-Repo `npkimg` Integration Gate (`PORT-IMG-03`)**: `npkcompress` plugs directly into `npkimg`'s PNG/APNG adapter with `1`B..`64`KiB streaming chunk fuzzing (`0` pixel diffs). |
| `AT-CMP-20` | `Stage 4` | **Cross-Repo `npktext-shape` `WOFF2` Gate (`PORT-SHAPE-03`)**: `npkcompress` decompresses `50+` real Google Fonts `.woff` (`zlib`) and `.woff2` (`Brotli`) static/variable Latin+CJK font payloads **0-byte-diff** vs `fontTools`/`woff2_decompress`. |
| `AT-CMP-21` | `Stage 4` | `cve_zipbomb_fuzzer.py` runs `42.zip`, Fifield `zbsm`/`zblg` streams, CVE PoCs, and `100,000` mutated bitstreams under `1`-byte streaming feed: `0` traps, `0` leaks, `0` `CompressLimits` escapes. |
| `AT-CMP-22` | `Stage 4` | Full `npkcompress` library compiles `--extra-picky=no-wildx` with `0` floating-point instructions in `.ll`, `0` recursion, `0` NIKOS definite unsafe checks/warnings, and discharged `npkc --obligations`. |

---

## 7. Live-Verified Phase-0 Seed (`src/seed/npkcompress_seed.npk`)

The following Phase-0 seed was compiled and verified live against `npkc` (`--extra-picky=no-wildx`, `35` obligation rows emitted, static zero-libc ELFs at `-O0` and `-O2` both exiting `0`) and NIKOS-clean (`SROA -> ikos-pp -> ikos-analyzer` with `var-pack-dbm-congruence`: **`69` checks: `44` ok, `25` unreachable, `0` errors, `0` warnings**). This covers the calls the harness makes with fixed arguments, not every input, and NIKOS does not model Nitpick traps such as `IntOverflow`; discharge `npkc --obligations` for those.

```nitpick
// Phase-0 Executable Seed & NIKOS Formal Soundness Harness for npkcompress (shaglama/npkcompress).
mod:npkcompress_seed;

pub fixed int64:DEFLATE_ENOUGH_LENS  = 852i64;
pub fixed int64:DEFLATE_ENOUGH_DISTS = 592i64;
pub fixed int64:BROTLI_STATIC_DICT_BYTES = 122784i64;

#[derive(Copy)] pub struct:StreamId = { int64:i; };
#[derive(Copy)] pub struct:DictId   = { int64:i; };

pub fixed StreamId:NO_STREAM = StreamId{ i: 0i64 };
pub fixed DictId:NO_DICT     = DictId{ i: 0i64 };

#[derive(Copy)]
pub enum:CodecKind = {
    DeflateRaw;
    Zlib;
    Gzip;
    LzwGif;
    LzwTiff;
    Brotli;
    Zstd;
    Lz4Block;
    Lz4Frame;
};

#[derive(Copy)]
pub struct:CompressLimits = {
    int64:max_output_bytes;
    int64:max_window_bytes;
    int64:max_expansion_ratio;
    int64:max_members;
    int64:max_header_bytes;
    int64:max_ticks;
};

// RFC 1950 §2.2 zlib 2-byte header validator: CM == 8, CINFO <= 7 (<= 32 KiB window), (CMF*256 + FLG) % 31 == 0.
pub func:zlib_header_valid = bool(uint8:cmf, uint8:flg) pure never fails {
    int64:cm = (cmf => int64) & 15i64;
    int64:cinfo = (cmf => int64) >> 4i64;
    if ((cm != 8i64) || (cinfo > 7i64)) { pass false; }
    int64:hdr16 = ((cmf => int64) << 8i64) | (flg => int64);
    pass ((hdr16 % 31i64) == 0i64);
};

// RFC 1951 §3.2.4 uncompressed stored block LEN / NLEN one's-complement check.
pub func:deflate_stored_len_valid = bool(uint16:len_u16, uint16:nlen_u16) pure never fails {
    uint32:x = ((len_u16 => uint32) ^ (nlen_u16 => uint32)) & 65535u32;
    pass (x == 65535u32);
};

// RFC 1950 §9 Adler-32 single-byte step (`MOD_ADLER = 65521`).
pub func:adler32_byte = uint32(uint32:state, uint8:b) pure never fails {
    uint64:s1 = ((state => uint64) & 65535u64) + (b => uint64);
    uint64:s1_mod = is (s1 >= 65521u64) : (s1 - 65521u64) : s1;
    uint64:s2 = ((state => uint64) >> 16u64) + s1_mod;
    uint64:s2_mod = s2 % 65521u64;
    pass (((s2_mod << 16u64) | s1_mod) =>! uint32);
};

// RFC 1952 §8 IEEE 802.3 CRC-32 bit-exact single-byte reference step (reflected poly `0xEDB88320`).
pub func:crc32_ieee_byte = uint32(uint32:crc_in, uint8:b) pure never fails {
    uint32:c = crc_in ^ (b => uint32);
    int64:bit = 0i64;
    while (bit < 8i64) decreases (8i64 - bit) {
        uint32:lsb = c & 1u32;
        uint32:shifted = c >> 1u32;
        c = is (lsb != 0u32) : (shifted ^ 3988292384u32) : shifted;
        bit = bit + 1i64;
    }
    pass c;
};

// RFC 8878 §3.1.1.5 Zstandard repeat-offset history update & `literals_length == 0` corner-case resolver!
// Returns resolved offset (`<= 0` indicates corrupted stream when `rep1 - 1 == 0`) and updates `rep1..3` in-place via packed result.
#[derive(Copy)]
pub struct:ZstdRepState = {
    int64:rep1;
    int64:rep2;
    int64:rep3;
    int64:resolved_offset;
};

pub func:zstd_resolve_offset = ZstdRepState(int64:rep1, int64:rep2, int64:rep3, int64:offset_val, int64:lit_len) pure never fails {
    if ((rep1 <= 0i64) || (rep2 <= 0i64) || (rep3 <= 0i64) || (offset_val <= 0i64)) {
        pass ZstdRepState{ rep1: rep1, rep2: rep2, rep3: rep3, resolved_offset: 0i64 };
    }
    if (offset_val > 3i64) {
        int64:actual = offset_val - 3i64;
        pass ZstdRepState{ rep1: actual, rep2: rep1, rep3: rep2, resolved_offset: actual };
    }
    bool:ll_zero = (lit_len == 0i64);
    if (!ll_zero) {
        if (offset_val == 1i64) {
            pass ZstdRepState{ rep1: rep1, rep2: rep2, rep3: rep3, resolved_offset: rep1 };
        }
        if (offset_val == 2i64) {
            pass ZstdRepState{ rep1: rep2, rep2: rep1, rep3: rep3, resolved_offset: rep2 };
        }
        pass ZstdRepState{ rep1: rep3, rep2: rep1, rep3: rep2, resolved_offset: rep3 };
    }
    // RFC 8878 §3.1.1.5 exception when `literals_length == 0`:
    if (offset_val == 1i64) {
        pass ZstdRepState{ rep1: rep2, rep2: rep1, rep3: rep3, resolved_offset: rep2 };
    }
    if (offset_val == 2i64) {
        pass ZstdRepState{ rep1: rep3, rep2: rep1, rep3: rep2, resolved_offset: rep3 };
    }
    // `offset_value == 3` with `ll == 0` -> `rep1 - 1` (invalid if `rep1 == 1` -> `0`)!
    if (rep1 <= 1i64) {
        pass ZstdRepState{ rep1: rep1, rep2: rep2, rep3: rep3, resolved_offset: 0i64 };
    }
    int64:m1 = rep1 - 1i64;
    pass ZstdRepState{ rep1: m1, rep2: rep1, rep3: rep2, resolved_offset: m1 };
};

pub func:nikos_proof_harness = int32() never fails {
    // 1. Valid zlib header `0x78 0x9C` (default compression, 32 KiB window) vs invalid `CINFO=8` (`0x88 0x13`)
    if (!(raw zlib_header_valid(120u8, 156u8))) { pass 1i32; }
    if (raw zlib_header_valid(136u8, 19u8)) { pass 2i32; }

    // 2. DEFLATE stored block `LEN` / `NLEN` check
    if (!(raw deflate_stored_len_valid(100u16, 65435u16))) { pass 3i32; }
    if (raw deflate_stored_len_valid(100u16, 65434u16)) { pass 4i32; }

    // 3. Adler-32 ("abc" -> `0x024D0127` = 38600999)
    uint32:ad = 1u32;
    ad = raw adler32_byte(ad, 97u8);
    ad = raw adler32_byte(ad, 98u8);
    ad = raw adler32_byte(ad, 99u8);
    if (ad != 38600999u32) { pass 5i32; }

    // 4. CRC-32 IEEE ("123456789" standard check value = `0xCBF43926` = 3421780262)
    uint32:crc = 4294967295u32;
    uint8:d = 49u8;
    while (d <= 57u8) decreases (58i64 - (d => int64)) {
        crc = raw crc32_ieee_byte(crc, d);
        d = ((d => uint32) + 1u32) =>! uint8;
    }
    crc = crc ^ 4294967295u32;
    if (crc != 3421780262u32) { pass 6i32; }

    // 5. RFC 8878 §3.1.1.5 Zstd repeat-offset `ll == 0` & `offset_value == 3` when `rep1 == 1` -> rejected (`0`), when `rep1 == 5` -> `4`
    ZstdRepState:bad_rep = raw zstd_resolve_offset(1i64, 4i64, 8i64, 3i64, 0i64);
    if (bad_rep.resolved_offset != 0i64) { pass 7i32; }
    ZstdRepState:ok_rep = raw zstd_resolve_offset(5i64, 4i64, 8i64, 3i64, 0i64);
    if ((ok_rep.resolved_offset != 4i64) || (ok_rep.rep1 != 4i64) || (ok_rep.rep2 != 5i64)) { pass 8i32; }

    pass 0i32;
};

func:main = int32(cstring[]:argv) {
    if (argv.len < 0i64) { exit 2i32; }
    exit (raw nikos_proof_harness());
};

// Exit codes: nitpick-libs/PLAYBOOK.md section 3 (DriverLeak = 103 is this stack's own; the PLAYBOOK assigns none).
func:failsafe = int32(Error:e) {
    pick (e) {
        (OutOfBounds)       { exit 94i32; },
        (IntOverflow)       { exit 93i32; },
        (DivByZero)         { exit 97i32; },
        (DivOverflow)       { exit 98i32; },
        (ShiftRange)        { exit 115i32; },
        (LimitViolated)     { exit 109i32; },
        (DecreasesViolated) { exit 108i32; },
        (HeapOom)           { exit 92i32; },
        (HeapBadRequest)    { exit 91i32; },
        (StackExhausted)    { exit 106i32; },
        (MachineFault)      { exit 107i32; },
        (Unreachable)       { exit 95i32; },
        (WildLeak)          { exit 96i32; },
        (DriverLeak)        { exit 103i32; },
        (*)                 { exit 99i32; }
    }
    exit 9i32;
};
```

---

## 8. Primary Standards & Reference Citations

- **IETF RFC 1951 (DEFLATE), RFC 1950 (zlib), RFC 1952 (gzip)**: [https://www.rfc-editor.org/info/rfc1951/](https://www.rfc-editor.org/info/rfc1951/), [https://www.rfc-editor.org/info/rfc1950/](https://www.rfc-editor.org/info/rfc1950/), [https://www.rfc-editor.org/info/rfc1952/](https://www.rfc-editor.org/info/rfc1952/)
- **IETF RFC 7932 (Brotli) & W3C WOFF 2.0**: [https://www.rfc-editor.org/info/rfc7932/](https://www.rfc-editor.org/info/rfc7932/) & [https://www.w3.org/TR/WOFF2/](https://www.w3.org/TR/WOFF2/)
- **IETF RFC 8878 (Zstandard) & Reference Errata**: [https://www.rfc-editor.org/info/rfc8878/](https://www.rfc-editor.org/info/rfc8878/) & [facebook/zstd format doc](https://github.com/facebook/zstd/blob/dev/doc/zstd_compression_format.md)
- **LZ4 Block & Frame Specifications**: [https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md](https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md) & [lz4_Frame_format.md](https://android.googlesource.com/platform/external/lz4/+/HEAD/doc/lz4_Frame_format.md)
- **Memory-Safe Reference Engines**: [google/wuffs](https://github.com/google/wuffs), [zlib-rs (Trifecta Tech)](https://trifectatech.org/projects/zlib-rs/), [image-rs/fdeflate](https://github.com/image-rs/fdeflate), [dropbox/rust-brotli](https://github.com/dropbox/rust-brotli), [KillingSpark/zstd-rs (`ruzstd`)](https://github.com/killingspark/zstd-rs)
- **CVE & Bomb Advisories Mitigated by Design**: [Project Zero `apple-zlib` CVE-2026-28920 & CVE-2005-1849 (Dec 2026)](https://projectzero.google/2026/12/ubiquitous-binary-zlib.html), [CVE-2026-111497 (`google/brotli` KEV)](https://nvd.nist.gov/vuln/detail/cve-2026-111497), [CVE-2022-37434 (`zlib`)](https://www.cve.org/CVERecord?id=CVE-2022-37434), [CVE-2018-25032 (`zlib` `deflate`)](https://nvd.nist.gov/vuln/detail/cve-2018-25032), [CVE-2021-3520 (`lz4`)](https://access.redhat.com/security/cve/cve-2021-3520), [RUSTSEC-2026-0344 (`ruzstd`)](https://rustsec.org/advisories/RUSTSEC-2026-0344.html), [Fifield Zip Bombs](https://www.bamsoftware.com/hacks/zipbomb/)
