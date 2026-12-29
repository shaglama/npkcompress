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
| **DEFLATE (`raw`), `zlib`, and `gzip`** | **IETF RFC 1951**, **RFC 1950**, **RFC 1952** | `npkimg` (`PNG`/`APNG` `IDAT`, `fdAT`, `iCCP`, `zTXt`, `iTXt`, and the deflate encoder for PNG export), `npktext-shape` (`WOFF1` SFNT tables, gzipped `SVG ` color-emoji documents), `npksvg` (`.svgz`), `npkterm` (Kitty graphics `o=z` payloads), `npkforge` (`.git` loose objects and packs), `npkg` `.tar.gz` archives. |
| **Unified 12-Bit `LZW` (`GIF` LSB & `TIFF`/`PDF` MSB)** | CompuServe GIF89a, Adobe TIFF 6.0 / PDF `/EarlyChange` | `npkimg` (`GIF87a`/`89a` sub-block LZW decoding). The encoder and the `TIFF`/`PDF` MSB mode have no consumer in the 18-repository stack and are deferred (section 5.1). |
| **Brotli (`br` Decoder + `122,784`-B Static Dict; Levels 0–6 Encoder deferred)** | **IETF RFC 7932** (July 2016) & **W3C WOFF 2.0** (Aug 2024) | `npktext-shape` (`WOFF2` web/GUI variable & static fonts—mandatory full RFC 7932 static dictionary + 121 transforms so real Google Fonts `.woff2` files never fail). Nothing in the stack compresses with Brotli, so the encoder is deferred (section 5.1). |
| **Zstandard (`zstd` Decoder + Tiered Levels 1–9 Encoder + Dicts)** | **IETF RFC 8878** (Feb 2021) and the `facebook/zstd` format document | `npkvulkan` pipeline-cache blobs (`PORT-RINT-01`), the reproducible `.tar.zst` release bundle of the F4 capstone (`WP-F4I-17`, with the tar writer of section 4.7), `npkg` native `.npkpkg` archives, `npkmake` / `npkprove` cached proof artifacts. |
| **LZ4 (`Block` & `Frame`)** | LZ4 Block format and LZ4 Frame format `1.6.x` (`0x184D2204`) | `npkterm` cold scrollback pages (compress and decompress on its scroll path), the `npkvideo` `QOI+LZ4` recorder, `npktest-ui` `.npkreplay` bundles (QOI frames in LZ4 frames, written through `PORT-CMP-10` directly and not through `npkvideo`; its section 2.7), `npkvulkan` pipeline-cache blobs. Throughput is gated relative to the reference C `lz4` on the consumers' own inputs (`AT-CMP-23`). |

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
   - Run `scripts/verify_nikos.sh`: `nikos_gate.py prepare` -> `opt --passes="function(sroa,early-cse,jump-threading,early-cse,simplifycfg,lower-switch),dce"` -> `ikos-pp -opt=basic` -> `nikos_gate.py refresh` -> `ikos-analyzer -a=boa -a=dbz -a=nullity -a=prover` with `-d=interval` and `-d=var-pack-dbm-congruence` on the same bitcode (a check is proven when either domain proves it), requiring **`0` definite unsafe checks, `0` warnings, and `The program is SAFE`**.
   - Corrected 2026-12-28. The earlier commands analyzed `npkc`'s IR as it is, where NIKOS stops at the first `decreases` loop and reports the rest as unreachable, so a harness could pass with its codec never analyzed. Checks that are still unproven are recorded per harness in `tests/nikos_unproven.json`. The gate refuses any new one, and `AT-CMP-22` needs a file without any. Since 2026-12-29 it has none.
   - `nikos_gate.py` restates in the IR what NIKOS cannot read from `npkc`'s checks: the value of a checked `+ - *` in the block entered without overflow, a bounds guard as signed comparisons, the place of every slice in the one it was first cut from, what a branch says about a value in memory, and each field of a struct constant. Its header explains why each is sound. A relation that did not hold would trap when the program runs, so `tests/nikos_gate.py` runs every test program with its IR rewritten that way (`tests/npkc_prepared.py`), next to its planted faults.
   - What code and harnesses have to do for it: NIKOS compares an index with the least size a block can have. So a table that grows, or whose size depends on a level, gets the room for its largest size when it is made (`filled_within` in `bit_io.npk`; untouched pages take no memory), and a harness brings buffers of a constant size. A harness calls each form once, with bytes, levels and flushes that NIKOS does not know. A loop around the calls repeats the whole analysis. NIKOS keeps one state for each place that allocates, and joins the states of all returns of a function. So a function that may refuse and otherwise changes a buffer is split into the question and the action (`store_can_grow`, `store_grow_window`), and a harness opens one stream at a time.
5. **Storage, Views and Wide Access** (each form below was compiled and run with the pinned `npkc` and LLVM 20 on 2026-12-27):
   - A `T[]` is a non-owning view that lives for one call (TYPE_REFERENCE §9.2.1); it is never a field that owns memory. `CompressSession` owns its bytes in `buffer` cells (`buffer_new(n)` returns `n` zeroed bytes) and its tables in `List<T>`. Input parameters are `fixed uint8[]`, output parameters are `uint8[]`.
   - A view of session-owned memory that is stored in a local freezes the whole session until the local's block ends (`NITPICK-BORROW-015`, D-325): while it is live the compiler refuses a write to any other field of the session, a second view of another field, and a pointer into the session passed to a call. Views written inline in a call's argument list are accepted next to a pointer to a plain state struct (one that owns no `buffer` or `List`, as a field or as a list element), and next to the session pointer itself. Refused, even inline: a pointer to a sub-struct whose `buffer` the callee writes, next to a view of another session field. So an inner loop is a function that receives a pointer to its plain stream state and its input, history, table and output views as parameters, and the session-level function builds those views in the call itself (`raw inflate_fast(@s.streams[i], src, s.windows[i][0i64...n], dst)`); it does not hold them in locals. The compiler does not check that two such views are disjoint, so the match-copy rule of section 4.1 is the implementer's to keep. This is what the pinned compiler's alias analysis accepts today, not a rule of the specification: each codec's first work package compiles a model of its call shape before it fixes internal signatures.
   - An 8-byte load from a view is a ranged view plus `mmov` into a local: `fixed uint8[]:w = s[pos...(pos + 8i64)]; uint64:v = 0u64; discard(mmov((@v) =>! wild uint8->, w.ptr, w.len));`. That is one range check, and `opt -O2` turns it into a single `load i64, align 1`. It is `mmov` and not `mcpy` because `mcpy` traps on overlap: its check compares the two addresses at every load, although a local never overlaps the view (corrected 2026-12-28: `mmov` made the LZ4 Block decoder `1.5x` and its encoder `1.3x` as fast). The helper writes `len -% 8i64`, which cannot wrap: with the overflow trap of a plain `-` it was too large for LLVM to inline. Do not read through a cast pointer (`(w.ptr =>! wild uint64->)[0i64]`): it compiles, but the load is emitted with `align 8`, which is undefined at an odd address. The same `mmov` form writes a word, moves 16 bytes between two views (`copy_16`), and loads or stores a `simd<uint8, 16>`.
   - A run of bytes is copied with one `mcpy` between two ranged views (`mcpy(d.ptr =>! wild uint8->, sv.ptr, sv.len)`), which lowers to `llvm.memcpy`: one range check per run instead of one bounds check per byte. `mcpy` is for runs that do not overlap. A match whose distance is smaller than its length is never copied with one `mcpy` or `mmov`; section 4.1 gives its rule.
   - These helpers (`load_le64` with its store twin, `load_le32`, `copy_run`, `copy_16`, and `shift_up`, which moves a short run of table cells by one place) live in `src/session/bit_io.npk` and are the only places in the library that write `=>! wild`. Every other access is a checked index.

---

## 3. Repository Architecture & Frozen 11-Port Interface Contract (`PORT-CMP-01..11`)

### 3.1 Repository Directory Tree (`shaglama/npkcompress`)

```text
npkcompress/
├── LICENSE                              # Existing Apache-2.0 (commit e934f11)
├── NOTICE                               # Licence notice for the RFC 7932 Appendix A dictionary data (WP-13)
├── README.md                            # Codec matrix, measured throughput (AT-CMP-23) & how consumers import the facade (WP-24)
├── nitpick.toml                         # Pinned LLVM 20.1.8, Z3 4.16.0 / npkprove
├── tools/
│   └── gen_brotli_static_dict.py        # Run once by hand, output committed: reads `dictionary.bin` (google/brotli, `c/common/`, given on the command line), verifies SHA-256 (20e42eb1..53f35c70) & CRC-32 (0x5136cb04) of its 122,784 bytes -> src/brotli/static_dict.npk. CI never downloads anything.
├── scripts/
│   ├── build.sh                         # Out-of-tree --extra-picky=no-wildx static builder
│   ├── verify_seed.sh                   # Phase-0 seed + -O0/-O2 parity + NIKOS SAFE gate
│   ├── verify_nikos.sh                  # Full library NIKOS + obligation verifier
│   └── nikos_gate.py                    # IR preparation and verdict for verify_nikos.sh
├── src/
│   ├── contracts/
│   │   ├── handles.npk                  # PORT-CMP-01: StreamId, DictId, RingId (int64, 0 = NO_*)
│   │   ├── stream_types.npk             # PORT-CMP-01: CodecKind, FlushMode, StepStatus, StepOutcome, CompressLimits, TickBudget, GzipHeaderMeta
│   │   └── errors.npk                   # PORT-CMP-01: CmpStatus (30+ granular RFC error codes, zero panics)
│   ├── session/
│   │   ├── cmp_session.npk              # StreamStore: the half of a CompressSession that knows no codec (stream table, dictionaries, windows, quota) & the work accounting every codec calls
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
│   │   └── zstd_enc.npk                 # PORT-CMP-09: Tiered RFC 8878 Zstd encoder (Raw/RLE auto-fallback, 11-bit HUF literals and Predefined/RLE/FSE/Repeat tables at every level, L1-3 single hash, L4-9 tagged rows + 8-byte hash)
│   ├── lz4/
│   │   └── lz4_codec.npk                # PORT-CMP-10: CVE-2021-3520-proof LZ4 Block (last-5-lit / 12-B tail rules) & LZ4 Frame (`0x184D2204`, `XXH32` header/block/content checksums) dec/enc
│   ├── api/
│   │   ├── npkcompress_api.npk          # PORT-CMP-11: CompressSession and the unified streaming & one-shot facade (section 3.3). The `PORT-IMG-03` and `PORT-SHAPE-03` adapters call it; they live in `npkimg` and `npktext-shape`, which this repository never imports.
│   │   └── tar_ustar.npk                # PORT-CMP-11: POSIX ustar header writer for the reproducible `.tar.zst` release bundle (section 4.7)
│   ├── seed/
│   │   └── npkcompress_seed.npk            # Phase-0 executable contract & NIKOS proof harness
│   └── bin/
│       └── npkcompress_cli.npk          # CLI: `encode`, `decode`, `tar-zst`, `bench` (`deflate`, `zlib`, `gzip`, `zstd`, `lz4`; decode only: `brotli`, `lzw-gif`; bench only: `lz4-block`)
└── tests/
    ├── check_npkcompress_plan.py        # Contract, port, and zero-collision track checker
    ├── differential_corpus_oracle.py    # 0-byte-diff round-trip & cross-oracle harness vs the reference zlib, google/brotli, zstd and lz4 that the CI image's Python modules (`zlib`, `brotli`, `zstandard`, `lz4`) link; it prints their versions in its report (Silesia, Canterbury, WOFF2, PngSuite)
    ├── cve_zipbomb_fuzzer.py            # Regression suite: one reproducer the script builds itself for each class of section 4 (CVE-2026-28920, CVE-2026-111497, CVE-2022-37434, CVE-2018-25032, CVE-2021-3520, RUSTSEC-2026-0344), self-built bombs for every codec & mutation fuzzing with a fixed seed
    ├── bench_throughput.py              # AT-CMP-23: times `npkcompress_cli bench` against the same reference modules on the same host and inputs
    ├── corpora.lock                     # URL + SHA-256 of every external corpus a gate names (section 6, Inputs). Started by WP-24 with PngSuite and the fonts, completed by WP-25
    ├── corpora.py                       # Downloads what the lock names and the cache lacks, and tells the tests what is missing
    ├── wp25_proofs.py                   # AT-CMP-22: code shape, Z3 on every obligation row, NIKOS on every function
    ├── open_obligations.json            # Obligation rows that Z3 leaves open, per function
    ├── nikos_unproven.json              # Places that NIKOS leaves open, per harness (none)
    ├── nikos_unreached.json             # Accesses that no NIKOS harness reaches, per function
    ├── data/                            # Small committed inputs (rfc7932.txt, hand-written edge vectors)
    └── wpNN_*.npk / wpNN_*.py           # Each work package's own test programs and drivers (section 5.2, Test files)
```

### 3.2 Frozen 11-Port Contract Table (`PORT-CMP-01..11`)

| Port ID | Subsystem Boundary | Owner WP | Contract Surface (`src/` Path) | Downstream Consumers |
| :--- | :--- | :--- | :--- | :--- |
| `PORT-CMP-01` | Core `int64` Handles, `CompressLimits`, `TickBudget`, `StepOutcome`, `CmpStatus`, `CmpStream`, and the `StreamStore` under `CompressSession` | `WP-01` | `src/contracts/{handles,stream_types,errors}.npk`, `src/session/cmp_session.npk` | All tracks, `npkimg`, `npktext-shape`, `npkgui` |
| `PORT-CMP-02` | 64-Bit Forward LSB `BitIo`, Zstd Sentinel `BackwardBitReader`, and Zero-Init `RingWindow` (`window_have`) | `WP-03` | `src/session/{bit_io,ring_window}.npk` | DEFLATE, LZW, Brotli, Zstd, LZ4 |
| `PORT-CMP-03` | Pure-Integer Checksums: `Adler-32` (`NMAX=5552`), Slice-by-8 `CRC-32` IEEE, `CRC-16`, `XXH32`, `XXH64` | `WP-05` | `src/checksum/{adler_crc32,xxhash}.npk` | `zlib`, `gzip`, `Zstd`, `LZ4`, `npkimg` (`PORT-IMG-03`), `npkvulkan` (`XXH64` over pipeline-cache blobs) |
| `PORT-CMP-04` | Sans-I/O RFC 1951 `Inflate` Engine (`ENOUGH` `852`/`592` Kraft Tables + 64-Bit Fast Loop + Tail FSM) | `WP-07` | `src/deflate/{huff_tables,inflate}.npk` | `zlib`/`gzip`, `npkimg`, `npktext-shape` |
| `PORT-CMP-05` | RFC 1951 `Deflate` Encoder (Levels `0..9` + `fdeflate`-Style Fast PNG Mode + Package-Merge 15-Bit Trees) | `WP-09` (levels `0..3` usable from `WP-08`) | `src/deflate/deflate_enc.npk` | `zlib`/`gzip`, `npkimg` PNG export |
| `PORT-CMP-06` | RFC 1950 `zlib` (`CINFO<=7`, `FDICT`) & RFC 1952 `gzip` (Bounded Headers + Multi-Member Cap) | `WP-10` | `src/deflate/zlib_gzip.npk` | `npkimg` (`IDAT`/`iCCP`), `npktext-shape` (`WOFF1`/`SVG `), `npksvg` (`.svgz`, `PORT-F1I-03`), `npkterm` (Kitty `o=z`), `npkforge` (`.git` objects) |
| `PORT-CMP-07` | Unified 4096-Slot 12-Bit `LZW` Codec (`GIF` LSB Deferred-Clear & `TIFF`/`PDF` MSB `early_change`) | `WP-12` (the `GIF` decoder, which is all the stack consumes, is complete and frozen at `WP-11`; `WP-12` is deferred) | `src/lzw/lzw_codec.npk` | `npkimg` (`GIF87a`/`89a`; replaces the stand-in decoder of `npkimg` `WP-15`) |
| `PORT-CMP-08` | **RFC 7932 `Brotli`** Streaming Decoder (`122,784`-B Dict + 121 Transforms) & Levels `0..6` Encoder | `WP-17` (the decoder, which is all the stack consumes, is complete and frozen at `WP-16`; `WP-17` is deferred) | `src/brotli/{static_dict,brotli_prefix_ctx,brotli_dec,brotli_enc}.npk` | `npktext-shape` (`WOFF2` fonts, `PORT-SHAPE-03`) |
| `PORT-CMP-09` | **RFC 8878 `Zstandard`** Streaming Decoder (`FSE`+`HUF`, `rep1..3` `ll==0`, Dicts) & Levels `1..9` Encoder | `WP-21` | `src/zstd/{fse_huf,zstd_dec,zstd_enc}.npk` | `npkvulkan` pipeline cache (`PORT-RINT-01`), F4 release bundle (`WP-F4I-17`), `npkg` packages |
| `PORT-CMP-10` | `LZ4` Block & Frame (`0x184D2204` + `XXH32`) Decoder & Encoder (`CVE-2021-3520` Proof) | `WP-23` (the Block functions of section 3.3 are frozen at `WP-22`) | `src/lz4/lz4_codec.npk` | `npkterm` cold scrollback, `npkvideo` `QOI+LZ4` recorder, `npktest-ui` `.npkreplay` bundles (direct, not through `npkvideo`), `npkvulkan` pipeline cache |
| `PORT-CMP-11` | `CompressSession`, Unified Facade (the functions the `PORT-IMG-03` and `PORT-SHAPE-03` adapters call) & ustar Writer | `WP-24` | `src/api/{npkcompress_api,tar_ustar}.npk` | `npkimg`, `npktext-shape`, `npksvg`, `npkterm`, `npkvulkan`, `npkgui` (`PORT-GUI-02`), F4 release bundler, `npkg` |

### 3.3 Frozen Signatures a Consumer Codes Against

Other repositories import these by relative path from a sibling checkout (`use "../../../npkcompress/src/api/npkcompress_api.npk".*;`): the manifest's `[dependencies]` table resolves nothing yet (BUILD_REFERENCE §3, DEF-100), so all 18 repositories are checked out under one parent directory. No function here traps on untrusted bytes or returns a Nitpick error: a codec failure is `StepStatus.ErrFailed` with `outcome.err` set. Allocation failure is the language's `HeapOom` trap and is bounded by `CompressLimits`.

```nitpick
// PORT-CMP-11, src/api/npkcompress_api.npk. One session owns the windows and tables of its open streams. `lim` is fixed for the session's life.
pub func:cmp_session_new  = CompressSession(CompressLimits:lim) never fails;
pub func:cmp_open_decoder = StreamId(CompressSession->:s, CodecKind:kind, DictId:dict) never fails;              // NO_STREAM: stream table full (64), limits invalid, no such decoder, or a dictionary of another kind
pub func:cmp_open_encoder = StreamId(CompressSession->:s, CodecKind:kind, int32:level, DictId:dict) never fails; // NO_STREAM also for a level outside the codec's range
pub func:cmp_step         = StepOutcome(CompressSession->:s, StreamId:id, fixed uint8[]:src, uint8[]:dst, FlushMode:flush) never fails;
pub func:cmp_reset        = NIL(CompressSession->:s, StreamId:id) never fails;   // same codec, same buffers, a new stream
pub func:cmp_close        = NIL(CompressSession->:s, StreamId:id) never fails;   // returns the stream's bytes to the session quota
pub func:cmp_dict_load    = DictId(CompressSession->:s, CodecKind:kind, fixed uint8[]:bytes) never fails;        // copies; NO_DICT when over quota

// One-shot forms: `dst` is the whole output, so the history is `dst` itself and no window is allocated. Where an open call gives NO_STREAM,
// these give ErrInvalidStream, or ErrUnsupportedCodec for a kind that has no such codec. Lz4Block has only these forms.
pub func:cmp_decode_all   = StepOutcome(CompressSession->:s, CodecKind:kind, DictId:dict, fixed uint8[]:src, uint8[]:dst) never fails;
pub func:cmp_encode_all   = StepOutcome(CompressSession->:s, CodecKind:kind, int32:level, DictId:dict, fixed uint8[]:src, uint8[]:dst) never fails;
pub func:cmp_encode_bound = int64(CodecKind:kind, int64:src_len) never fails;    // a `dst` this long always suffices for cmp_encode_all; 0: no encoder, or more than an LZ4 block holds
pub func:cmp_sniff        = CodecSniff(fixed uint8[]:head) never fails;          // advisory: Gzip, Zstd, Lz4Frame by magic, Zlib by its header check, else Unknown

// PORT-CMP-03. Each `*_update` takes the value the previous call returned, so a checksum runs over any chunking.
pub func:crc32_update     = uint32(uint32:crc, fixed uint8[]:data) never fails;     // start 0u32 (zlib convention; pre- and post-inversion are inside)
pub func:adler32_update   = uint32(uint32:adler, fixed uint8[]:data) never fails;   // start 1u32
pub func:xxh32            = uint32(fixed uint8[]:data, uint32:seed) never fails;
pub func:xxh64            = uint64(fixed uint8[]:data, uint64:seed) never fails;
pub func:xxh64_init       = Xxh64State(uint64:seed) never fails;
pub func:xxh64_update     = NIL(Xxh64State->:st, fixed uint8[]:data) never fails;
pub func:xxh64_digest     = uint64(Xxh64State->:st) never fails;

// PORT-CMP-10. Block form for hot paths (terminal scrollback, replay frames): no session, no allocation, no window.
pub func:lz4_block_bound  = int64(int64:src_len) never fails;                       // src_len + src_len / 255 + 16
pub func:lz4_block_decode = StepOutcome(fixed uint8[]:src, uint8[]:dst) never fails; // dst.len is the output cap; bytes_written is the decoded size
pub func:lz4_block_encode = StepOutcome(Lz4HashTable->:ht, fixed uint8[]:src, uint8[]:dst) never fails; // the caller keeps one table and reuses it

// PORT-CMP-10. Frame form. The states own no buffer: the caller passes the same window (LZ4_DEC_WINDOW_BYTES), or the same
// block_buf (LZ4_ENC_BLOCK_BYTES) and stage_buf (LZ4_ENC_STAGE_BYTES), on every call of one stream.
pub func:lz4_frame_dec_init     = Lz4FrameDecState() never fails;
pub func:lz4_frame_dec_reset    = NIL(Lz4FrameDecState->:st, uint8[]:window) never fails; // clears only the window bytes the previous stream wrote
pub func:lz4_frame_dec_step     = StepOutcome(Lz4FrameDecState->:st, CmpStream->:stream, CompressLimits:lim, TickBudget->:ticks,
                                              fixed uint8[]:src, uint8[]:window, uint8[]:dst, FlushMode:flush) never fails;
pub func:lz4_frame_decode_all   = StepOutcome(CompressLimits:lim, fixed uint8[]:src, uint8[]:dst) never fails; // no window; dst.len caps the output
pub func:lz4_frame_enc_init     = Lz4FrameEncState() never fails;                   // also starts a new stream in a used state
pub func:lz4_frame_enc_step     = StepOutcome(Lz4FrameEncState->:st, CmpStream->:stream, CompressLimits:lim, TickBudget->:ticks,
                                              Lz4HashTable->:ht, fixed uint8[]:src, uint8[]:block_buf, uint8[]:stage_buf,
                                              uint8[]:dst, FlushMode:flush) never fails;
pub func:lz4_frame_encode_bound = int64(int64:src_len) never fails;                 // room that always suffices for lz4_frame_encode_all
pub func:lz4_frame_encode_all   = StepOutcome(CompressLimits:lim, Lz4HashTable->:ht, fixed uint8[]:src, uint8[]:dst) never fails;

// PORT-CMP-08, decoder half (frozen at WP-16). The state owns no buffer. A stream uses the same scratch and the same window on
// every call; a window may be empty at first, and is replaced when brotli_dec_window_request asks for a longer one.
pub func:brotli_dec_scratch        = BrotliDecScratch() never fails;                 // 48 KiB; the tables grow with the number of trees, to 2.7 MB at most (address space for that from the start)
pub func:brotli_dec_init           = BrotliDecState() never fails;
pub func:brotli_dec_reset          = NIL(BrotliDecState->:st, uint8[]:window) never fails; // clears only the window bytes the previous stream wrote
pub func:brotli_dec_window_request = int64(BrotliDecState->:st) never fails;         // after HasMoreOutput: the window length to supply on the next call, else 0
pub func:brotli_dec_step           = StepOutcome(BrotliDecState->:st, CmpStream->:stream, CompressLimits:lim, TickBudget->:ticks,
                                                 BrotliDecScratch->:scratch, fixed uint8[]:src, uint8[]:window, uint8[]:dst,
                                                 FlushMode:flush) never fails;
pub func:brotli_decode_all         = StepOutcome(CompressLimits:lim, fixed uint8[]:src, uint8[]:dst) never fails; // no window; dst.len caps the output

// PORT-CMP-09 (frozen at WP-21). The states own no buffer. A stream uses the same scratch, dictionary and window on every call.
// `dict` is raw content, or empty. The decoder's window follows the rules of brotli_dec_window_request.
pub func:zstd_dec_scratch          = ZstdDecScratch() never fails;                   // about 280 KiB, for any number of streams in turn
pub func:zstd_dec_init             = ZstdDecState() never fails;
pub func:zstd_dec_reset            = NIL(ZstdDecState->:st, uint8[]:window) never fails; // clears only the window bytes the previous stream wrote
pub func:zstd_dec_window_request   = int64(ZstdDecState->:st) never fails;           // after HasMoreOutput: the window length to supply on the next call, else 0
pub func:zstd_dec_step             = StepOutcome(ZstdDecState->:st, CmpStream->:stream, CompressLimits:lim, TickBudget->:ticks,
                                                 ZstdDecScratch->:scratch, fixed uint8[]:dict, fixed uint8[]:src, uint8[]:window,
                                                 uint8[]:dst, FlushMode:flush) never fails;
pub func:zstd_decode_all           = StepOutcome(CompressLimits:lim, fixed uint8[]:dict, fixed uint8[]:src, uint8[]:dst) never fails;
pub func:zstd_enc_scratch          = ZstdEncScratch(int32:level) never fails;        // the level belongs to the scratch: 0.9 MiB at level 1, 8.8 MiB at level 9 (address space for level 9 at every level)
pub func:zstd_enc_init             = ZstdEncState() never fails;                     // also starts a new stream in a used state
pub func:zstd_enc_window_bytes     = int64(int32:level) never fails;                 // the window a stream needs: 640 KiB at level 1, 5 MiB at level 9
pub func:zstd_enc_step             = StepOutcome(ZstdEncState->:st, CmpStream->:stream, CompressLimits:lim, TickBudget->:ticks,
                                                 ZstdEncScratch->:s, fixed uint8[]:dict, fixed uint8[]:src, uint8[]:window,
                                                 uint8[]:dst, FlushMode:flush) never fails;
pub func:zstd_encode_bound         = int64(int64:src_len) never fails;               // a `dst` this long always suffices for zstd_encode_all
pub func:zstd_encode_all           = StepOutcome(CompressLimits:lim, ZstdEncScratch->:s, fixed uint8[]:dict,
                                                 fixed uint8[]:src, uint8[]:dst) never fails; // allocates a window only when there is a dictionary

// PORT-CMP-11, src/api/tar_ustar.npk (section 4.7).
pub func:tar_write_header = int64(uint8[]:dst, TarEntry:e, fixed uint8[]:path, fixed uint8[]:link_target) never fails; // 512 on success, 0 if the path cannot be stored
pub func:tar_pad_len      = int64(int64:size) never fails;                          // zero bytes that follow `size` bytes of file data
```

Rules every codec keeps behind `cmp_step`:
- **Streams and codecs.** `CodecKind` names the format; nothing is auto-detected, because `zlib`, raw DEFLATE, Brotli and LZ4 blocks have no magic number. `cmp_sniff` is a convenience for callers that accept several container formats and is never called inside the library.
- **End of input.** A decoder called with `FlushMode.Finish` is being told that `src` is the last input. If the stream is not complete when `src` is used up, the result is `ErrTruncatedInput`, never `NeedsMoreInput`. An encoder called with `Finish` writes its trailer and ends the stream; `SyncFlush` applies to encoders only.
- **Progress.** A call consumes at least one byte, produces at least one byte, or returns a status other than the previous one. With `src` empty and `dst` full it returns `HasMoreOutput` or `NeedsMoreInput` without spinning. A caller loop that feeds input and drains output therefore ends.
- **Errors are sticky.** After `ErrFailed`, every later call on that stream returns the same `err`, consumes nothing and produces nothing, until `cmp_reset`. No error condition is ever reported as `NeedsMoreInput` (section 4.5).
- **Counts.** `total_in` and `total_out` are the sums of `bytes_read` and `bytes_written` since the stream was opened or reset. The one exception: a `gzip`, Zstd or LZ4 Frame decoder that looks for another member or frame may have read up to `1` byte (`gzip`) or `3` bytes that `total_in` leaves out, for good if no member follows. In a one-shot call sums and totals are equal, also when it fails.
- **Exact end.** At `StreamDone`, `total_in` counts the bytes up to and including the last byte of the stream's trailer and nothing after it. Whole bytes that the 64-bit bit buffer had loaded ahead are handed back before returning. `npkimg` (data after the `zlib` stream inside `IDAT`), `npkforge` (the next object in a `.git` pack starts at that offset), `gzip` members and `WOFF2` all depend on this.
- **Checksums.** Every trailer and block checksum a format defines is verified before `StreamDone` is reported: `zlib` Adler-32, `gzip` CRC-32 and `ISIZE` (and `FHCRC` when present), Zstd `XXH64` low 32 bits when `Content_Checksum_Flag` is set, LZ4 Frame header, block and content `XXH32`. A mismatch is `ErrChecksumMismatch`; the bytes already delivered stay delivered, so a caller that cannot tolerate that decodes into a scratch buffer.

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
  2. **Dynamic Expansion-Ratio Guard (`max_expansion_ratio`)**: Once `st.total_out >= 65536i64` (grace threshold for tiny headers), if `(lim.max_expansion_ratio > 0i64) && (st.total_out > (st.total_in + 1i64) * lim.max_expansion_ratio)`, abort with `CmpStatus.ErrCompressionBombDetected` (neutralizing nested and overlapping archive bombs once a container reader hands their members to this library, and `1032:1` DEFLATE / `>10000:1` Brotli/Zstd zero-run bombs on untrusted inputs). The caller sets the ratio: `npksvg` passes `100` with `max_output_bytes = 16 MiB` for `.svgz`; `npkimg` passes `0` (off) for `IDAT`, where a flat image legitimately exceeds `1000:1` and the exact output size is the bound. `cmp_session_new` clamps the ratio to `1,048,576`, so the product cannot overflow `int64`.
  3. **Pre-Allocation Window Cap (`max_window_bytes`)**: Rejects `zlib` `CINFO > 7` (`> 32 KiB`), caps Brotli `WBITS` (`<= min(16 MiB, lim.max_window_bytes)`; Large-Window Brotli is not RFC 7932 and is always rejected), and caps Zstd `Window_Descriptor` (`<= lim.max_window_bytes`, defaulting to `16 MiB` for GUI assets, because a `Window_Descriptor` byte can ask for up to `3.75 TB`). A streaming Zstd decoder allocates `min(Window_Size, Frame_Content_Size)` when the frame states its size, so a small frame with a large declared window costs little. The streaming Brotli decoder asks for its window only when the first output block is known: a stream whose first output block is also its last gets the block's length rounded up to a power of two when that is less than the window, and a stream without output gets none. With a dictionary the ring also holds one block more than `Window_Size`, because a match that starts in the dictionary goes on at the start of the frame, at a distance above `Window_Size` (section 4.6). A dictionary's bytes count against the same cap (`cmp_dict_load` refuses a longer one). The window cap alone does not stop **`RUSTSEC-2026-0344`**; the per-block output cap in Section 4.6 does.
  4. **Work Budget (`max_ticks`)**: one tick is one input byte consumed, one output byte produced, or one decode-table entry written. It is charged per `cmp_step` and a stream that exceeds it fails with `ErrTickBudgetExceeded`. Its purpose is the case the byte counts miss: a stream of many tiny dynamic blocks, each of which rebuilds `852 + 592` table entries to emit one byte. `0` turns it off.
- **Two History Modes, Chosen by the Entry Point**:
  - *Contiguous* (`cmp_decode_all`, `lz4_block_decode`): the caller's `dst` is the whole output, so a match copies from earlier in `dst` and no window is allocated or zeroed. `window_have` is the number of bytes already written to `dst` (plus the dictionary length). This is the mode for the terminal's scrollback pages, pipeline-cache blobs, fonts and any image small enough to inflate in one piece.
  - *Ring* (`cmp_step`): the decoder writes into its `RingWindow` and copies what it produced to `dst`. A literal run or a match that crosses the ring's end is split into at most two runs, so the fast path never masks an index per byte.
- **Match Copy**: with `dist >= len` the run does not overlap and is one `copy_run`. With `dist < len` the bytes repeat with period `dist`: `dist == 1` is a fill, and otherwise the first `dist` bytes are copied once and the copied region is doubled (`dist`, `2 * dist`, ...) with `copy_run` until `len` bytes exist, each step copying from bytes already final. A match of at least `16` bytes at a distance of at least `16` may instead go forward in pieces of `16` (`copy_match_16`), each stored before the next is read; this is faster, because the runtime's `memcpy` for a run of variable length is a byte loop. No single `mcpy` or `mmov` gets overlapping ranges.
- **Fast Loop Shape (all LZ77 decoders)**: a `uint64` bit buffer refilled with `load_le64` (section 2, rule 5); one table lookup per symbol, with literal, length base and extra-bit count packed in the entry; a fast loop that runs only while `src` has at least 8 bytes (`16` for DEFLATE, which refills twice in a round) and `dst` has room for one sequence handled inline (`260` bytes for DEFLATE, two literals and the longest match; a fixed `64` bytes for Brotli, Zstd and LZ4, whose longer sequences leave the fast loop for the general copy), so it carries no per-byte end checks; and a careful one-symbol-at-a-time loop for the tail and for `1`-byte feeds. Both loops produce the same bytes; the `1`-byte streaming runs of `AT-CMP-21` exercise the second, the corpus runs the first. The fast loop of DEFLATE does no accounting per symbol either: `cmp_free_output` tells beforehand how many bytes no limit can refuse, the loop stays within them and commits once, and the careful loop goes on up to the exact symbol at which a limit strikes (corrected 2026-12-29: with `cmp_advance` and its division per symbol, inflate ran at `0.24x` of zlib and missed the floor of `AT-CMP-23`; now it reaches `0.85x`). Brotli has one loop instead of two: it can stop between any two symbols, because a block switch or a dictionary word may follow each of them, so it checks the bits at hand per symbol (once per three literals in a run with a single context) and that costs less than keeping two copies of the command loop.
- **`CVE-2026-28920` Uninitialized-Window Leak Elimination (`ring_window.npk`)**:
  - `RingWindow` stores `{ int64:arena_off; int64:cap_mask; int64:write_pos; int64:window_have; }`.
  - On `ring_reset`, `window_have = 0i64`; the backing `cap` (`2^k`) bytes were zero-filled when the `buffer` was created (`buffer_new` zeroes) and are zero-filled again on reset only up to the previous stream's high-water mark, so resetting a `16 MiB` Zstd window that held a `4 KiB` frame costs `4 KiB`. The `window_have` check is the defence; the zero fill is a second line behind it. Every `ring_copy_match(dist, copy_len)` enforces `(dist <= 0i64) || (dist > rw.window_have) -> CmpStatus.ErrDistanceBeforeWindowStart`. The `dist == 1` fill and the doubling copy above execute only after `dist <= rw.window_have` succeeds. The reproducer for this class (`AT-CMP-04`) is a stream whose first match has a distance larger than the bytes produced so far, fed whole and in `1`-byte pieces, in both history modes.

### 4.2 Pure-Integer High-Throughput Checksums (`PORT-CMP-03`, `WP-04..05`)

1. **`Adler-32` (`RFC 1950 §2.2 & §9`)**:
   - `MOD_ADLER = 65521u64`, `NMAX = 5552i64`. Processes input in `5552`-byte blocks (unrolled 16 bytes/iter in `uint64` / `uint32` without a single division inside the inner loop, taking `% 65521u64` only once every `5552` bytes!). Verified against `"abc" -> 0x024D0127` in our Phase-0 seed.
2. **Slice-by-8 IEEE 802.3 `CRC-32` (`RFC 1952 §8`, Reflected Poly `0xEDB88320`)**:
   - Precomputes `CRC32_SLICE8: fixed uint32[2048]` (`8 * 256` entries = `8 KiB` RODATA). Processes 8 bytes per loop iteration using pure `uint32` table XORs (`0` `wildx`, `0` inline assembly, matching `zlib-rs 0.6.9`'s word-table design). Verified against `"123456789" -> 0xCBF43926` in our Phase-0 seed. Also provides `crc16_gzip_fhcrc(crc32_val) = (crc32_val & 65535u32) =>! uint16`.
3. **`XXH64` (`RFC 8878 §3.1.1`) & `XXH32` (`LZ4 Frame`)**:
   - Exact `PRIME64_1 = 11400714785074694791u64` (`0x9E3779B185EBCA87`), `PRIME64_2 = 14029467366897019727u64` (`0xC2B2AE3D27D4EB4F`), `PRIME64_3 = 1609587929392839161u64` (`0x165667B19E3779F9`), `PRIME64_4 = 9650029242287828579u64` (`0x85EBCA77C2B2AE63`), `PRIME64_5 = 2870177450012600261u64` (`0x27D4EB2F165667C5`), using wrapping `add64` / `mul64` (`((a => uint128) * (b => uint128)) =>! uint64`) and `rotl64`.
   - `zstd_content_checksum(xxh64_digest) = (xxh64_digest & 4294967295u64) =>! uint32` (stored little-endian at end of frame per RFC 8878 §3.1.1).

### 4.3 DEFLATE, `zlib` & `gzip` (`PORT-CMP-04..06`, `WP-06..10`)

- **Exact RFC 1951 Edge-Case Matrix** (the cases below, each with a vector the test script writes bit by bit, plus the hand-made streams of Wuffs `test/data/artificial-deflate/` and of zlib `test/infcover.c`):
  - **Stored blocks (`BTYPE=00`)**: Discard remaining `< 8` bits in bit-buffer to byte boundary; verify `(len_u16 ^ nlen_u16) == 65535u16` (verified in Phase-0 seed).
  - **Dynamic Huffman (`BTYPE=10`)**:
    - `HLIT = read_bits(5) + 257` and `HDIST = read_bits(5) + 1`: **reject `HLIT > 286` or `HDIST > 30`** at header parse (a dynamic block defines at most lit/len symbols `0..285` and distance symbols `0..29`). The Fixed (`BTYPE=01`) tables do assign codes to lit/len `286, 287` and distance `30, 31`: mark those entries `ILLEGAL_SYM_FLAG` so decoding them from the bitstream aborts immediately with `ErrInvalidDeflateSymbol`!
    - **Cross-Alphabet RLE Carry**: Decode `HLIT + HDIST` code lengths into a single contiguous `lens[318]` array so a code-length RLE instruction (`16`, `17`, `18`) starting at the end of `HLIT` legally carries across into `HDIST` (checking `idx + repeat_count <= hlit + hdist`). Reject `sym == 16` at `idx == 0` (`ErrRepeatWithNoPrevCodeLen`).
    - **Empty / Single-Symbol Trees (RFC 1951 §3.2.7)**: All-zero distance lengths (normally `HDIST == 1` with `dist_len[0] == 0`) are **valid** and mean the block holds *only* literals and `EOB` (`256`): mark the distance table `dist_empty = true` so any match symbol cleanly returns `ErrDistanceInLiteralOnlyBlock`. A single distance code of length `1` (incomplete Kraft sum `0.5`) is also **valid, and matches use it**: bit `0` decodes to that symbol, bit `1` is the unused code and returns `ErrInvalidDeflateSymbol`. The lit/len alphabet gets the same exemption for one code of length `1` (a block holding only `EOB`), as in zlib `inftrees.c`; every other incomplete set, and any incomplete code-length code, is rejected.
    - **Missing End-of-Block**: a dynamic block whose lit/len code gives symbol `256` length `0` can never end and is rejected at header parse (`ErrMissingEndOfBlock`), as zlib does.
    - **Fast Combined Lookup Table (`fdeflate` / `libdeflate` Hybrid)**: Use a `9`-bit (`512`-entry) primary lit/len table and a `6`-bit (`64`-entry) primary distance table, with subtables up to `15` bits. The frozen `ENOUGH` sizes `852` / `592` are the maxima for exactly these roots (a `10`-bit lit/len root would need `1332`). Lit/len entries pack `(symbol_or_base_len: 16, extra_bits: 4, total_bits: 5, flags: 7)` into one `uint32` word, paired with a `64`-bit LSB bit-accumulator (`bitbuf: uint64`, `bitcnt: int32`) refilled via 8-byte unaligned-safe LE load whenever `src_rem >= 8 && dst_rem >= 258`.
- **Disjoint-Buffer `Deflate` Encoder (`PORT-CMP-05`)**:
  - Separate `sym_arena: uint32[]` (packing literal or `(len, dist)`) and `bit_out_arena: uint8[]` (**eliminates CVE-2018-25032**).
  - **Level 0**: Stored `65,535`-byte blocks.
  - **Level 1 (`FastPng` / `FastGen`)**: Single-pass 32K 4-byte multiplicative hash table (`(u32_val *% 506832829u32) >> 17u32`, multiplier `0x1E35A7BD`; plain `*` would trap) emitting dynamic Huffman via iterative **Katajainen / Package-Merge 15-bit length-limited canonical code construction** (`0` heap allocations, `0` tree-overflow past 15 bits!).
  - **Levels 4–9**: Hash-head + `32,768`-slot prev-chain lazy matching (`nice_len`, `max_chain` scaled by level) with block-splitting heuristic every `16,384` symbols.
  - **Header Rules the Builder Must Keep**: the code-length alphabet (19 symbols, `HCLEN` fields of 3 bits) is limited to `7` bits, by the same package-merge routine with a limit of `7`. An alphabet with fewer than two used symbols is padded to two codes of length `1` (zlib's rule; a block with no match therefore writes two distance codes), so no block the encoder writes contains an incomplete code; some inflaters reject those. For each block the encoder writes whichever of stored, fixed and dynamic is shortest, so incompressible input grows by at most `5` bytes per `65,535`.
  - **Determinism**: the output is a function of the input bytes, the level and the flush points only. No table is sized from free memory and nothing reads a clock, so `-O0` and `-O2` builds and repeated runs give identical bytes; the golden-frame and release-bundle consumers rely on it.
- **`zlib` (RFC 1950) & `gzip` (RFC 1952) (`PORT-CMP-06`)**:
  - `zlib`: Enforce `(cmf & 0x0F) == 8`, `(cmf >> 4) <= 7`, `((cmf << 8) | flg) % 31 == 0`, optional `FDICT` 4-byte Adler-32 match against caller-supplied preset dictionary, and big-endian trailing 4-byte `Adler-32`.
  - `gzip`: Enforce `1F 8B 08`, reserved `FLG & 0xE0 == 0`, bounded `FEXTRA`/`FNAME`/`FCOMMENT` (`<= lim.max_header_bytes`, **eliminating CVE-2022-37434**), optional `FHCRC` 16-bit header CRC, trailing little-endian `CRC-32` + `ISIZE` (`total_member_out & 0xFFFFFFFF`), and concatenated multi-member loop capped at `lim.max_members`. After a complete member, bytes that do not start with `1F 8B` end the stream: the decoder reports `StreamDone` with `total_in` at the end of the last member and leaves the rest unread, so the caller decides whether trailing bytes (zero padding is common) are an error. Truncation inside a member is always an error.
  - `zlib`: when the header sets `FDICT` and the stream was opened with `NO_DICT`, the result is `ErrDictionaryRequired`. `npkimg` opens `IDAT` streams without a dictionary, which is what the PNG specification requires.

### 4.4 Unified 12-Bit `LZW` Engine (`PORT-CMP-07`, `WP-11..12`)

- Parameterized by `LzwConfig { BitOrder:bit_order; uint8:min_code_size; bool:early_change; bool:sub_block_framed; }`:
  - **`LzwMode.Gif`**: `LSB-first`, `min_code_size in 2..8`, `early_change = false`, `sub_block_framed = true`, **deferred `CLEAR` code enabled** (when `next_code == 4096`, keep decoding at 12 bits without inserting into `table[4096]` until `CLEAR` arrives).
  - **`LzwMode.Tiff` / `Pdf`**: `MSB-first`, `min_code_size = 8` (`9`-bit start, `CLEAR = 256`, `EOI = 257`), `early_change = true` (TIFF 6.0 / default PDF: the decoder bumps the bit width when its next free slot `next_code == (1 << code_bits) - 1`, against `== (1 << code_bits)` for GIF; the encoder's table runs one entry ahead of the decoder's, so its test is one higher in both modes), `sub_block_framed = false`.
  - Uses a flat `4096`-entry `{ uint16:prefix; uint8:first_byte; uint8:last_byte; uint16:str_len; }` table and iterative `4096`-byte reverse-output stack (`0` recursion, handles `KwKwK` `code == next_code` special case with explicit `prev_code != NO_LZW_CODE` validation). A code greater than `next_code`, and a first code after `CLEAR` that is not a literal, are `ErrLzwCodeOutOfRange`. Because each entry stores `str_len`, a string whose whole length fits in `dst` is written back to front at its final position; the stack is used only for a string that straddles the end of `dst`.
  - `GIF` mode reads the sub-block framing itself and stops at the zero-length terminator. `min_code_size` is `2..8` in files that follow the specification; the decoder also accepts `1` and `9..11`, which occur in real files and need nothing more than the same `4096`-entry table (a clear code of `1 << 11` still leaves room for two more codes).
  - First release: the `GIF` decoder (`WP-11`) is the only LZW the stack consumes. The `TIFF`/`PDF` mode and the encoder (`WP-12`) stay specified here and are deferred.

### 4.5 IETF RFC 7932 `Brotli` for `WOFF2` & Web Assets (`PORT-CMP-08`, `WP-13..17`)

- **Why Full RFC 7932 Is Mandatory**: `W3C WOFF 2.0` (`npktext-shape` `PORT-SHAPE-03`) compresses the data of all font tables as a single RFC 7932 Brotli payload (`CompressedFontData`; the table directory in front of it is not compressed). Any subset decoder lacking context maps, complex 704-command tables, or the `122,784`-byte static dictionary fails on valid Google Fonts `.woff2` files.
- **Verified Static Dictionary Integrity (`tools/gen_brotli_static_dict.py` -> `src/brotli/static_dict.npk`)**:
  - Generates the exact **`122,784`-byte** RFC 7932 Appendix A static dictionary as `pub fixed uint8[122784]:BROTLI_STATIC_DICT` (a literal of that size was compiled with the pinned `npkc` on 2026-12-27: about `2.5 s`, emitted as one read-only constant) and asserts at generation & test time:
    - **Byte length**: `122,784` (`ndbits[4..24]` word-length partitions).
    - **IEEE CRC-32**: **`0x5136CB04`** (RFC 7932 Appendix A normative check).
    - **SHA-256**: **`20e42eb1b511c21806d4d227d07e5dd06877d8ce7b3a817f378f313653f35c70`** (verified via Nitpick's own `lib/nhash.npk`!).
  - Implements all **121 Appendix B word transforms** (`Identity`, `OmitLast1..9`, `OmitFirst1..9`, `FermentFirst` / `FermentAll` UTF-8 1/2/3-byte XOR rule per RFC 7932 §8 (uppercasing), plus prefix/suffix string table) into a bounded `38`-byte transform scratch buffer (RFC 7932 §8: `24`-byte word + at most `13` added bytes + a terminating zero).
- **Meta-Block & Prefix-Code Safety (`CVE-2026-111497` & `CVE-2020-8927` Elimination)**:
  - Parse `WBITS` (`10..24` -> `(1 << WBITS) - 16` bytes; the reserved pattern `0x11`, which the Large-Window extension uses, is always `ErrUnsupportedBrotliWindow`), `ISLAST`, `ISLASTEMPTY`, `MNIBBLES` (`4..6` nibbles -> `MLEN - 1`, or bit pattern `11` = `0` nibbles, the metadata skip block), and `ISUNCOMPRESSED`.
  - Pre-check `MLEN` and window budget against `CompressLimits` *before* allocating or decoding; **every** decode step propagates its `CmpStatus`. `CVE-2026-111497` is the case to keep apart: a block switch in a category that has only one block type (`NBLTYPESx == 1`) is a format error, and must never come back as `NeedsMoreInput`. With one block type the block count starts at `16,777,216` and no switch command is defined, so the decoder reaches this only when a meta-block spends more than that many commands or distance codes. `MLEN` is at most `16,777,216` and each literal is a byte of output, so the literal category cannot get there. The other two can, through commands that insert nothing and copy a static-dictionary word through an `OmitFirst` or `OmitLast` transform at least as long as the word, which produces no output. The test script builds one reproducer for each: a meta-block with one command type and `16,777,217` such commands (`29 MB`, `14` bits a command), and one with two command types, so that the distance count is the one that runs out.
  - A command that produces no output is legal, but it always consumes input: the first transform that empties a word is number `34`, for words of `4` bytes, so its distance is at least `34,817` more than the largest distance into the output so far, beyond the reach of the direct codes and the four recent distances, and such a distance code has at least `11` extra bits. The input therefore bounds the loop, and the block count bounds it a second time (`16,777,216` commands, then the error above). The tick budget of section 4.1 charges one tick per command, and the streaming decoder returns to its caller after at most `65,536` commands in one `cmp_step` call. `cmp_decode_all` has all of its input and goes on to the end in one call.
  - Limits and ticks are charged per run of commands, not per byte: a run ends at a block switch, a dictionary word that does not fit, the end of the meta-block, the end of `src` or `dst`, or the `65,536` commands. When the charge is refused, `cmp_step` returns the limit error and none of that run's output.
  - Exact RFC 7932 §3.5 complex prefix code RLE rule: consecutive `16` codes (repeat previous non-zero length, `8` if there is none yet) replace the repeat count with `((prev_rep - 2) << 2) + (3..6)` (`17` similarly gives `((prev_rep - 2) << 3) + (3..10)` zeros, and `16` followed by `17` resets the accumulator!), requiring exact Kraft sum **`32768`** (`1 << 15`).
  - Full 3-category block-type/block-count switching (Literal `256`, Insert-and-Copy `704`, Distance), `RLE0` + `IMTF` context maps, `LSB6`/`MSB6`/`UTF8`/`Signed` 64-context LUTs, and 4-entry recent-distance ring buffer (`d[-1]..d[-4]`, initial `4, 11, 15, 16`! Note RFC 7932 §4 initializes the 4-distance ring buffer to `16, 15, 11, 4` from oldest to newest so `d[-1]=4, d[-2]=11, d[-3]=15, d[-4]=16`!) + `NPOSTFIX`/`NDIRECT` extra bits + static dictionary trigger when `distance > max_allowed_backward_dist` (`min(window_size, total_out)`).

### 4.6 IETF RFC 8878 `Zstandard` & `LZ4` (`PORT-CMP-09..10`, `WP-18..23`)

- **Exact RFC 8878 Zstandard Corner Cases Verified from `rfc8878.txt`**:
  - **Magic & Frames**: Standard frame `0xFD2FB528`, Skippable `0x184D2A50..0x184D2A5F`, Reserved `Frame_Header_Descriptor` bit 3 **must be `0`** (reject if `1` per §3.1.1.1.1.4!).
  - **Block Size Cap (the format document's `Block_Maximum_Size` rule; `facebook/zstd#5128` is an unverified id and nothing here depends on it)**: Every `Block_Header` validates `Block_Type != 3` and `Block_Size <= Block_Maximum_Size = min(Window_Size, 131072)`, and the **decompressed** size of every `Compressed_Block` is held to the same `Block_Maximum_Size`, checked before each literal and match copy (**`RUSTSEC-2026-0344`**: `ruzstd < 0.9.1` checked only the compressed size, so one block under `128 KB` expanded to gigabytes) (handling `Single_Segment_Flag == 1 && Frame_Content_Size == 0` where `Window_Size == 0` -> only `Block_Size == 0` `Last_Block` is legal).
  - **Backward Bitstream Sentinel Guard**: Both 1-stream/4-stream `HUF` (`max_bits <= 11`) and `FSE` sequence streams locate the highest set `1` bit in their final byte (`last_byte == 0` -> immediate `ErrCorruptedBackwardBitstream`!) and track exact remaining bit count down to `0` so bit-refill underflow or trailing non-zero garbage bits are rejected cleanly.
  - **`Number_of_Sequences == 0` Rule (the case of `zeroSeq_extraneous.zst` in `facebook/zstd` `tests/golden-decompression-errors/`; the issue number `#1379` is an unverified id)**: When `seq_byte0 == 0`, there are `0` sequences, **no** compression-modes byte follows, `src_cursor` must equal `block_end` (`zeroSeq_extraneous.zst` rejected), the entire Literals section is emitted directly as the block output, and `Repeated_Offset1..3` remain unchanged.
  - **Sequence Execution (`WP-20`)**: a `Compressed_Block` is read backward, so the streaming decoder collects it whole in its scratch (about `280 KiB` a stream, with the tables) before it decodes; the one-shot decoder reads it where it lies. The literals are charged against `Block_Maximum_Size` before the first sequence, so one number bounds all matches of the block. A sequence is checked before its first byte is written, and a full `dst` is the only reason to stop inside one. The bitstream must hold exactly the bits the sequences need: running short, or a bit left over after the last sequence, is `ErrCorruptedBackwardBitstream`. The expansion ratio and the tick budget are charged for a whole run of sequences at once, and a refused run delivers nothing.
  - **Three Table Rules (kept as the format document states them)**: an `FSE` table description that gives every state to one symbol is refused (such a table must use `RLE_Mode`), a description of Huffman weights that names a weight above `11` is refused even when no symbol has it, and a Huffman tree without a symbol of weight `1` is refused. An encoder must not write any of them. `libzstd` `1.5.7` is no judge of the first two: it accepts both, and it checks neither how the four Huffman streams end nor whether an `FSE` description is cut short. `libzstd` `1.6.0-dev` refuses all of these, as this decoder does. The tests therefore do not ask `1.5.7` about these cases.
  - **FSE Accuracy-Log Caps (RFC 8878 §3.1.1.3.2)**: Enforce `accuracy_log <= 9` (`<= 512` states) for `Literals_Lengths` and `Match_Lengths`, and `accuracy_log <= 8` (`<= 256` states) for `Offsets` (`Predefined_Mode` uses `6`, `6`, `5` respectively).
  - **Repeat-Offset `literals_length == 0` Rule (RFC 8878 §3.1.1.5, Verified in Phase-0 Seed)**:
    - Initial history: `rep1 = 1, rep2 = 4, rep3 = 8` (updated only by `Compressed_Block`s; `Raw` and `RLE` blocks do **not** touch `rep1..3`!).
    - When `offset_value <= 3` and `literals_length == 0`, indices shift by `+1` so `offset_value == 3` resolves to **`rep1 - 1`**. If `rep1 == 1`, `rep1 - 1 == 0` is **corrupted** and MUST return `CmpStatus.ErrZeroZstdRepeatOffset` (proved `SAFE` in Section 7!).
  - **Trailing Content Checksum**: When `Content_Checksum_Flag == 1`, verify low 32 bits LE of `XXH64(decoded_frame_bytes, 0u64)`.
  - **Frame Size and Dictionary Fields**: when the header carries `Frame_Content_Size`, the decoded size must equal it at the end of the frame (`ErrContentSizeMismatch`), and output stops at that size. A non-zero `Dictionary_ID` with no dictionary loaded, or with a different one, is `ErrDictionaryRequired`. Concatenated frames and skippable frames are walked in a loop capped at `lim.max_members`.
  - **Dictionaries in the first release**: a raw-content dictionary (bytes used as history before the first block) is supported. It stays outside the window: the caller passes the same slice on every call. An offset reaches at most `Window_Size` back in the output of the frame, or, while at most `Window_Size` bytes are out, any byte of the dictionary (RFC 8878 §5). The format document says "less than" since its version `0.4.6`, and with exactly `Window_Size` bytes out the streaming decoder of `libzstd` `1.5.7` and both decoders of `1.6.0-dev` refuse such a match. No `libzstd` encoder writes one, and this decoder keeps the RFC's rule. A formatted dictionary (`0xEC30A437`, with entropy tables and repeat offsets) has no consumer in the stack; it stays in `WP-20`'s description and its part of `AT-CMP-16` and is deferred with it.
  - **Encoder Shape**: every level writes Huffman-compressed literals when that is smaller than raw (literals are most of a Zstd frame's size, and the `HUF` encoder of `WP-18` exists for all levels). For each of the three sequence tables every level takes the cheapest of `Predefined_Mode`, `RLE_Mode`, `FSE_Compressed_Mode` and `Repeat_Mode`, block by block (corrected 2026-12-28: levels `1..3` were to go without `FSE_Compressed_Mode`, which made level `3` `23%` larger than the reference instead of `4%`, and no faster). Levels `1..3` keep one position for each hash of 6 bytes. Levels `4..9` keep rows of `1` to `16` positions, newest first, each with 8 bits of its hash, and a second table for hashes of 8 bytes; from level `5` on they look at the next one or two positions before they settle for a match. Rows replace the chains planned before, because each step along a chain is a cache miss. A table entry is only a hint that the bytes confirm, so positions wrap and a stream may be longer than `4 GiB`. Matches reach at most `Window_Size` back from the end of their block, as in the reference, which is stricter than the format. A block that does not shrink is stored raw, and a block of one repeated byte is an RLE block. `zstd_encode_all` writes `Frame_Content_Size` and clamps the window to the input size; a streaming encoder does not know the total, omits the field and declares the level's window (`512 KiB`, `1 MiB`, `2 MiB` at levels `3..7`, `4 MiB` at levels `8..9`, inside every decoder's default cap). Every frame ends with a content checksum. A dictionary is raw content, and the frame does not name it. Output is deterministic (as for DEFLATE) and does not depend on how a stream's input is cut, because a full block waits until it is known whether more follows. The release bundler passes a fixed level and gets byte-identical archives.
- **`LZ4` Block & Frame (`PORT-CMP-10`, `CVE-2021-3520` Proof)**:
  - All varint length chains (`byte == 255` accumulation) accumulate in `int64` capped immediately against `lim.max_output_bytes - out_pos` (preventing 32-bit signed overflow / `CVE-2021-3520`!).
  - The Block decoder rejects `offset == 0`, `offset > window_have`, a literal or match run that would pass the end of `src` or `dst`, and a block that ends anywhere but directly after a literal run. It does not enforce the encoder-side parsing restrictions (last 5 bytes literal, last match starting at least 12 bytes before the end): the reference decoder enforces them partly, and partly relative to the output buffer's capacity (`liblz4` `1.10.0` refuses a last run of fewer than `4` literals always, and one of `4` or a late last match only when the output buffer is nearly full), so they cannot be matched exactly and add no safety. In the other direction, `liblz4` accepts `offset == 0` and writes zeros, which the format calls invalid; this decoder rejects it. The Block encoder obeys them, so an input shorter than 13 bytes is emitted as literals only.
  - The Block decoder is contiguous-mode only (section 4.1): literal runs are one `copy_run`, matches follow the match-copy rule, and there is no window. The Block encoder's hash table is `Lz4HashTable`, `16 KiB` as in the reference: `8,192` `uint16` positions (hash of 4 bytes, `(u32 *% 2654435761u32) >> 19`) when `src` is shorter than `65,547` bytes, so that every position it stores fits, and `4,096` 32-bit positions (hash of 5 bytes, `((u64 << 24) *% 889523592379u64) >> 52`) otherwise. With the reference's search on top, the output is byte for byte that of `LZ4_compress_default` on a 64-bit little-endian machine (corrected 2026-12-28: a 4-byte hash in the second table made blocks up to `10%` larger). It stays in L1 and is cleared per block; a `65,536`-entry table would cost more to clear than a terminal page costs to compress.
  - **Frame decoder**: it validates the version and reserved bits, the block-size code (`4..7`, at most `4 MiB`), and the `XXH32` descriptor (`(xxh32 >> 8) & 0xFF`), block and content checksums. It writes straight into `dst` and needs one `64 KiB` window for the history of earlier calls, whatever block size the frame declares, because it streams sequences and never collects a block. So a declared `4 MiB` block costs no memory and is not held to `lim.max_output_bytes`; the output itself is. Complete sequences go through the Block decoder's core, and a sequence cut by the end of `src` or `dst` through a state machine that takes one byte at a time. Only that state machine reports format errors, so the error and both counts do not depend on how the caller cuts the stream (the work budget and the ratio guard are charged for whole runs, so there only the error is fixed). The price is that a block checksum is compared after its block was delivered (section 3.3, Checksums).
  - **Frame errors**: a block whose sequences do not end exactly at its end is `ErrInvalidHeader`; one that is stored in, or decodes to, more bytes than the declared block size is `ErrBlockSizeExceeded`; a stream that ends early under `Finish` is `ErrTruncatedInput`; a non-zero dictionary ID is `ErrDictionaryRequired`. A stated content size above what is left of `lim.max_output_bytes` is refused with the header (`ErrOutputLimitExceeded`). Output stops at the stated size, and the frame has to reach it (`ErrContentSizeMismatch`). In independent blocks an offset may not reach before the block. Concatenated and skippable frames count against `lim.max_members`; bytes after the last frame that do not start another one stay unread, and the legacy frame magic (`0x184C2102`) is refused. `liblz4` `1.10.0` is laxer in two places: it ignores the dictionary ID, and it takes a stated content size of `0` as not stated.
  - **Frame encoder**: independent blocks of `256 KiB` with a content checksum and no block checksums. The one-shot form states the content size, and declares `64 KiB` blocks for input of at most `64 KiB`; the streaming form cannot know the size and omits it. A block that does not shrink is stored. The output is byte for byte that of `LZ4F_compressFrame`, or of `LZ4F_compressUpdate`/`flush`/`End`, with the same settings. Independent blocks need no history buffer, and cost `0.4%` in size on the corpora and `3.6%` on terminal pages against the best block mode and size.

### 4.7 Reproducible `ustar` Writer for the Release Bundle (`PORT-CMP-11`, `WP-24`)

The F4 capstone's release bundler (`WP-F4I-17`) writes a `.tar.zst`. The Zstd half is `PORT-CMP-09`; the tar half is this file, because without it every archive consumer would write its own header code. It is a writer only. Nothing in the stack reads tar, and the gate checks the output with the system `tar` and Python `tarfile`.

- `TarKind` is `File`, `Directory` or `Symlink`. A directory's path ends with `/`, as the caller passes it.
- `tar_write_header` fills one `512`-byte POSIX.1-1988 `ustar` header in `dst`: `name` (100) and `prefix` (155) split at the first `/` that leaves a name of `1` to `100` bytes (a path that cannot be split to fit returns `0`, and so does an empty one or one with a NUL; the bundler's paths are short and it treats `0` as a build error), octal `mode`, `size` and `mtime` fields, `typeflag` (`0` regular file, `5` directory, `2` symbolic link with `linkname`), `magic` `ustar\0`, `version` `00`, and the header checksum (the sum of the 512 bytes with the checksum field read as eight spaces, written as six octal digits, a NUL and a space). A file larger than `8 GiB - 1` does not fit the 11-digit octal size and returns `0`.
- `TarEntry` carries `size`, `mode`, `mtime` and `kind`. For a reproducible archive the writer always stores `uid = gid = 0` and empty `uname` and `gname`; the caller passes one fixed `mtime` for every entry (`SOURCE_DATE_EPOCH`), a `mode` normalised to `0755` or `0644`, and entries sorted by path bytes. The writer checks none of the ordering: it is the caller's contract, and `AT-CMP-24` checks the result.
- File data follows its header and is padded with `tar_pad_len(size)` zero bytes to a multiple of 512. The archive ends with two 512-byte zero blocks. The bundler streams header, data and padding straight into a `Zstd` encoder stream with `cmp_step`.

---

## 5. Master Granular Execution Plan (`26` WPs, `11` Ports, `24` Acceptance Gates)

### 5.1 Execution Topologies: 5-Way Parallel Swarm OR Single-Writer Linear Duet

- **Stage 0 (`WP-00..WP-03`, Sequential)**: Build/NIKOS scripts, frozen `PORT-CMP-01..02` contracts, `CompressSession` arena, 64-bit forward/backward `BitIo`, zero-init `RingWindow`, and NIKOS-verified Phase-0 seed.
- **Stages 1–3 (`WP-04..WP-23`, 5 Zero-Collision Parallel Worker Tracks `A..E`)**:
  - **Track A (`src/checksum/*`)**: `WP-04..WP-05` (`PORT-CMP-03` `Adler-32`, Slice-by-8 `CRC-32` / `CRC-16`, `XXH32` & `XXH64`).
  - **Track B (`src/deflate/*`)**: `WP-06..WP-10` (`PORT-CMP-04..06` RFC 1951 `Inflate` & `Deflate` L0–9 + RFC 1950 `zlib` + RFC 1952 `gzip`).
  - **Track C (`src/lzw/*`, `src/lz4/*`)**: `WP-11..WP-12`, `WP-22..WP-23` (`PORT-CMP-07` unified GIF/TIFF 12-bit `LZW` + `PORT-CMP-10` `LZ4` Block & Frame).
  - **Track D (`tools/*`, `src/brotli/*`)**: `WP-13..WP-17` (`PORT-CMP-08` RFC 7932 `Brotli` `122,784`-B dictionary generator, streaming decoder for `WOFF2`, and L0–6 encoder).
  - **Track E (`src/zstd/*`)**: `WP-18..WP-21` (`PORT-CMP-09` RFC 8878 `Zstandard` FSE/HUF engine, streaming frame/dict decoder, and L1–9 encoder).
- **Stage 4 (`WP-24..WP-25`, Convergence)**: Unified `npkcompress_api.npk` (the functions the `PORT-IMG-03` and `PORT-SHAPE-03` adapters call) + `tar_ustar.npk` + `npkcompress_cli.npk`, multi-oracle differential sweep (`Silesia`, `Canterbury`, `PngSuite`, Google Fonts `.woff2`, `zstd` `decodecorpus`/golden errors), CVE/zip-bomb suite, the throughput gate, and NIKOS `SAFE` signoff.
- **First-Release Scope (Linux, the 18-repository stack)**. Required: checksums, inflate and the deflate encoder, `zlib`/`gzip`, the `GIF` LZW decoder, the Brotli decoder, the Zstd decoder and encoder, LZ4 Block and Frame, the facade and the ustar writer. Deferred, because no repository of the stack consumes them: `WP-12` (LZW encoder and the `TIFF`/`PDF` mode of `WP-11`), `WP-17` (Brotli encoder), and the formatted-dictionary half of `WP-20`. A deferred work package keeps its id, files and gate; its gate (`AT-CMP-14`, and the encoder and `TIFF` halves of `AT-CMP-10`) is not part of the first-release signoff, and `WP-24` exposes only what exists (`cmp_open_encoder` returns `NO_STREAM` for a codec with no encoder).
- **What consumers can start on, and when**: `PORT-CMP-03` after `WP-05`; `zlib`/`gzip` decode after `WP-10`; `lz4_block_*` after `WP-22`; the Brotli decoder after `WP-16`. Before `WP-24` a consumer imports the codec's own file; the facade adds no behaviour beyond dispatch on `CodecKind`, so moving to it later changes an import line.

### 5.2 Master Work-Package Table (`WP-00..WP-25`)

| WP ID | Stage / Track | Model Tier | Owned Paths (Zero Collision) | Ports (`Consumes -> Provides`) | Granular Deliverable & Verification Gate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `WP-00` | `Stage 0` | `TIER-S` | `nitpick.toml`, `scripts/build.sh`, `scripts/verify_seed.sh`, `scripts/verify_nikos.sh`, `tests/check_npkcompress_plan.py` | `NONE -> NONE` | Out-of-tree `npkc --extra-picky=no-wildx` builder + SROA->`ikos-pp`->`ikos-analyzer` NIKOS script + port/track plan checker (`AT-CMP-01`, `AT-CMP-02`). |
| `WP-01` | `Stage 0` | `TIER-M` | `src/contracts/handles.npk`, `src/contracts/stream_types.npk`, `src/contracts/errors.npk`, `src/session/cmp_session.npk`, `src/seed/npkcompress_seed.npk` | `NONE -> PORT-CMP-01` | Frozen `int64` handles, `CompressLimits`, `TickBudget`, `StepOutcome`, `CmpStatus`, `CompressSession` arena, and NIKOS-verified Phase-0 seed (`AT-CMP-01..03`). |
| `WP-02` | `Stage 0` | `TIER-M` | `src/session/bit_io.npk` | `PORT-CMP-01 -> NONE` | 64-bit LSB-first forward `BitReader`/`BitWriter` + sentinel-checked RFC 8878 `BackwardBitReader` + the `load_le64` / `copy_run` helpers of section 2 rule 5, with the hand-back of unread whole bytes at stream end (`AT-CMP-04`). |
| `WP-03` | `Stage 0` | `TIER-M` | `src/session/ring_window.npk` | `PORT-CMP-01 -> PORT-CMP-02` | Pre-zeroed `RingWindow` enforcing `1 <= dist <= window_have` (**CVE-2026-28920** proof), the same check for contiguous mode, and the match-copy rule of section 4.1 (`dist == 1` fill, doubling copy, runs split at the ring end) (`AT-CMP-04`). |
| `WP-04` | `Stage 1 / Track A` | `TIER-M` | `src/checksum/adler_crc32.npk` | `PORT-CMP-01 -> NONE` | `NMAX=5552` deferred-modulo `Adler-32` + `8 KiB` slice-by-8 IEEE 802.3 `CRC-32` (`0xEDB88320`) + `CRC-16` (`FHCRC`) (`AT-CMP-05`). |
| `WP-05` | `Stage 1 / Track A` | `TIER-M` | `src/checksum/xxhash.npk` | `PORT-CMP-01 -> PORT-CMP-03` | Exact 4-lane `XXH64` (`PRIME64_1..5` + Zstd low-32 LE helper) & `XXH32` (`LZ4` descriptor/block/content helper) (`AT-CMP-05`). |
| `WP-06` | `Stage 1 / Track B` | `TIER-H` | `src/deflate/huff_tables.npk` | `PORT-CMP-01, PORT-CMP-02 -> NONE` | Kraft-completeness validator, combined 2-level decode tables (`9`/`6`-bit roots, `ENOUGH` `852`/`592`) + iterative 15-bit Katajainen package-merge tree builder (`AT-CMP-06`). |
| `WP-07` | `Stage 1 / Track B` | `TIER-H` | `src/deflate/inflate.npk` | `PORT-CMP-01, PORT-CMP-02 -> PORT-CMP-04` | Sans-I/O RFC 1951 streaming inflater: 64-bit fast loop + boundary FSM, cross-alphabet RLE carry, empty-dist tree, illegal `286/287/30/31` guard (`AT-CMP-06`, `AT-CMP-07`). |
| `WP-08` | `Stage 2 / Track B` | `TIER-H` | `src/deflate/deflate_enc.npk` (Part 1: L0–L3 & FastPng) | `PORT-CMP-01, PORT-CMP-02, PORT-CMP-04 -> NONE` | Disjoint-buffer (**CVE-2018-25032** proof) Stored L0, `fdeflate`-style ultra-fast PNG L1, and greedy hash-table L2–3 RFC 1951 encoder (`AT-CMP-08`). |
| `WP-09` | `Stage 2 / Track B` | `TIER-H` | `src/deflate/deflate_enc.npk` (Part 2: L4–L9 Lazy) | `PORT-CMP-01, PORT-CMP-02, PORT-CMP-04 -> PORT-CMP-05` | 32K hash-chain lazy matcher (Levels 4–9) with dynamic block splitting & 15-bit package-merge dynamic Huffman emission. No consumer in the stack needs levels above `3` on a hot path, so this follows `WP-10` when a seat is short (`AT-CMP-08`). |
| `WP-10` | `Stage 2 / Track B` | `TIER-M` | `src/deflate/zlib_gzip.npk` | `PORT-CMP-01..04, PORT-CMP-05 (levels 0..3, from WP-08) -> PORT-CMP-06` | RFC 1950 `zlib` (`CINFO<=7`, `FDICT`) & RFC 1952 `gzip` (**CVE-2022-37434**-safe bounded headers, `FHCRC`, `ISIZE`, multi-member cap) dec/enc (`AT-CMP-09`). |
| `WP-11` | `Stage 1 / Track C` | `TIER-M` | `src/lzw/lzw_codec.npk` (Part 1: Decoder) | `PORT-CMP-01, PORT-CMP-02 -> NONE` | Iterative 4096-slot 12-bit LZW decoder: GIF LSB sub-blocks w/ deferred `CLEAR`, TIFF/PDF MSB w/ `early_change`, `KwKwK` safety. The `GIF` mode is the first-release deliverable and freezes the decoder half of `PORT-CMP-07`; the `TIFF`/`PDF` mode is deferred (`AT-CMP-10`). |
| `WP-12` | `Stage 1 / Track C` (deferred) | `TIER-M` | `src/lzw/lzw_codec.npk` (Part 2: Encoder; starts after `WP-11` has landed) | `PORT-CMP-01, PORT-CMP-02 -> PORT-CMP-07` | Deferred past the first release. Open-addressed hash-trie 4096-slot LZW encoder for GIF89a sub-blocks and TIFF MSB streams (`AT-CMP-10`). |
| `WP-13` | `Stage 1 / Track D` | `TIER-M` | `tools/gen_brotli_static_dict.py`, `src/brotli/static_dict.npk`, `NOTICE` | `PORT-CMP-01, PORT-CMP-03 -> NONE` | SHA-256 (`20e42eb1..53f35c70`) & CRC-32 (`0x5136cb04`) verified `122,784`-B RFC 7932 Appendix A RODATA dictionary + 121 Appendix B word transforms (`AT-CMP-11`). |
| `WP-14` | `Stage 2 / Track D` | `TIER-H` | `src/brotli/brotli_prefix_ctx.npk` | `PORT-CMP-01, PORT-CMP-02 -> NONE` | RFC 7932 simple (`1..4`) & complex (`0..17` accumulated `16`/`17` RLE) Kraft-`32768` prefix codes, `RLE0`+`IMTF` context maps, 4 context LUTs, 704 Insert-Copy LUT (`AT-CMP-12`). |
| `WP-15` | `Stage 2 / Track D` | `TIER-H` | `src/brotli/brotli_dec.npk` (Part 1: Meta-Blocks) | `PORT-CMP-01, PORT-CMP-02 -> NONE` | Sans-I/O RFC 7932 meta-block header, uncompressed/metadata blocks, and 3-category block-type/block-count switch decoder (`AT-CMP-12`, `AT-CMP-13`). |
| `WP-16` | `Stage 3 / Track D` | `TIER-H` | `src/brotli/brotli_dec.npk` (Part 2: Dist & Dict) | `PORT-CMP-01, PORT-CMP-02 -> NONE` | 4-distance ring (`16,15,11,4`), `NPOSTFIX`/`NDIRECT` distance decoder, static-dictionary transform trigger, and **CVE-2026-111497**-proof block-switch status handling. Completes and freezes the decoder half of `PORT-CMP-08` (`AT-CMP-13`, `AT-CMP-23`). |
| `WP-17` | `Stage 3 / Track D` (deferred) | `TIER-H` | `src/brotli/brotli_enc.npk` | `PORT-CMP-01, PORT-CMP-02 -> PORT-CMP-08` | Deferred past the first release. Deterministic RFC 7932 Brotli encoder (Levels 0–6: uncompressed meta-blocks, hash-table LZ77 + static-dict word matcher + canonical prefix emission) (`AT-CMP-14`). |
| `WP-18` | `Stage 2 / Track E` | `TIER-H` | `src/zstd/fse_huf.npk` | `PORT-CMP-01, PORT-CMP-02 -> NONE` | RFC 8878 §4 FSE (tANS) table parser/builder (`LL<=9`, `OF<=8`, `ML<=9` + Predefined `6/5/6`) & 11-bit 1-stream/4-stream backward `HUF` literal codec (`AT-CMP-15`). |
| `WP-19` | `Stage 2 / Track E` | `TIER-H` | `src/zstd/zstd_dec.npk` (Part 1: Frames & Blocks) | `PORT-CMP-01..03 -> NONE` | RFC 8878 frame (`0xFD2FB528`) & skippable parser, window cap, `Block_Size` and decompressed block size `<= min(Window, 128 KiB)` (**RUSTSEC-2026-0344**), Raw/RLE/Literals decoding (`AT-CMP-15`, `AT-CMP-16`). |
| `WP-20` | `Stage 3 / Track E` | `TIER-H` | `src/zstd/zstd_dec.npk` (Part 2: Sequences & Dicts) | `PORT-CMP-01..03 -> NONE` | `zeroSeq` rule, FSE sequence executor, `rep1..3` (`1,4,8`) `ll==0` resolver, raw-content dictionaries, `Frame_Content_Size` and `Dictionary_ID` checks, and `XXH64` low-32 checksum check; `0xEC30A437` formatted dictionaries are deferred (`AT-CMP-16`, `AT-CMP-23`). |
| `WP-21` | `Stage 3 / Track E` | `TIER-H` | `src/zstd/zstd_enc.npk` | `PORT-CMP-01..03 -> PORT-CMP-09` | Tiered, deterministic RFC 8878 Zstd encoder: Raw/RLE incompressible fallback, 11-bit `HUF` literals and all four sequence table modes at every level, L1–3 single hash, L4–9 tagged rows + 8-byte hash with lazy matching. Completes and freezes `PORT-CMP-09` (`AT-CMP-17`, `AT-CMP-23`). |
| `WP-22` | `Stage 2 / Track C` | `TIER-M` | `src/lz4/lz4_codec.npk` (Part 1: LZ4 Block) | `PORT-CMP-01, PORT-CMP-02 -> NONE` | **CVE-2021-3520**-proof contiguous-mode LZ4 Block decoder & fast encoder (`16 KiB` `Lz4HashTable`) that obeys the last-5-literal / 12-byte tail rules; freezes `lz4_block_bound`/`decode`/`encode` of section 3.3 (`AT-CMP-18`, `AT-CMP-23`). |
| `WP-23` | `Stage 2 / Track C` | `TIER-M` | `src/lz4/lz4_codec.npk` (Part 2: LZ4 Frame) | `PORT-CMP-01..03 -> PORT-CMP-10` | LZ4 Frame (`0x184D2204`) & skippable streaming decoder/encoder with `XXH32` descriptor, block, and content checksum verification (`AT-CMP-18`, `AT-CMP-23`). |
| `WP-24` | `Stage 4` | `TIER-M` | `src/api/npkcompress_api.npk`, `src/api/tar_ustar.npk`, `src/bin/npkcompress_cli.npk`, `README.md` | `PORT-CMP-01..10 -> PORT-CMP-11` | Streaming and one-shot facade of section 3.3 (dispatch on an explicit `CodecKind`, `cmp_sniff` as a separate helper), the reproducible ustar writer of section 4.7, and the CLI (`encode`, `decode`, `bench`, `tar-zst`) (`AT-CMP-19`, `AT-CMP-20`, `AT-CMP-24`). Its NIKOS harness covers the tar writer, `cmp_sniff` and `cmp_encode_bound`. The session functions are left to `WP-25`: a harness that steps a session reaches every codec at once and did not end within 20 minutes. |
| `WP-25` | `Stage 4` | `TIER-H` | `tests/differential_corpus_oracle.py`, `tests/cve_zipbomb_fuzzer.py`, `tests/bench_throughput.py`, `tests/wp25_proofs.py`, `tests/corpora.lock`, `tests/data/` | `PORT-CMP-01..11 -> NONE` | Full differential sweep (`Silesia`, `Canterbury`, `PngSuite`, Google Fonts `.woff2`, `zstd` golden tests), CVE/zip-bomb fuzzer, throughput comparison, `npkc --obligations` & NIKOS `SAFE` signoff. `tests/wp25_session.npk` has the harnesses for all functions that no other one calls: the session functions and the stream store behind them (one codec per entry point), the zlib and gzip encoders, and the one-shot functions. Its scripts run every work package's own tests (see the note below) in one sweep and add the cross-codec corpora (`AT-CMP-21`, `AT-CMP-22`, `AT-CMP-23`). |

**Test files.** Every work package also owns the files `tests/wpNN_*` (its own number as the prefix): the `.npk` test programs that call its code and the `.py` drivers that compare their output with the reference modules. A gate is run by the files of the work packages that list it, from the stage in which they land; nothing waits for the Stage 4 CLI. `WP-25`'s scripts call these and do not replace them.

**Sequencing inside a shared file.** Where two work packages share a file (`deflate_enc.npk`, `lzw_codec.npk`, `brotli_dec.npk`, `zstd_dec.npk`, `lz4_codec.npk`), the second starts only after the first has landed, and they are in the same track, so one seat holds the file at a time.

---

## 6. Machine-Checkable Acceptance Gates (`AT-CMP-01..24`)

**Inputs.** Every external corpus a gate names (Silesia, Canterbury, PngSuite, `google/brotli` `tests/testdata`, `facebook/zstd` `tests/golden-*` and a `decodecorpus` output set generated once with a recorded seed, the Wuffs and zlib test streams, the font files) is listed in `tests/corpora.lock` with its URL and SHA-256 and is fetched into the CI cache by a separate, explicit step (`tests/corpora.py`); no gate uses the network. A gate whose corpus is missing prints that it was skipped and why, and the Stage 4 signoff does not accept a skipped gate. "Reference" means the C library behind the CI image's Python module (`zlib`, `brotli`, `zstandard`, `lz4`, `xxhash`); each script prints the versions it ran against. A reference must contain the fix for the class a gate reproduces. Distributions patch a library without changing the version it reports (Ubuntu's `brotli 1.2.0` has the fix for CVE-2026-111497), so the script gives the reference its own reproducer and fails if the reference does not refuse it.

| Gate ID | Stage | Concrete Pass / Fail Verification Criterion |
| :--- | :--- | :--- |
| `AT-CMP-01` | `Stage 0` | `scripts/verify_seed.sh` compiles `src/seed/npkcompress_seed.npk` (`--extra-picky=no-wildx`) to zero-libc static ELFs with `-O0 == -O2` exit `0`. |
| `AT-CMP-02` | `Stage 0` | `check_npkcompress_plan.py` verifies `0` file collisions across Tracks `A..E` and 100% port ownership parity across `WP-00..WP-25`. |
| `AT-CMP-03` | `Stage 0` | NIKOS (`SROA -> ikos-pp -> ikos-analyzer`) proves `npk.npkcompress_seed.nikos_proof_harness` `SAFE` (`0` unsafe checks, `0` warnings). |
| `AT-CMP-04` | `Stage 0` | `RingWindow` and contiguous mode reject `dist > window_have` across 1-byte and 4-KiB chunked streaming boundaries (CVE-2026-28920 class; the reproducer is a self-written stream whose first match reaches before the first output byte), delivering `0` bytes that the stream did not produce. `load_le64` equals eight checked byte reads at every offset `0..15` of a 32-byte buffer and refuses a position within 7 bytes of the end; overlapping match copies with `dist` `1..32` and `len` `1..300` equal a byte-at-a-time reference. |
| `AT-CMP-05` | `Stage 1` | `Adler-32`, Slice-by-8 `CRC-32`, `XXH32`, and `XXH64` match Python `zlib` / `xxhash` bit-for-bit across `0 B..10 MiB` alignments (`0..15`-byte offsets). |
| `AT-CMP-06` | `Stage 1` | `huff_tables.npk` builds tables of exactly `852` and `592` entries for code-length sets that reach those maxima (found by the test script's own port of zlib `examples/enough.c`; the CVE-2005-1849 class), never exceeds them on `100,000` random complete sets, and rejects oversubscribed Kraft trees before writing a single table slot. The package-merge builder's lengths satisfy Kraft equality and the limit (`15`, and `7` for the code-length alphabet) on `100,000` random histograms and are optimal on those small enough to check exhaustively. |
| `AT-CMP-07` | `Stage 1` | `inflate.npk` agrees with Python `zlib` (same bytes, or both reject) on the Wuffs `test/data/artificial-deflate/` streams, the streams of zlib `test/infcover.c`, and the script's own edge vectors (`LEN != ~NLEN`, cross-alphabet `HLIT->HDIST` RLE carry, empty distance tree, single distance code, missing end-of-block, illegal `286/287/30/31` bitstream codes), each fed whole and in `1`-byte pieces. After `StreamDone`, `total_in` equals the stream's true length for streams followed by `0..16` extra bytes. |
| `AT-CMP-08` | `Stage 2` | `deflate_enc.npk` Levels `0..9` + `FastPng` round-trip 0-byte-diff through both `npkcompress` and Python `zlib` across all 12 Silesia & 11 Canterbury files (`0` `-O0` vs `-O2` output drift; the CVE-2018-25032 class is covered by an input of all-distinct distant matches that fills the symbol buffer). Level `6` output is no more than `10%` larger than `zlib` level `6` on the Silesia total, and no output exceeds `cmp_encode_bound`. |
| `AT-CMP-09` | `Stage 2` | `zlib_gzip.npk` rejects `CINFO > 7`, bad `% 31` `FCHECK`, mismatched `Adler-32`/`CRC-32`/`ISIZE`/`FHCRC`, and CVE-2022-37434 oversized `FEXTRA` headers; decodes the concatenated `IDAT` payloads of `PngSuite` `z00`/`z03`/`z06`/`z09` (extracted by the test script) to the bytes Python `zlib` gives; handles multi-member `gzip`, trailing zero padding and a member cap as section 4.3 states. |
| `AT-CMP-10` | `Stage 1` | First release: the `GIF` decoder reproduces the index streams Pillow decodes from a set of GIFs the test script writes with Pillow and by hand (including 4096-full deferred-`CLEAR` streams, `min_code_size` `1..11`, `KwKwK`, and out-of-range codes, which must fail). Deferred with `WP-12`: encoder round-trip in GIF89a mode and TIFF 6.0 MSB `early_change` mode. |
| `AT-CMP-11` | `Stage 1` | `static_dict.npk` equals `122,784` bytes with IEEE CRC-32 `0x5136CB04` and SHA-256 `20e42eb1b511c21806d4d227d07e5dd06877d8ce7b3a817f378f313653f35c70`, and all 121 Appendix B transforms applied to `200` sampled dictionary words equal a Python model whose `(prefix, operation, suffix)` triples the test script parses from the text of RFC 7932 Appendix B (`tests/data/rfc7932.txt`), so the table is not copied by hand twice. |
| `AT-CMP-12` | `Stage 2` | Brotli prefix/context engine passes RFC 7932 §3.5 accumulated `16`/`17` repeat vectors, Kraft-`32768` checks, and `RLE0`+`IMTF` context map decoding. |
| `AT-CMP-13` | `Stage 3` | `brotli_dec.npk` decodes `100%` of `google/brotli/tests/testdata/*` 0-byte-diff, whole and in `1`-byte pieces, rejects both CVE-2026-111497 reproducers of section 4.5 (commands and distances) with a format error that stays set on every later call, returns to its streaming caller within `65,536` zero-output commands, and holds every length in `int64` (CVE-2020-8927 needed chunks above `2 GiB`). |
| `AT-CMP-14` | `Stage 3` (deferred with `WP-17`) | `brotli_enc.npk` Levels `0..6` round-trip 0-byte-diff through both `brotli_dec.npk` and the reference decoder (Python `brotli`) across Canterbury & Silesia slices. |
| `AT-CMP-15` | `Stage 2` | Zstd `FSE` & 1-stream/4-stream backward `HUF` enforce `accuracy_log` caps (`9/8/9` & `11`-bit `HUF`) and reject `0x00` missing-sentinel backward bitstreams. |
| `AT-CMP-16` | `Stage 3` | `zstd_dec.npk` decodes `100%` of `facebook/zstd` `decodecorpus` (including `0xEC30A437` dictionaries & `rep1..3` `ll==0` shifts) 0-byte-diff, and rejects every file of `golden-decompression-errors/*` (`zeroSeq_extraneous.zst` among them) plus the script's own frames: a block that decodes past `Block_Maximum_Size` (RUSTSEC-2026-0344 class), a `Window_Descriptor` above the cap, a wrong `Frame_Content_Size`, and a missing dictionary. `decodecorpus` runs with fixed seeds recorded in `tests/wp20_zstd_seq.py` (`960` frames; `--make-corpus` builds the set from a `facebook/zstd` checkout and checks its SHA-256); its formatted-dictionary frames are deferred with that half of `WP-20`. A second decoder in the script, written from the format text alone, judges hand-made and `8,000` damaged frames beside the reference. |
| `AT-CMP-17` | `Stage 3` | `zstd_enc.npk` Levels `1..9` round-trip 0-byte-diff through both `zstd_dec.npk` and the reference decoder (`libzstd` `1.5.7`, one-shot and streaming) with verified low-32 `XXH64` content checksums, across Silesia and Canterbury. Small inputs are also cut, flushed and given dictionaries in many ways, and go through the strict format model of `WP-20`, which must meet every block type, literals form, table mode and offset code. One stream crosses `4 GiB`. Level `3` output is no more than `25%` larger than reference `zstd -3` on the Silesia total (the bound that separates Huffman-coded literals from raw ones), and two runs and the `-O0` and `-O2` builds give identical bytes. |
| `AT-CMP-18` | `Stage 2` | `lz4_codec.npk` Block & Frame (`0x184D2204`) round-trip 0-byte-diff against the reference (Python `lz4`: its decoder reads our output, ours reads its output) across `0 B .. 16 MiB` inputs, and reject length chains that exceed the output cap (CVE-2021-3520 class), `offset == 0`, an offset before the start of output, and a block cut inside a sequence. |
| `AT-CMP-19` | `Stage 4` | Facade gate on the `PORT-IMG-03` usage pattern (self-contained; `npkimg` is built after this repository and owns the cutover gate `AT-IMG-23`): for every `PngSuite` file the test script extracts the `IDAT` stream and the filtered size from `IHDR`; `cmp_step` with `max_output_bytes` set to that size and `src`/`dst` chunks from `1` B to `64` KiB gives the bytes Python `zlib` gives; one byte more or less of declared size fails; `cmp_decode_all` gives the same bytes; the deflate encoder's output for the same data inflates back identically. |
| `AT-CMP-20` | `Stage 4` | Facade gate on the `PORT-SHAPE-03` usage pattern (self-contained): the test script cuts the compressed table streams out of at least `50` `.woff` (`zlib`) and `.woff2` (`Brotli`) files, static and variable, Latin and CJK, listed in `tests/corpora.lock`, and `cmp_decode_all` returns the bytes Python `zlib` / `brotli` return, with `dst` sized from the container's declared lengths. |
| `AT-CMP-21` | `Stage 4` | `cve_zipbomb_fuzzer.py` runs bombs it generates for every codec (a `1032:1` DEFLATE zero run of `10 GiB`, Brotli and Zstd run-length frames above `10000:1`, a Zstd frame declaring a `1 TiB` window, an LZ4 block of overlapping matches, a `gzip` file of `100,000` empty members), the reproducers of section 4, and `100,000` mutated bitstreams per codec from a fixed seed under `1`-byte streaming feed (every fifth again under one tight limit, half of these in one piece): `0` traps (no run exits through `failsafe`), `wild_live_count() == 0` at exit, no output past `max_output_bytes`, no session allocation past `max_window_bytes` plus the fixed table sizes, every run returns within its `max_ticks`, and every error is sticky. |
| `AT-CMP-22` | `Stage 4` | `wp25_proofs.py`: the full `npkcompress` library compiles `--extra-picky=no-wildx` with `0` floating-point instructions in `.ll`, `0` recursion and `0` indirect calls. `=>! wild` appears only in the helpers of section 2 rule 5. A NIKOS harness calls every library function, and each entry point is `SAFE` with `0` errors, `0` warnings and `0` unproven places. An access that is unreachable from every harness is not proven by that: `tests/nikos_unreached.json` records how many there are per function, which may not grow (2026-12-29: `22,189` of `22,229` accesses and divisions reached, `40` not). Z3 decides every row of `npkc --obligations`: the rows about division are all discharged, and `tests/open_obligations.json` records the others that stay open, per function and kind, which may not grow. Corrected 2026-12-29: the gate used to ask for all rows to be discharged. That cannot be met: of `5,146` rows, `2,623` are discharged; `2,129` do not hold for every argument, since a row does not know what the callers guarantee; `59` are undecided and `335` are of a kind that `npkc` does not state. All `2,523` keep their run-time check. |
| `AT-CMP-23` | `Stage 4` | Throughput, relative to the reference C libraries on the same host in the same run (`bench_throughput.py`; each side is timed in-process on a buffer already in memory, best of `5`, `-O2` build, single thread; the script prints MB/s for both and the reference versions). Inputs: the Silesia corpus as one `tar` for DEFLATE, Zstd and LZ4 Frame; the `.woff2` streams of `AT-CMP-20` for Brotli; and for LZ4 Block a generated terminal page set (`10,000` pages of `64 x 80` 16-byte cells built from this repository's own source text, the shape `npkterm` compresses). Floor: every decoder and every encoder row (inflate, deflate level `1`, Brotli decode, Zstd decode, Zstd level `3` encode, LZ4 Frame decode, `lz4_block_decode`, `lz4_block_encode`) reaches at least `0.25x` the throughput of its reference on the same input. `crc32_update`, `adler32_update` and `xxh64` are timed and reported without a floor, because a reference build may use carry-less multiply, which slice-by-8 cannot match. The floor is set to catch a codec that has lost its fast loop (a bit-at-a-time decoder runs near `0.05x`), not to rank against tuned C; the measured ratios are recorded in `README.md`, and the floor for a row is raised to half its measured ratio once that is known (done 2026-12-29: inflate `0.42x`, deflate level `1` `0.39x`, Zstd level `3` encode `0.33x`, Brotli decode `0.32x`, `lz4_block_decode` `0.29x`; for Zstd decode, LZ4 Frame decode and `lz4_block_encode` half is below `0.25x`, which stays). |
| `AT-CMP-24` | `Stage 4` | `npkcompress_cli tar-zst` over a fixed file tree (regular files of `0 B`, `1 B`, `511 B`, `512 B` and `5 MiB`, a directory, a symbolic link, a path of `150` bytes) with a fixed `mtime` writes byte-identical archives on two runs and from the `-O0` and `-O2` builds; `zstd -d` then `tar -tvf` and Python `tarfile` list the same names, sizes, modes and link targets and extract identical bytes; a path that cannot be split into `155 + 100` bytes makes `tar_write_header` return `0`. |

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
