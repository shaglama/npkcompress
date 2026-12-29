# npkcompress

Compression for the npk GUI stack, written in [Nitpick](../nitpick) without libc or C libraries.
It needs no dependency at run time. Every decoder is meant for untrusted input: it checks each access, works within limits
that the caller sets, and reports a damaged stream as a status, never as a trap.

| Format | `CodecKind` | Decode | Encode | Memory of an open stream |
| :--- | :--- | :--- | :--- | :--- |
| DEFLATE (RFC 1951) | `DeflateRaw` | yes | levels 0 to 9 | decoder 7 KiB + 32 KiB window; encoder 1.3 MiB |
| zlib (RFC 1950) | `Zlib` | yes, with dictionary | levels 0 to 9, with dictionary | the same |
| gzip (RFC 1952) | `Gzip` | yes, all members | levels 0 to 9 | the same |
| Brotli (RFC 7932) | `Brotli` | yes | no | 48 KiB to 2.7 MB + window, at most 16 MiB |
| Zstandard (RFC 8878) | `Zstd` | yes, all frames, with raw-content dictionary | levels 1 to 9, with raw-content dictionary | decoder 280 KiB + window; encoder 0.9 to 8.8 MiB + 640 KiB to 5 MiB window |
| LZ4 Frame | `Lz4Frame` | yes, all frames | level 0 | decoder 64 KiB window; encoder 0.5 MiB |
| LZ4 Block | `Lz4Block` | one shot only | level 0, one shot only | none |
| GIF LZW | `LzwGif` | yes | no | 28 KiB |

Also here: CRC-32, Adler-32, XXH32, XXH64, and a writer for `ustar` headers.

## Use

Import the facade by relative path from a sibling checkout:

```nitpick
use "../../npkcompress/src/api/npkcompress_api.npk".*;

// The filtered bytes of a PNG image, whose size IHDR tells.
func:unpack_idat = bool(fixed uint8[]:idat, uint8[]:image) never fails {
    CompressLimits:lim = CompressLimits{
        max_output_bytes: image.len, max_window_bytes: 32768i64, max_expansion_ratio: 0i64,
        max_members: 1i64, max_header_bytes: 65536i64, max_ticks: 0i64 };
    CompressSession:s = raw cmp_session_new(lim);
    StepOutcome:r = raw cmp_decode_all(@s, CodecKind.Zlib, NO_DICT, idat, image);
    pass ((r.status == StepStatus.StreamDone) && (r.total_out == image.len));
};
```

There are two ways to run a codec, and both take any `CodecKind`:

- **One shot.** `cmp_decode_all` and `cmp_encode_all` need the whole input, and room for the whole output.
  `cmp_encode_bound` tells how much room always suffices for encoding.
- **In pieces.** `cmp_open_decoder` or `cmp_open_encoder` opens a stream, and `cmp_step` takes any amount of input and
  output room. It says how much of each it used, and what it waits for: `NeedsMoreInput`, `HasMoreOutput`, `StreamDone`
  or `ErrFailed`. Pass `FlushMode.Finish` with the last piece. A session holds up to 64 streams of any kinds.
  `cmp_reset` starts a new stream with the same memory, and `cmp_close` gives the memory back.

What to know before relying on it:

- **Open can refuse.** A codec that does not exist, a level out of range, a dictionary of another codec, or a full table
  gives `NO_STREAM`. The one-shot calls answer `ErrUnsupportedCodec` or `ErrInvalidStream` instead.
- **A size that does not match is yours to notice.** A stream longer than `max_output_bytes` fails. A stream that is
  shorter than you expect ends with `StreamDone`, so compare `total_out`.
- **Trailing bytes are not an error.** `total_in` is the exact length of the stream.
- **`max_window_bytes` is a quota for the session.** It pays for the windows of all open decoders and Zstandard encoders,
  and for dictionaries. A stream that finds no room fails with `ErrWindowLimitExceeded`, and the others go on. Fixed
  tables, and the buffers of the DEFLATE and LZ4 encoders, are not counted. One-shot calls reserve nothing. For them the
  limit only judges the window that a zlib, gzip, Brotli or LZ4 stream declares, and 0 turns that off.
- **`max_ticks` is per call.** It counts bytes read, bytes written and table entries built.

`cmp_sniff` guesses the container from the first four bytes. The library itself never guesses.

The signatures are frozen in section 3.3 of the
[blueprint](research/NPKCOMPRESS-MASTER-BLUEPRINT.md), which also has the rules that every codec keeps.

## Command line

`scripts/build.sh -o DIR src/bin/npkcompress_cli.npk` builds `DIR/npkcompress_cli.O2`.

```text
npkcompress encode CODEC LEVEL INPUT OUTPUT
npkcompress decode CODEC INPUT OUTPUT
npkcompress tar-zst LEVEL MTIME DIRECTORY OUTPUT
npkcompress bench codec CODEC LEVEL INPUT [PIECE]
npkcompress bench decode CODEC INPUT DECODED_SIZE
npkcompress bench checksum crc32|adler32|xxh64 INPUT
```

`CODEC` is `deflate`, `zlib`, `gzip`, `zstd` or `lz4`, and for decoding also `brotli` or `lzw-gif`. `OUTPUT` must not
exist yet, and is removed again after an error. `tar-zst` writes the same bytes for the same tree every time: entries
in the order of their path bytes, one time for all of them, owner 0, and modes 0755 or 0644. `bench` prints
the name, bytes in, bytes out (or the sum) and the best of five times in nanoseconds.

## Tests

Each work package has its own driver, `tests/wpNN_*.py`. It builds at `-O0` and `-O2`, compares with the reference
libraries, and runs the NIKOS static analysis. `python3 tests/wp24_api.py --fetch` downloads the fonts and images that
`tests/corpora.lock` names. The tests themselves never use the network.

NIKOS checks every memory access and division that the harnesses in the drivers' test programs reach.
`tests/nikos_unproven.json` counts the places that it leaves open in each function. At present there are none, and a new
one fails the gate. No harness reaches the session functions of the facade, the zlib and gzip encoders and a few
one-shot functions so far. At run time the compiler's own check still stands in front of every index.
