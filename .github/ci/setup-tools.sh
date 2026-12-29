#!/usr/bin/env bash
# .github/ci/setup-tools.sh TOOLS_DIR [--with-corpora] [--with-z3]
#
# Gets every tool scripts/ci.sh needs onto a GitHub-hosted Ubuntu 24.04 runner, from the pins in
# .github/ci/pins.env, and writes TOOLS_DIR/env.sh for the next step to source. Everything downloaded
# is checked against its sha256 before use, on a cache hit too.
#
# NPKCOMPRESS_CI_SKIP_APT=1 still fetches and checks the LLVM packages, but skips apt installs, and
# uses the llc/opt/ld.lld and C libraries already on the host (for a local trial without root).
set -euo pipefail

T="$(mkdir -p "$1" && cd "$1" && pwd)"
shift
WITH_CORPORA=0
WITH_Z3=0
for arg in "$@"; do
    case "$arg" in
        --with-corpora) WITH_CORPORA=1 ;;
        --with-z3) WITH_Z3=1 ;;
        *) echo "[setup] error: unknown flag $arg" >&2; exit 1 ;;
    esac
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
# shellcheck source=pins.env
source "$HERE/pins.env"

say() { echo "[setup] $*"; }
die() { echo "[setup] error: $*" >&2; exit 1; }
check_sha() { # file sha256
    local got
    got="$(sha256sum "$1" | cut -d' ' -f1)"
    [[ "$got" == "$2" ]] || die "$1: sha256 $got, expected $2"
}
fetch() { # url file sha256: download unless a good copy is already there
    if [[ -f "$2" ]] && [[ "$(sha256sum "$2" | cut -d' ' -f1)" == "$3" ]]; then return 0; fi
    curl -fsSL --retry 3 -o "$2.part" "$1"
    check_sha "$2.part" "$3"
    mv "$2.part" "$2"
}

# 1. LLVM 20.1.8 (llc, opt, ld.lld) + Ubuntu 24.04 C reference libraries
mkdir -p "$T/debs"
debs=()
while read -r spec; do
    [[ -n "$spec" ]] || continue
    pkg="${spec%%:*}"; sha="${spec#*:}"
    f="$T/debs/${pkg}_${LLVM_DEB_VER}_amd64.deb"
    fetch "$LLVM_POOL/${pkg}_${LLVM_DEB_VER}_amd64.deb" "$f" "$sha"
    debs+=("$f")
done <<< "$LLVM_DEBS"
say "${#debs[@]} LLVM packages fetched and checked"
if [[ "${NPKCOMPRESS_CI_SKIP_APT:-0}" != "1" ]]; then
    say "installing ${#debs[@]} LLVM packages and C reference libraries"
    sudo apt-get update -qq
    sudo apt-get install -y -qq --no-install-recommends \
        "${debs[@]}" libzstd1 zstd libbrotli1 liblz4-1 libxxhash0 >/dev/null
    LLVM_BIN=/usr/lib/llvm-20/bin
else
    LLVM_BIN="${LLVM_BIN:-/usr/lib/llvm-20/bin}"
    [[ -x "$LLVM_BIN/llc" ]] || LLVM_BIN="$(dirname "$(readlink -f "$(command -v llc)")")"
fi
for t in llc opt ld.lld; do
    [[ -x "$LLVM_BIN/$t" ]] || die "$LLVM_BIN/$t is missing"
    "$LLVM_BIN/$t" --version | grep -q "$LLVM_VERSION" || die "$LLVM_BIN/$t is not LLVM $LLVM_VERSION"
done
say "LLVM $LLVM_VERSION: $LLVM_BIN"
export PATH="$LLVM_BIN:$PATH"
LLC="$LLVM_BIN/llc"; LLD="$LLVM_BIN/ld.lld"

# 2. The Nitpick compiler at NITPICK_COMMIT (INSTALL.md section 3)
B="$T/npk/build"
if [[ -f "$B/npkc.ll" && -x "$B/npkc" && -f "$B/npkrt.o" && -d "$T/npk/lib" ]] \
   && [[ "$(sha256sum "$B/npkc.ll" | cut -d' ' -f1)" == "$NITPICK_IR_SHA256" ]]; then
    say "compiler from cache"
else
    rm -rf "$T/npk-src" "$T/npk"
    git init -q "$T/npk-src"
    git -C "$T/npk-src" fetch -q --depth 1 "$NITPICK_REPO" "$NITPICK_COMMIT"
    git -C "$T/npk-src" checkout -q FETCH_HEAD
    [[ "$(git -C "$T/npk-src" rev-parse HEAD)" == "$NITPICK_COMMIT" ]] || die "compiler checkout is not $NITPICK_COMMIT"
    mkdir -p "$B"
    (
        cd "$T/npk-src"
        asm="$LLC -O0 -filetype=obj -relocation-model=static"
        $asm runtime/npkrt.ll -o "$B/npkrt.o"
        $asm bootstrap/seed/stage1.ll -o "$B/builder.o"
        "$LLD" -static -o "$B/builder" "$B/builder.o" "$B/npkrt.o"
        ulimit -n 1024
        "$B/builder" src/npkc.npk -o "$B/npkc.ll"
        check_sha "$B/npkc.ll" "$NITPICK_IR_SHA256"
        $asm "$B/npkc.ll" -o "$B/npkc.o"
        "$LLD" -static -o "$B/npkc" "$B/npkc.o" "$B/npkrt.o"
    )
    cp -R "$T/npk-src/lib" "$T/npk/lib"
    rm -rf "$T/npk-src" "$B/builder" "$B/builder.o" "$B/npkc.o"
    say "compiler built at $NITPICK_COMMIT"
fi
check_sha "$B/npkc.ll" "$NITPICK_IR_SHA256"
check_sha "$B/npkc" "$NPKC_SHA256"
check_sha "$B/npkrt.o" "$NPKRT_O_SHA256"
say "npkc.ll, npkc and npkrt.o match their pinned sha256"
# tests/wp13_static_dict.npk imports ../../nitpick/lib/nhash.npk; provide the pinned compiler's lib/ there on runners.
if [[ ! -d "$REPO/../nitpick/lib" ]]; then
    mkdir -p "$REPO/../nitpick"
    ln -sfn "$T/npk/lib" "$REPO/../nitpick/lib"
fi

# 3. Standalone CPython 3.14.11 + hashed Pillow wheel
PY_TAR="$T/cpython-3.14.11.tar.gz"
fetch "$CPYTHON_URL" "$PY_TAR" "$CPYTHON_SHA256"
if [[ ! -x "$T/python/bin/python3.14" || ! -f "$T/python/.sha256" || "$(cat "$T/python/.sha256")" != "$CPYTHON_SHA256" ]]; then
    rm -rf "$T/python" "$T/venv"
    tar -xzf "$PY_TAR" -C "$T"
    echo "$CPYTHON_SHA256" > "$T/python/.sha256"
fi
REQ_SHA="$(sha256sum "$HERE/requirements.txt" | cut -d' ' -f1)"
if [[ ! -x "$T/venv/bin/python" || ! -f "$T/venv/.req-sha" || "$(cat "$T/venv/.req-sha")" != "$REQ_SHA" ]]; then
    rm -rf "$T/venv"
    "$T/python/bin/python3.14" -m venv "$T/venv"
    "$T/venv/bin/pip" install -q --disable-pip-version-check --no-deps --only-binary=:all: --require-hashes -r "$HERE/requirements.txt"
    echo "$REQ_SHA" > "$T/venv/.req-sha"
fi
"$T/venv/bin/python" -I -c 'import compression.zstd, PIL, sys; print("[setup] Python", sys.version.split()[0], "Pillow", PIL.__version__)'

# 4. Pinned libbrotli v1.2.1 (fixes CVE-2026-111497) and libzstd v1.5.7 (matches RFC 8878 strictness)
mkdir -p "$T/lib"
if [[ -f "$T/lib/.brotli-commit" && "$(cat "$T/lib/.brotli-commit")" == "$BROTLI_LIB_COMMIT" && -f "$T/lib/libbrotlidec.so.1" ]]; then
    say "libbrotli v1.2.1 from cache"
else
    rm -rf "$T/brotli-src" "$T/brotli-bld" "$T/lib"/libbrotli* "$T/lib/.brotli-commit"
    git init -q "$T/brotli-src"
    git -C "$T/brotli-src" fetch -q --depth 1 "$BROTLI_REPO" "$BROTLI_LIB_COMMIT"
    git -C "$T/brotli-src" checkout -q FETCH_HEAD
    [[ "$(git -C "$T/brotli-src" rev-parse HEAD)" == "$BROTLI_LIB_COMMIT" ]] || die "brotli checkout is not $BROTLI_LIB_COMMIT"
    cmake -S "$T/brotli-src" -B "$T/brotli-bld" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DBROTLI_DISABLE_TESTS=ON >/dev/null
    cmake --build "$T/brotli-bld" -j"$(nproc)" --target brotlicommon brotlidec brotlienc >/dev/null
    cp -a "$T/brotli-bld"/libbrotli*.so* "$T/lib/"
    echo "$BROTLI_LIB_COMMIT" > "$T/lib/.brotli-commit"
    rm -rf "$T/brotli-src" "$T/brotli-bld"
    say "libbrotli v1.2.1 built at $BROTLI_LIB_COMMIT"
fi
if [[ -f "$T/lib/.zstd-commit" && "$(cat "$T/lib/.zstd-commit")" == "$ZSTD_LIB_COMMIT" && -f "$T/lib/libzstd.so.1" ]]; then
    say "libzstd v1.5.7 from cache"
else
    rm -rf "$T/zstd-src" "$T/lib"/libzstd* "$T/lib/.zstd-commit"
    git init -q "$T/zstd-src"
    git -C "$T/zstd-src" fetch -q --depth 1 "$ZSTD_CORPUS_REPO" "$ZSTD_LIB_COMMIT"
    git -C "$T/zstd-src" checkout -q FETCH_HEAD
    [[ "$(git -C "$T/zstd-src" rev-parse HEAD)" == "$ZSTD_LIB_COMMIT" ]] || die "zstd checkout is not $ZSTD_LIB_COMMIT"
    make -s -j"$(nproc)" -C "$T/zstd-src/lib" libzstd >/dev/null
    cp -L "$T/zstd-src/lib/libzstd.so.1.5.7" "$T/lib/libzstd.so.1.5.7"
    ln -sfn libzstd.so.1.5.7 "$T/lib/libzstd.so.1"
    ln -sfn libzstd.so.1.5.7 "$T/lib/libzstd.so"
    echo "$ZSTD_LIB_COMMIT" > "$T/lib/.zstd-commit"
    rm -rf "$T/zstd-src"
    say "libzstd v1.5.7 built at $ZSTD_LIB_COMMIT"
fi
LD_LIBRARY_PATH="$T/lib" "$T/venv/bin/python" -I -c '
import ctypes, os, sys
d = sys.argv[1]
b = ctypes.CDLL(os.path.join(d, "libbrotlidec.so.1")); b.BrotliDecoderVersion.restype = ctypes.c_uint32
bv = b.BrotliDecoderVersion()
assert (bv >> 24, (bv >> 12) & 0xfff, bv & 0xfff) == (1, 2, 1), hex(bv)
z = ctypes.CDLL(os.path.join(d, "libzstd.so.1")); z.ZSTD_versionString.restype = ctypes.c_char_p
assert z.ZSTD_versionString() == b"1.5.7", z.ZSTD_versionString()
print("[setup] verified libbrotli 1.2.1 and libzstd 1.5.7 in", d)
' "$T/lib"

# 5. Z3 4.16.0 (optional, for the z3-obligations job)
Z3_BIN=""
if (( WITH_Z3 )); then
    Z3_ZIP="$T/z3-4.16.0.zip"
    fetch "$Z3_URL" "$Z3_ZIP" "$Z3_SHA256"
    Z3_BIN="$T/z3/z3-4.16.0-x64-glibc-2.39/bin/z3"
    if [[ ! -x "$Z3_BIN" ]]; then
        rm -rf "$T/z3"
        mkdir -p "$T/z3"
        "$T/venv/bin/python" -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$Z3_ZIP" "$T/z3"
        chmod +x "$Z3_BIN"
    fi
    "$Z3_BIN" --version | grep -q 'version 4.16.0 ' || die "z3 is not 4.16.0"
    say "Z3 verified: $("$Z3_BIN" --version)"
fi

# 6. External corpora (sha256 verified against tests/corpora.lock on every run)
if (( WITH_CORPORA )); then
    say "verifying external corpora against tests/corpora.lock"
    if ! "$T/venv/bin/python" -B "$REPO/tests/corpora.py"; then
        if [[ ! -d "$HOME/.cache/npkcompress/corpora/brotli/upstream" ]] \
           || ! "$T/venv/bin/python" -B -c "import sys; sys.path.insert(0, '$REPO/tests'); from corpora import missing; sys.exit(bool(missing('brotli')))"; then
            rm -rf "$T/brotli-corpus-src" "$HOME/.cache/npkcompress/corpora/brotli/upstream"
            git init -q "$T/brotli-corpus-src"
            git -C "$T/brotli-corpus-src" fetch -q --depth 1 "$BROTLI_REPO" "$BROTLI_CORPUS_COMMIT"
            git -C "$T/brotli-corpus-src" checkout -q FETCH_HEAD
            "$T/venv/bin/python" -B "$REPO/tests/wp16_brotli_dec.py" --make-corpus "$T/brotli-corpus-src"
            rm -rf "$T/brotli-corpus-src"
        fi
        if [[ ! -d "$HOME/.cache/npkcompress/corpora/zstd" ]] \
           || ! "$T/venv/bin/python" -B -c "import sys; sys.path.insert(0, '$REPO/tests'); from corpora import missing; sys.exit(bool(missing('zstd')))"; then
            rm -rf "$T/zstd-corpus-src" "$HOME/.cache/npkcompress/corpora/zstd"
            git init -q "$T/zstd-corpus-src"
            git -C "$T/zstd-corpus-src" fetch -q --depth 1 "$ZSTD_CORPUS_REPO" "$ZSTD_CORPUS_COMMIT"
            git -C "$T/zstd-corpus-src" checkout -q FETCH_HEAD
            "$T/venv/bin/python" -B "$REPO/tests/wp20_zstd_seq.py" --make-corpus "$T/zstd-corpus-src"
            rm -rf "$T/zstd-corpus-src"
        fi
        "$T/venv/bin/python" -B "$REPO/tests/corpora.py"
    fi
    # wp10_zlib_gzip.py reads unpacked PngSuite PNGs alongside the SHA-256-verified tarball.
    if [[ ! -f "$HOME/.cache/npkcompress/corpora/pngsuite/z00n2c08.png" ]]; then
        tar -xzf "$HOME/.cache/npkcompress/corpora/pngsuite/PngSuite-2017jul19.tgz" \
            -C "$HOME/.cache/npkcompress/corpora/pngsuite"
    fi
    say "all corpora.lock entries verified"
fi

cat > "$T/env.sh" <<EOF
export PATH="$T/venv/bin:$B:$LLVM_BIN:\$PATH"
export LLVM_BIN="$LLVM_BIN"
export NPKC="$B/npkc"
export NPKRT="$B/npkrt.o"
export LD_LIBRARY_PATH="$T/lib\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
export NPKCOMPRESS_ALLOW_NO_NIKOS=1
EOF
if [[ -n "$Z3_BIN" ]]; then
    echo "export Z3=\"$Z3_BIN\"" >> "$T/env.sh"
fi
say "tools ready; source $T/env.sh"
