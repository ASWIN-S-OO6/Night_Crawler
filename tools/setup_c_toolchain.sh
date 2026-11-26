#!/usr/bin/env bash
# Make this host able to build Night Crawler.
#
# WHY THIS EXISTS
# ---------------
# `ring` — the crypto backend behind rustls, which backs every HTTPS
# request the scanner makes — is a C library. `cc-rs` compiles it at build
# time, so a C compiler is a hard build requirement, not an optional
# convenience.
#
# On a host without gcc/clang the build fails in a way that reads like a
# dependency bug rather than a missing toolchain:
#
#     warning: ring@0.17.14: Compiler family detection failed ...
#     warning: ring@0.17.14: rust-lld: error: unknown argument '-ffunction-sections'
#     error: failed to run custom build command for `ring v0.17.14`
#
# The second line is the giveaway: a *linker* was handed *compiler* flags.
# It happens when a single file named `cc` does two different jobs.
#
# WHAT THIS SCRIPT DOES
# ---------------------
# It gives the two jobs two separate files, and it makes both of them
# permanent (outside /tmp, which does not survive a reboot):
#
#     ~/.cargo/bin/cc       the C compiler driver (zig cc)
#     ~/.cargo/bin/cc-link  the linker driver for rustc (rust-lld)
#     ~/.cargo/config.toml  points rustc's linker at cc-link
#
# The roles are separated on purpose. `cc-rs` finds `cc` and compiles C
# with it; rustc is pointed at `cc-link` and links against the system
# glibc. A single file doing both is what produced the confusing error
# above.
#
# USAGE
#     tools/setup_c_toolchain.sh              # use zig from PATH, or install
#     tools/setup_c_toolchain.sh --zig /path/to/zig
#     tools/setup_c_toolchain.sh --zig /path/to/zig.tar.xz
#
# If a real gcc/clang is installed, this script does nothing: the stock
# toolchain is correct and needs no shims.
set -euo pipefail

PREFIX="${NC_TOOLCHAIN_PREFIX:-$HOME/.local/opt}"
CARGO_BIN="${CARGO_HOME:-$HOME/.cargo}/bin"
CARGO_CFG="${CARGO_HOME:-$HOME/.cargo}/config.toml"
ZIG_VERSION="${NC_ZIG_VERSION:-0.17.1}"
ZIG_DIR="$PREFIX/zig-$ZIG_VERSION"
ZIG_SRC="${NC_ZIG_SRC:-}"

die() { printf 'setup_c_toolchain: %s\n' "$*" >&2; exit 1; }
say() { printf '  %s\n' "$*"; }

# ---------------------------------------------------------------------------
# 0. Is there already a real C compiler? Then there is nothing to do.
# ---------------------------------------------------------------------------
have_real_cc() {
    for c in /usr/bin/gcc /usr/bin/cc /usr/bin/clang /usr/bin/clang-cc; do
        [ -x "$c" ] && return 0
    done
    # A compiler on PATH that is not one of our own shims.
    local p
    p="$(command -v cc 2>/dev/null || true)"
    if [ -n "$p" ] && [ "$p" != "$CARGO_BIN/cc" ]; then
        # Probe it: a real driver preprocesses a C file.
        local probe
        probe="$(mktemp -d)"
        printf 'int main(void){return 0;}\n' > "$probe/p.c"
        if "$p" -E "$probe/p.c" >/dev/null 2>&1; then
            rm -rf "$probe"
            return 0
        fi
        rm -rf "$probe"
    fi
    return 1
}

if have_real_cc; then
    echo "A real C compiler is already installed — nothing to do."
    echo "  cc: $(command -v cc)"
    exit 0
fi

# ---------------------------------------------------------------------------
# 1. Locate a zig toolchain (it ships a complete clang-based C compiler).
# ---------------------------------------------------------------------------
ZIG_BIN=""
if [ -n "$ZIG_SRC" ]; then
    :
elif [ -x "$ZIG_DIR/zig" ]; then
    ZIG_BIN="$ZIG_DIR/zig"
elif command -v zig >/dev/null 2>&1; then
    ZIG_BIN="$(command -v zig)"
elif [ -n "${NC_ZIG_TARBALL:-}" ] && [ -f "${NC_ZIG_TARBALL}" ]; then
    ZIG_SRC="${NC_ZIG_TARBALL}"
else
    # Accept --zig <path-to-zig-or-tarball>
    while [ $# -gt 0 ]; do
        case "$1" in
            --zig) ZIG_SRC="${2:-}"; shift 2 || true ;;
            *) shift ;;
        esac
    done
fi

if [ -n "$ZIG_SRC" ]; then
    [ -e "$ZIG_SRC" ] || die "zig path not found: $ZIG_SRC"
    mkdir -p "$PREFIX"
    tmp="$(mktemp -d)"
    tar -xf "$ZIG_SRC" -C "$tmp"
    extracted="$(find "$tmp" -maxdepth 1 -mindepth 1 -type d | head -1)"
    [ -n "$extracted" ] || die "could not unpack $ZIG_SRC"
    rm -rf "$ZIG_DIR"
    mv "$extracted" "$ZIG_DIR"
    rm -rf "$tmp"
    ZIG_BIN="$ZIG_DIR/zig"
fi

[ -n "$ZIG_BIN" ] || die "no zig toolchain found. Install one, or install gcc:
    sudo pacman -S --needed gcc      # Arch
    sudo apt-get install build-essential   # Debian/Ubuntu
  or point this script at a zig tarball:  --zig /path/to/zig.tar.xz"

mkdir -p "$PREFIX" "$CARGO_BIN"

if [ ! -x "$ZIG_BIN" ]; then
    mkdir -p "$PREFIX"
    tmp="$(mktemp -d)"
    tar -xf "$ZIG_SRC" -C "$tmp"
    extracted="$(find "$tmp" -maxdepth 1 -mindepth 1 -type d | head -1)"
    [ -n "$extracted" ] || die "could not unpack $ZIG_SRC"
    rm -rf "$ZIG_DIR"
    mv "$extracted" "$ZIG_DIR"
    rm -rf "$tmp"
    ZIG_BIN="$ZIG_DIR/zig"
fi

say "zig: $ZIG_BIN ($("$ZIG_BIN" version))"

# ---------------------------------------------------------------------------
# 2. The C compiler driver: ~/.cargo/bin/cc
# ---------------------------------------------------------------------------
cat > "$CARGO_BIN/cc" <<EOF
#!/usr/bin/env bash
# C compiler driver for this host.
#
# Generated by tools/setup_c_toolchain.sh. Not part of any project.
#
# The host has no gcc/clang package, but it needs a C compiler: \`ring\`
# -- the crypto backend behind rustls -- is a C library, and cc-rs
# compiles it at build time.
#
# Zig ships a complete clang-based C compiler, so \`zig cc\` is the driver.
# cc-rs appends the *Rust* target triple (\`x86_64-unknown-linux-gnu\`),
# which zig does not know; rewrite it to zig's spelling.
set -u
ZIG="\${NC_ZIG:-$ZIG_BIN}"
if [ ! -x "\$ZIG" ]; then
    echo "cc: C compiler backend not found at \$ZIG" >&2
    exit 127
fi
out=()
skip_next=0
for a in "\$@"; do
    if [ "\$skip_next" = "1" ]; then
        out+=("--target=x86_64-linux-gnu"); skip_next=0; continue
    fi
    case "\$a" in
        --target=*|-target=*) out+=("--target=x86_64-linux-gnu") ;;
        --target|-target)     out+=("--target=x86_64-linux-gnu"); skip_next=1 ;;
        *)                    out+=("\$a") ;;
    esac
done
exec "\$ZIG" cc "\${out[@]}"
EOF
chmod +x "$CARGO_BIN/cc"
say "wrote $CARGO_BIN/cc (C compiler)"

# ---------------------------------------------------------------------------
# 3. The linker driver: ~/.cargo/bin/cc-link
# ---------------------------------------------------------------------------
SYSROOT="$(rustc --print sysroot)"
LLD="$SYSROOT/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-lld"
[ -x "$LLD" ] || die "rust-lld not found at $LLD"

mkdir -p "$PREFIX/nc-linklibs"
if [ ! -e "$PREFIX/nc-linklibs/libgcc_s.so" ]; then
    for cand in /usr/lib/libgcc_s.so.1 /usr/lib64/libgcc_s.so.1; do
        [ -e "$cand" ] && { ln -sf "$cand" "$PREFIX/nc-linklibs/libgcc_s.so"; break; }
    done
fi

cat > "$CARGO_BIN/cc-link" <<EOF
#!/usr/bin/env bash
# Linker driver for rustc on this host.
#
# Generated by tools/setup_c_toolchain.sh. Not part of any project.
#
# The host has GNU binutils and the glibc runtime but no gcc driver, so
# rustc's default linker ("cc") does not exist. This shim adds the C
# startup objects, the dynamic linker path and the system library
# directories, then hands the link line to rust-lld.
#
# It is selected through ~/.cargo/config.toml. It is deliberately NOT
# named "cc": cc-rs would then hand it C compilation flags.
set -u
LOG="\${NC_CC_LOG:-\${XDG_CACHE_HOME:-\$HOME/.cache}/nc-cc-link-args.log}"
printf '%s\n' "\$@" > "\$LOG" 2>/dev/null || true

SYSROOT="\${NC_SYSROOT:-$SYSROOT}"
LLD="\${NC_LLD:-$LLD}"
LIBDIR="\${NC_LIBDIR:-$PREFIX/nc-linklibs}"

objs=(); others=(); shared=0
for a in "\$@"; do
    case "\$a" in -shared) shared=1 ;; esac
done

expand_wl() {
    local payload="\$1"; local -a toks; IFS=',' read -r -a toks <<< "\$payload"
    local i=0
    while [ \$i -lt \${#toks[@]} ]; do
        local t="\${toks[\$i]}"
        if [ "\$t" = "-z" ] || [ "\$t" = "--z" ]; then
            i=\$((i+1))
            [ \$i -lt \${#toks[@]} ] && others+=("-z" "\${toks[\$i]}")
        else
            others+=("\$t")
        fi
        i=\$((i+1))
    done
}

for a in "\$@"; do
    case "\$a" in
        -Wl,*) expand_wl "\${a#-Wl,}" ;;
        *.o)   objs+=("\$a") ;;
        -m64|-m32|-nodefaultlibs|-nostartfiles) ;;
        -Bstatic|-Bdynamic) others+=("\$a") ;;
        -B*gcc-ld) ;;
        *)     others+=("\$a") ;;
    esac
done

CRT1="\${NC_CRT1:-/usr/lib/Scrt1.o}"
[ -f "\$CRT1" ] || CRT1=/usr/lib/crt1.o

# A shared object (a proc-macro dylib) must not carry the C startup files
# and must not pin a dynamic linker.
if [ "\$shared" = "1" ]; then
    exec "\$LLD" -flavor gnu -L/usr/lib -L"\$LIBDIR" "\${objs[@]}" "\${others[@]}"
fi

exec "\$LLD" -flavor gnu \\
    -L/usr/lib -L"\$LIBDIR" \\
    "\$CRT1" /usr/lib/crti.o \\
    "\${objs[@]}" \\
    "\${others[@]}" \\
    -dynamic-linker /lib64/ld-linux-x86-64.so.2 \\
    /usr/lib/crtn.o
EOF
chmod +x "$CARGO_BIN/cc-link"
say "wrote $CARGO_BIN/cc-link (linker)"

# ---------------------------------------------------------------------------
# 4. Point rustc's linker at it.
# ---------------------------------------------------------------------------
mkdir -p "$(dirname "$CARGO_CFG")"
if [ -f "$CARGO_CFG" ]; then
    cp "$CARGO_CFG" "$CARGO_CFG.bak.$(date +%s)"
    say "backed up $CARGO_CFG"
fi
if ! grep -q 'linker = ' "$CARGO_CFG" 2>/dev/null; then
    cat >> "$CARGO_CFG" <<EOF

# Added by tools/setup_c_toolchain.sh — this host has no gcc driver.
[target.x86_64-unknown-linux-gnu]
linker = "$CARGO_BIN/cc-link"
EOF
    say "wrote $CARGO_CFG"
else
    say "$CARGO_CFG already sets a linker — left untouched"
fi

# ---------------------------------------------------------------------------
# 5. Verify.
# ---------------------------------------------------------------------------
echo "verifying..."
probe="$(mktemp -d)"
printf '#include <stdint.h>\nint main(void){return 0;}\n' > "$probe/p.c"
"$CARGO_BIN/cc" -O2 -c "$probe/p.c" -o "$probe/p.o" || die "C compilation probe failed"
"$CARGO_BIN/cc" "$probe/p.o" -o "$probe/p" || die "C link probe failed"
"$probe/p" || die "probe binary failed to run"
rm -rf "$probe"
say "C compile + link + run: OK"

echo
echo "Done. 'cargo build --release' now works with no environment setup."
echo "If a real gcc/clang is ever installed, delete $CARGO_CFG, $CARGO_BIN/cc and $CARGO_BIN/cc-link."
