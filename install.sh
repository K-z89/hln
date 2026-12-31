#!/bin/sh
# HLN — Horizon Link Network installer (POSIX sh)
#
# Usage:
#   ./install.sh                      # run inside a checkout of the repo
#   HLN_REPO=<git-url> ./install.sh   # clone first, then build
#
# Detects Termux (Android, ARM64, no root) vs. regular Linux, installs a
# Rust toolchain if one is missing, then builds and installs the `hln`
# binary from crates/hln-terminal.
#
# Environment:
#   HLN_REPO   git URL to clone when not already inside the repo
#   HLN_DIR    where to clone to (default: ./hln, or $HOME/hln in Termux)
#   HLN_BIN    install destination dir (default: ~/.cargo/bin via cargo)
set -eu

say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- platform
IS_TERMUX=0
if [ -n "${TERMUX_VERSION:-}" ] || [ -d /data/data/com.termux ]; then
    IS_TERMUX=1
fi

case "$(uname -s 2>/dev/null || echo unknown)" in
    Linux|Android) : ;;
    *) say "note: untested platform '$(uname -s 2>/dev/null || echo unknown)' — trying anyway." ;;
esac

if [ "$IS_TERMUX" -eq 1 ]; then
    say "🌅 HLN installer — Termux detected (Android, no root needed)"
else
    say "🌅 HLN installer — Linux detected"
fi
say "   arch: $(uname -m 2>/dev/null || echo unknown)"

# ------------------------------------------------------------------- repo
# Are we inside a checkout? Look for the workspace manifest next to this
# script or in the current directory.
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=""
for cand in "$SCRIPT_DIR" "$(pwd)"; do
    if [ -f "$cand/crates/hln-terminal/Cargo.toml" ]; then
        REPO_DIR="$cand"
        break
    fi
done

if [ -z "$REPO_DIR" ]; then
    if [ -z "${HLN_REPO:-}" ]; then
        die "not inside an HLN checkout. Set HLN_REPO=<git-url> to clone, e.g.:
  HLN_REPO=https://github.com/<owner>/hln.git ./install.sh"
    fi
    if [ -n "${HLN_DIR:-}" ]; then
        REPO_DIR="$HLN_DIR"
    elif [ "$IS_TERMUX" -eq 1 ]; then
        REPO_DIR="$HOME/hln"
    else
        REPO_DIR="$(pwd)/hln"
    fi
    if [ -f "$REPO_DIR/crates/hln-terminal/Cargo.toml" ]; then
        say "📦 using existing checkout at $REPO_DIR"
    else
        command -v git >/dev/null 2>&1 || die "git is required to clone HLN_REPO but was not found."
        say "📦 cloning $HLN_REPO -> $REPO_DIR"
        git clone --depth 1 "$HLN_REPO" "$REPO_DIR"
    fi
fi
say "📦 repo: $REPO_DIR"

# ------------------------------------------------------------------- rust
# Make a previously rustup-installed toolchain visible in this shell.
if [ -f "$HOME/.cargo/env" ]; then
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
fi

if command -v cargo >/dev/null 2>&1; then
    say "🦀 Rust found: $(cargo --version 2>/dev/null || echo cargo)"
else
    say "🦀 Rust not found — installing it (this can take a few minutes)…"
    if [ "$IS_TERMUX" -eq 1 ]; then
        command -v pkg >/dev/null 2>&1 || die "Termux 'pkg' not found; install Rust manually: pkg install rust"
        # Non-interactive: -y answers yes to prompts.
        pkg update -y
        pkg install -y rust git
    elif command -v apt-get >/dev/null 2>&1; then
        SUDO=""
        if [ "$(id -u)" -ne 0 ]; then
            command -v sudo >/dev/null 2>&1 || die "need root or sudo to apt-get install cargo; or install Rust from https://rustup.rs"
            SUDO="sudo"
        fi
        $SUDO apt-get update
        DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y cargo rustc build-essential pkg-config
    else
        die "no supported package manager found (pkg/apt-get). Install Rust from https://rustup.rs and re-run."
    fi
    if [ -f "$HOME/.cargo/env" ]; then
        # shellcheck disable=SC1091
        . "$HOME/.cargo/env"
    fi
    command -v cargo >/dev/null 2>&1 || die "cargo still not on PATH after install; open a new shell and re-run."
    say "🦀 Rust installed: $(cargo --version 2>/dev/null || echo cargo)"
fi

# ------------------------------------------------------------------ build
say "🔨 building hln (release)…"
cd "$REPO_DIR"

INSTALLED=""
if cargo install --path crates/hln-terminal --locked 2>/dev/null || cargo install --path crates/hln-terminal; then
    INSTALLED="$(command -v hln 2>/dev/null || echo "$HOME/.cargo/bin/hln")"
else
    say "cargo install failed — falling back to a plain release build."
    cargo build --release -p hln-terminal
    INSTALLED="$REPO_DIR/target/release/hln"
fi

# Optional explicit destination.
if [ -n "${HLN_BIN:-}" ] && [ -f "$INSTALLED" ]; then
    mkdir -p "$HLN_BIN"
    cp "$INSTALLED" "$HLN_BIN/hln"
    INSTALLED="$HLN_BIN/hln"
fi

[ -x "$INSTALLED" ] || die "build finished but no executable found at $INSTALLED"
say "✅ installed: $INSTALLED"

case ":$PATH:" in
    *":$(dirname -- "$INSTALLED"):"*) : ;;
    *) say "⚠️  $(dirname -- "$INSTALLED") is not on your PATH — add it, or call hln by full path." ;;
esac

# -------------------------------------------------------------- quickstart
cat <<EOF

🌐 HLN is ready. Quickstart:

  hln                              # first-boot menu (host / join / diagnostics)
  hln diagnostics                  # crypto self-test
  hln host --port 7331             # host a network; prints a join string
  hln join 'hln://join?addr=<host-ip>:7331&pin=<fingerprint>' --name you

  VerseCipher poem encryption + media-to-text:
  hln verse --help                 # seal a message as a poem (AEAD underneath)
  hln media --help                 # turn media into shareable text and back

  Transports (DPI-resistant framing, never guaranteed):
  hln host --transport tls         # tls | ws | http | raw

EOF
if [ "$IS_TERMUX" -eq 1 ]; then
    say "📱 Termux guide: docs/TERMUX.md — two phones, host + join, battery tips."
fi
say "🦊 Hori carries sealed letters — and never opens them."
