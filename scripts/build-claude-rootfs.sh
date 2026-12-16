#!/usr/bin/env bash
# Builds a read-only ext4 rootfs image (`--kvm-rootfs`) containing an unmodified
# `claude` CLI (native binary or Node.js + `@anthropic-ai/claude-code`), its
# required shared libraries, and the standard OS CA root certificate bundle.
#
# Uses `mke2fs -t ext4 -d <dir>` so no root privileges or loop mounts are needed.
set -euo pipefail

CLAUDE_BIN=""
NODE_BIN=""
CLAUDE_PKG_DIR=""
OUT_PATH="vat-claude-rootfs.ext4"
SIZE_MB="256"
EXTRA_BINS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --claude-bin)
      CLAUDE_BIN="$2"; shift 2 ;;
    --node-bin)
      NODE_BIN="$2"; shift 2 ;;
    --claude-pkg-dir)
      CLAUDE_PKG_DIR="$2"; shift 2 ;;
    --extra-bin)
      EXTRA_BINS+=("$2"); shift 2 ;;
    --size-mb)
      SIZE_MB="$2"; shift 2 ;;
    --output|-o)
      OUT_PATH="$2"; shift 2 ;;
    -h|--help)
      cat <<'HELP'
Usage: build-claude-rootfs.sh [OPTIONS]
  --claude-bin PATH      Path to native `claude` executable (auto-detected if on PATH)
  --node-bin PATH        Path to `node` executable (when packaging Node-based claude)
  --claude-pkg-dir PATH  Path to installed `@anthropic-ai/claude-code` directory
  --extra-bin PATH       Additional guest executable to bundle (repeatable)
  --size-mb N            ext4 image size in MiB (default: 256)
  --output, -o PATH      Output ext4 image path (default: vat-claude-rootfs.ext4)
HELP
      exit 0 ;;
    *)
      echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

MKE2FS_BIN="$(command -v mke2fs || command -v /usr/sbin/mke2fs || command -v /sbin/mke2fs || true)"
if [[ -z "$MKE2FS_BIN" ]]; then
  echo "error: mke2fs (e2fsprogs) not found; install e2fsprogs first" >&2
  exit 1
fi

if [[ -z "$CLAUDE_BIN" && -z "$CLAUDE_PKG_DIR" && ${#EXTRA_BINS[@]} -eq 0 ]]; then
  CLAUDE_BIN="$(command -v claude || true)"
  if [[ -z "$CLAUDE_BIN" ]]; then
    echo "error: claude binary not found on PATH; pass --claude-bin <path> or --claude-pkg-dir <path>" >&2
    exit 1
  fi
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE"/{bin,usr/bin,usr/local/bin,usr/local/lib,lib,lib64,etc/ssl/certs}

copy_elf_and_libs() {
  local src="$1"
  local dst="$2"
  local real_src
  real_src="$(readlink -f "$src")"
  mkdir -p "$(dirname "$dst")"
  cp "$real_src" "$dst"
  chmod 755 "$dst"
  if command -v ldd >/dev/null 2>&1; then
    ldd "$real_src" 2>/dev/null | awk '/=> \// {print $3} /^\t\// {print $1}' | while read -r lib; do
      if [[ -f "$lib" ]]; then
        local target="$STAGE$lib"
        mkdir -p "$(dirname "$target")"
        cp -L "$lib" "$target"
      fi
    done
  fi
}

if [[ -n "$CLAUDE_PKG_DIR" ]]; then
  if [[ ! -d "$CLAUDE_PKG_DIR" ]]; then
    echo "error: --claude-pkg-dir does not exist: $CLAUDE_PKG_DIR" >&2
    exit 1
  fi
  NODE_BIN="${NODE_BIN:-$(command -v node || true)}"
  if [[ -z "$NODE_BIN" || ! -x "$NODE_BIN" ]]; then
    echo "error: --claude-pkg-dir requires node; pass --node-bin <path>" >&2
    exit 1
  fi
  copy_elf_and_libs "$NODE_BIN" "$STAGE/usr/local/bin/node"
  cp -a "$CLAUDE_PKG_DIR" "$STAGE/usr/local/lib/claude-code"
  cat > "$STAGE/usr/local/bin/claude" <<'WRAPPER'
#!/bin/sh
exec /mnt/rootfs/usr/local/bin/node /mnt/rootfs/usr/local/lib/claude-code/cli.js "$@"
WRAPPER
  chmod 755 "$STAGE/usr/local/bin/claude"
elif [[ -n "$CLAUDE_BIN" ]]; then
  if [[ ! -x "$CLAUDE_BIN" ]]; then
    echo "error: claude binary is not executable: $CLAUDE_BIN" >&2
    exit 1
  fi
  REAL_CLAUDE="$(readlink -f "$CLAUDE_BIN")"
  if head -c 2 "$REAL_CLAUDE" 2>/dev/null | grep -q '^#!'; then
    # Script wrapper (Node-based claude installation): bundle node + package dir.
    PKG_DIR="$(dirname "$REAL_CLAUDE")"
    NODE_BIN="${NODE_BIN:-$(command -v node || true)}"
    if [[ -z "$NODE_BIN" || ! -x "$NODE_BIN" ]]; then
      echo "error: claude is a JS script but node was not found; pass --node-bin <path>" >&2
      exit 1
    fi
    copy_elf_and_libs "$NODE_BIN" "$STAGE/usr/local/bin/node"
    cp -a "$PKG_DIR" "$STAGE/usr/local/lib/claude-code"
    ENTRY_NAME="$(basename "$REAL_CLAUDE")"
    cat > "$STAGE/usr/local/bin/claude" <<WRAPPER
#!/bin/sh
exec /mnt/rootfs/usr/local/bin/node /mnt/rootfs/usr/local/lib/claude-code/$ENTRY_NAME "\$@"
WRAPPER
    chmod 755 "$STAGE/usr/local/bin/claude"
  else
    copy_elf_and_libs "$REAL_CLAUDE" "$STAGE/usr/local/bin/claude"
  fi
fi

for extra in "${EXTRA_BINS[@]}"; do
  if [[ ! -x "$extra" ]]; then
    echo "error: extra binary not executable: $extra" >&2
    exit 1
  fi
  copy_elf_and_libs "$extra" "$STAGE/usr/local/bin/$(basename "$extra")"
done

# Bundle standard OS CA root certificates (never custom MITM CAs).
for ca_src in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt; do
  if [[ -f "$ca_src" ]]; then
    cp -L "$ca_src" "$STAGE/etc/ssl/certs/ca-certificates.crt"
    break
  fi
done

mkdir -p "$(dirname "$OUT_PATH")"
rm -f "$OUT_PATH"
truncate -s "${SIZE_MB}M" "$OUT_PATH"
"$MKE2FS_BIN" -q -t ext4 -d "$STAGE" -O ^has_journal -L vat-rootfs "$OUT_PATH"
ls -lh "$OUT_PATH"
