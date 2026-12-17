#!/usr/bin/env bash
# Builds a read-only ext4 rootfs image (`--kvm-rootfs`) containing an unmodified
# OpenAI `codex` CLI binary (or full extracted `codex-package-*` layout with
# `codex-code-mode-host`, `codex-exec-server`, `rg`, and `bwrap`), its required
# shared libraries (if any), and the standard OS CA root certificate bundle.
#
# Uses `mke2fs -t ext4 -d <dir>` so no root privileges or loop mounts are needed.
set -euo pipefail

CODEX_BIN=""
CODEX_PACKAGE_DIR=""
OUT_PATH="vat-codex-rootfs.ext4"
SIZE_MB="auto"
EXTRA_BINS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --codex-bin)
      CODEX_BIN="$2"; shift 2 ;;
    --codex-package-dir)
      CODEX_PACKAGE_DIR="$2"; shift 2 ;;
    --extra-bin)
      EXTRA_BINS+=("$2"); shift 2 ;;
    --size-mb)
      SIZE_MB="$2"; shift 2 ;;
    --output|-o)
      OUT_PATH="$2"; shift 2 ;;
    -h|--help)
      cat <<'HELP'
Usage: build-codex-rootfs.sh [OPTIONS]
  --codex-package-dir DIR  Extracted `codex-package-*` directory containing codex-package.json & bin/
  --codex-bin PATH         Path to native `codex` executable (auto-detects companion binaries & package layout)
  --extra-bin PATH         Additional guest executable to bundle (repeatable)
  --size-mb N|auto         ext4 image size in MiB (default: auto = staged + 128 MiB, min 192)
  --output, -o PATH        Output ext4 image path (default: vat-codex-rootfs.ext4)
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

if [[ -z "$CODEX_PACKAGE_DIR" && -z "$CODEX_BIN" && ${#EXTRA_BINS[@]} -eq 0 ]]; then
  CODEX_BIN="$(command -v codex || true)"
  if [[ -z "$CODEX_BIN" ]]; then
    echo "error: codex binary not found on PATH; pass --codex-package-dir <dir> or --codex-bin <path>" >&2
    exit 1
  fi
fi

# Auto-detect full codex-package layout when --codex-bin points to <pkg>/bin/codex.
if [[ -z "$CODEX_PACKAGE_DIR" && -n "$CODEX_BIN" ]]; then
  REAL_CODEX="$(readlink -f "$CODEX_BIN" 2>/dev/null || echo "$CODEX_BIN")"
  CANDIDATE_PKG="$(dirname "$(dirname "$REAL_CODEX")")"
  if [[ -f "$CANDIDATE_PKG/codex-package.json" && -x "$CANDIDATE_PKG/bin/codex" ]]; then
    CODEX_PACKAGE_DIR="$CANDIDATE_PKG"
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
    { ldd "$real_src" 2>/dev/null || true; } | awk '/=> \// {print $3} /^\t\// {print $1}' | while read -r lib; do
      if [[ -f "$lib" ]]; then
        local target="$STAGE$lib"
        mkdir -p "$(dirname "$target")"
        cp -L "$lib" "$target"
      fi
    done
  fi
}

if [[ -n "$CODEX_PACKAGE_DIR" ]]; then
  if [[ ! -x "$CODEX_PACKAGE_DIR/bin/codex" ]]; then
    echo "error: codex package directory missing executable bin/codex: $CODEX_PACKAGE_DIR" >&2
    exit 1
  fi
  PKG_DST="$STAGE/usr/local/lib/codex"
  mkdir -p "$PKG_DST/bin"
  if [[ -f "$CODEX_PACKAGE_DIR/codex-package.json" ]]; then
    cp "$CODEX_PACKAGE_DIR/codex-package.json" "$PKG_DST/codex-package.json"
  fi
  for helper in codex codex-code-mode-host codex-exec-server; do
    if [[ -x "$CODEX_PACKAGE_DIR/bin/$helper" ]]; then
      copy_elf_and_libs "$CODEX_PACKAGE_DIR/bin/$helper" "$PKG_DST/bin/$helper"
      ln -sf "../lib/codex/bin/$helper" "$STAGE/usr/local/bin/$helper"
    fi
  done
  if [[ -d "$CODEX_PACKAGE_DIR/codex-path" ]]; then
    mkdir -p "$PKG_DST/codex-path"
    for tool in "$CODEX_PACKAGE_DIR"/codex-path/*; do
      if [[ -x "$tool" && -f "$tool" ]]; then
        copy_elf_and_libs "$tool" "$PKG_DST/codex-path/$(basename "$tool")"
      fi
    done
  fi
  if [[ -x "$CODEX_PACKAGE_DIR/codex-resources/bwrap" ]]; then
    mkdir -p "$PKG_DST/codex-resources"
    copy_elf_and_libs "$CODEX_PACKAGE_DIR/codex-resources/bwrap" "$PKG_DST/codex-resources/bwrap"
  fi
elif [[ -n "$CODEX_BIN" ]]; then
  if [[ ! -x "$CODEX_BIN" ]]; then
    echo "error: codex binary is not executable: $CODEX_BIN" >&2
    exit 1
  fi
  copy_elf_and_libs "$CODEX_BIN" "$STAGE/usr/local/bin/codex"
  CODEX_DIR="$(dirname "$(readlink -f "$CODEX_BIN" 2>/dev/null || echo "$CODEX_BIN")")"
  for companion in codex-code-mode-host codex-exec-server; do
    if [[ -x "$CODEX_DIR/$companion" ]]; then
      copy_elf_and_libs "$CODEX_DIR/$companion" "$STAGE/usr/local/bin/$companion"
    fi
  done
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

if [[ "$SIZE_MB" == "auto" ]]; then
  STAGED_MB="$(du -sm "$STAGE" | awk '{print $1}')"
  SIZE_MB="$((STAGED_MB + 128))"
  if [[ "$SIZE_MB" -lt 192 ]]; then
    SIZE_MB=192
  fi
fi

mkdir -p "$(dirname "$OUT_PATH")"
rm -f "$OUT_PATH"
truncate -s "${SIZE_MB}M" "$OUT_PATH"
"$MKE2FS_BIN" -q -t ext4 -d "$STAGE" -O ^has_journal -L vat-rootfs "$OUT_PATH"
ls -lh "$OUT_PATH"
