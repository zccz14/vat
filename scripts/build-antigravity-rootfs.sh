#!/usr/bin/env bash
# Builds a read-only ext4 rootfs image (`--kvm-rootfs`) containing an unmodified
# Google Antigravity CLI (`agy` / `antigravity`) binary, its required shared
# libraries (glibc), and the standard OS CA root certificate bundle.
#
# Uses `mke2fs -t ext4 -d <dir>` so no root privileges or loop mounts are needed.
set -euo pipefail

AGY_BIN=""
OUT_PATH="vat-antigravity-rootfs.ext4"
SIZE_MB="auto"
EXTRA_BINS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --agy-bin|--antigravity-bin)
      AGY_BIN="$2"; shift 2 ;;
    --extra-bin)
      EXTRA_BINS+=("$2"); shift 2 ;;
    --size-mb)
      SIZE_MB="$2"; shift 2 ;;
    --output|-o)
      OUT_PATH="$2"; shift 2 ;;
    -h|--help)
      cat <<'HELP'
Usage: build-antigravity-rootfs.sh [OPTIONS]
  --agy-bin PATH           Path to native `agy` / `antigravity` executable (auto-detected if on PATH)
  --antigravity-bin PATH   Alias for --agy-bin
  --extra-bin PATH         Additional guest executable to bundle (repeatable)
  --size-mb N|auto         ext4 image size in MiB (default: auto = staged + 128 MiB, min 256)
  --output, -o PATH        Output ext4 image path (default: vat-antigravity-rootfs.ext4)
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

if [[ -z "$AGY_BIN" && ${#EXTRA_BINS[@]} -eq 0 ]]; then
  AGY_BIN="$(command -v agy || command -v antigravity || true)"
  if [[ -z "$AGY_BIN" ]]; then
    echo "error: agy/antigravity binary not found on PATH; pass --agy-bin <path>" >&2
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
    { ldd "$real_src" 2>/dev/null || true; } | awk '/=> \// {print $3} /^\t\// {print $1}' | while read -r lib; do
      if [[ -f "$lib" ]]; then
        local target="$STAGE$lib"
        mkdir -p "$(dirname "$target")"
        cp -L "$lib" "$target"
      fi
    done
  fi
}

if [[ -n "$AGY_BIN" ]]; then
  if [[ ! -x "$AGY_BIN" ]]; then
    echo "error: agy binary is not executable: $AGY_BIN" >&2
    exit 1
  fi
  copy_elf_and_libs "$AGY_BIN" "$STAGE/usr/local/bin/agy"
  ln -sf "agy" "$STAGE/usr/local/bin/antigravity"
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
  if [[ "$SIZE_MB" -lt 256 ]]; then
    SIZE_MB=256
  fi
fi

mkdir -p "$(dirname "$OUT_PATH")"
rm -f "$OUT_PATH"
truncate -s "${SIZE_MB}M" "$OUT_PATH"
"$MKE2FS_BIN" -q -t ext4 -d "$STAGE" -O ^has_journal -L vat-rootfs "$OUT_PATH"
ls -lh "$OUT_PATH"
