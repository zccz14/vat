#!/usr/bin/env bash
# Builds a minimal Linux KVM MicroVM initramfs for `vat --isolation linux-kvm`.
#
# Contents:
#   - static BusyBox + essential applets
#   - `vat` binary (multicall for both `vat vm-init` and `/usr/local/bin/vat-oracle`)
#   - Host kernel vsock + virtio_blk modules (decompressed from .ko.xz/.ko.zst/.ko)
#   - Standard OS root CA bundle (`/etc/ssl/certs/ca-certificates.crt`) for TLS
#   - Optional extra binaries (e.g. a guest agent or test harness) with ldd libs
#   - Minimal `/init` mounting proc/sys/devtmpfs/tmpfs/devpts, loading vsock,
#     bringing up `lo`, mounting virtiofs `vatfs` internally at `/.hostfs`,
#     bind-mounting workspace at `/home/user` with separate `.codex`/`.claude`
#     submounts, symlinking `/mnt/rootfs` tools into `/usr/local/bin`, and
#     exec'ing `/bin/vat vm-init`.
set -euo pipefail

VAT_BIN=""
OUT_PATH="vat-guest-initramfs.cpio.gz"
KVER="$(uname -r)"
EXTRA_BINS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --vat-bin)
      VAT_BIN="$2"; shift 2 ;;
    --output|-o)
      OUT_PATH="$2"; shift 2 ;;
    --kernel-version)
      KVER="$2"; shift 2 ;;
    --extra-bin)
      EXTRA_BINS+=("$2"); shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--vat-bin PATH] [--output PATH] [--kernel-version KVER] [--extra-bin PATH]..."
      exit 0 ;;
    *)
      echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$VAT_BIN" ]]; then
  for cand in target/release/vat target/debug/vat "$(command -v vat || true)"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
      VAT_BIN="$cand"
      break
    fi
  done
fi

if [[ -z "$VAT_BIN" || ! -x "$VAT_BIN" ]]; then
  echo "error: vat binary not found; build first or pass --vat-bin <path>" >&2
  exit 1
fi

BUSYBOX_BIN="$(command -v busybox || true)"
if [[ -z "$BUSYBOX_BIN" ]]; then
  echo "error: busybox (busybox-static) not installed" >&2
  exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE"/{bin,sbin,usr/bin,usr/local/bin,usr/local/lib,lib,lib64,lib/modules,proc,sys,dev,run,home/user,root,.hostfs,mnt/rootfs,tmp,etc/ssl/certs}

# Copy static busybox (and its shared libs if dynamically linked)
cp "$BUSYBOX_BIN" "$STAGE/bin/busybox"
chmod 755 "$STAGE/bin/busybox"
for applet in sh ash mount umount mkdir insmod ifconfig ip sleep cat ls echo poweroff chmod env uname ps rm cp mv ln touch grep awk sed cut tr head tail dirname basename realpath find wc mktemp id which pwd printf test "[" expr date true false kill sort uniq tee xargs hostname; do
  ln -sf busybox "$STAGE/bin/$applet"
done

copy_with_libs() {
  local src="$1"
  local dst="$2"
  mkdir -p "$(dirname "$dst")"
  cp "$src" "$dst"
  chmod 755 "$dst"
  if command -v strip >/dev/null 2>&1; then strip --strip-debug "$dst" 2>/dev/null || true; fi
  # Copy any shared libraries reported by ldd (no-op for static musl binaries or scripts).
  if command -v ldd >/dev/null 2>&1; then
    { ldd "$src" 2>/dev/null || true; } | awk '/=> \// {print $3} /^\t\// {print $1}' | while read -r lib; do
      if [[ -f "$lib" ]]; then
        local target="$STAGE$lib"
        mkdir -p "$(dirname "$target")"
        cp -L "$lib" "$target"
      fi
    done
  fi
}

copy_with_libs "$VAT_BIN" "$STAGE/bin/vat"
ln -sf /bin/vat "$STAGE/usr/local/bin/vat-oracle"
ln -sf /bin/vat "$STAGE/bin/vat-oracle"

for extra in "${EXTRA_BINS[@]}"; do
  if [[ ! -x "$extra" ]]; then
    echo "error: extra binary not executable: $extra" >&2
    exit 1
  fi
  base="$(basename "$extra")"
  copy_with_libs "$extra" "$STAGE/usr/local/bin/$base"
done

# Copy standard OS CA root bundle so guest TLS verifies upstream endpoints natively.
for ca_src in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt; do
  if [[ -f "$ca_src" ]]; then
    cp -L "$ca_src" "$STAGE/etc/ssl/certs/ca-certificates.crt"
    break
  fi
done

copy_kmod() {
  local name="$1"
  local mod_dir="/lib/modules/$KVER"
  local found
  found="$(find "$mod_dir" -type f \( -name "${name}.ko" -o -name "${name}.ko.xz" -o -name "${name}.ko.gz" -o -name "${name}.ko.zst" \) 2>/dev/null | head -n 1 || true)"
  if [[ -z "$found" ]]; then
    return 0
  fi
  case "$found" in
    *.ko) cp "$found" "$STAGE/lib/modules/${name}.ko" ;;
    *.ko.xz) xz -dc "$found" > "$STAGE/lib/modules/${name}.ko" ;;
    *.ko.gz) gzip -dc "$found" > "$STAGE/lib/modules/${name}.ko" ;;
    *.ko.zst) zstd -dc "$found" > "$STAGE/lib/modules/${name}.ko" ;;
  esac
}

copy_kmod vsock
copy_kmod vmw_vsock_virtio_transport_common
copy_kmod vmw_vsock_virtio_transport
copy_kmod virtio_blk
copy_kmod fuse

cat > "$STAGE/etc/passwd" <<'PASSWD'
root:x:0:0:root:/root:/bin/sh
user:x:1000:1000:user:/home/user:/bin/sh
PASSWD
cat > "$STAGE/etc/group" <<'GROUP'
root:x:0:
user:x:1000:
GROUP
cat > "$STAGE/etc/hosts" <<'HOSTS'
127.0.0.1 localhost devbox
::1 localhost devbox
HOSTS
cat > "$STAGE/etc/nsswitch.conf" <<'NSS'
hosts: files
NSS

cat > "$STAGE/init" <<'INIT'
#!/bin/sh
export PATH=/usr/local/bin:/usr/bin:/bin:/sbin

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /run /tmp /home/user /mnt/rootfs /usr/local/bin /usr/local/lib /etc/ssl/certs
mkdir -p -m 0700 /.hostfs
mkdir -p /.hostfs/mnt
mount -t tmpfs tmpfs /run 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true
chmod 1777 /tmp
chmod 0755 /run
mount -t devpts devpts /dev/pts 2>/dev/null || true
mkdir -p /tmp/.codex-state
chown 1000:1000 /tmp/.codex-state /home/user 2>/dev/null || true
chmod 0600 /dev/fuse 2>/dev/null || true
VAT_GUEST_HOST=""
for tok in $(cat /proc/cmdline 2>/dev/null); do
  case "$tok" in
    vat.hostname=*) VAT_GUEST_HOST="${tok#vat.hostname=}" ;;
  esac
done
if [ -n "$VAT_GUEST_HOST" ]; then
  hostname "$VAT_GUEST_HOST" 2>/dev/null || true
else
  hostname localhost 2>/dev/null || true
fi

for mod in vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport virtio_blk fuse; do
  if [ -f "/lib/modules/${mod}.ko" ]; then
    insmod "/lib/modules/${mod}.ko" 2>/dev/null || true
  fi
done

ifconfig lo 127.0.0.1 netmask 255.0.0.0 up 2>/dev/null || ip link set lo up 2>/dev/null || true

if ! mount -t virtiofs vatfs /.hostfs/mnt; then
  echo "vm-init: failed to mount virtiofs tag vatfs at /.hostfs/mnt" >&2
  sleep 1
  poweroff -f
fi

# Standard Linux $HOME workspace layout (`cwd == $HOME == /home/user`) with
# isolated `.codex` / `.claude` submounts so host zero-copy transcript tailing
# works cleanly alongside optional `/home/user` virtual-fs interception.
# `/.hostfs` stays `0700 root:root` (and is lazily unmounted in non-VFS mode)
# so unprivileged guest CLI processes (uid=1000) can NEVER access raw hostfs.
mkdir -p /.hostfs/mnt/workspace /.hostfs/mnt/home/.codex /.hostfs/mnt/home/.claude /.hostfs/mnt/home/.gemini
case " $(cat /proc/cmdline) " in
  *" vat.vfs=1 "*)
    # Transparent /dev/fuse virtual filesystem mode: `vat vm-init` (root PID 1)
    # mounts FUSE on `/home/user` and bind-mounts `.codex`/`.claude`/`.gemini`
    # while `/.hostfs` remains `0700 root:root` and unreachable by uid=1000.
    ;;
  *)
    mount --bind /.hostfs/mnt/workspace /home/user
    mkdir -p /home/user/.codex /home/user/.claude /home/user/.gemini
    mount --bind /.hostfs/mnt/home/.codex /home/user/.codex
    mount --bind /.hostfs/mnt/home/.claude /home/user/.claude
    mount --bind /.hostfs/mnt/home/.gemini /home/user/.gemini
    if [ -f /.hostfs/mnt/home/.claude.json ]; then
      touch /home/user/.claude.json
      mount --bind /.hostfs/mnt/home/.claude.json /home/user/.claude.json
    fi
    umount -l /.hostfs/mnt 2>/dev/null || true
    chmod 000 /.hostfs 2>/dev/null || true
    ;;
esac

if [ -b /dev/vda ]; then
  if mount -o ro /dev/vda /mnt/rootfs 2>/dev/null; then
    # Expose rootfs dynamic linker, libraries, tools & CA certs at standard paths.
    for ld in /mnt/rootfs/lib64/ld-linux-*.so.* /mnt/rootfs/lib/ld-linux-*.so.*; do
      if [ -f "$ld" ]; then
        rel="${ld#/mnt/rootfs}"
        if [ ! -e "$rel" ]; then
          mkdir -p "$(dirname "$rel")"
          ln -sf "$ld" "$rel"
        fi
      fi
    done
    for lib_entry in /mnt/rootfs/usr/local/lib/*; do
      if [ -e "$lib_entry" ]; then
        base="$(basename "$lib_entry")"
        if [ ! -e "/usr/local/lib/$base" ]; then
          ln -sf "$lib_entry" "/usr/local/lib/$base"
        fi
      fi
    done
    for bin_entry in /mnt/rootfs/usr/local/bin/* /mnt/rootfs/usr/local/lib/codex/codex-path/*; do
      if [ -e "$bin_entry" ]; then
        base="$(basename "$bin_entry")"
        if [ ! -e "/usr/local/bin/$base" ]; then
          ln -sf "$bin_entry" "/usr/local/bin/$base"
        fi
      fi
    done
    if [ ! -f /etc/ssl/certs/ca-certificates.crt ] && [ -f /mnt/rootfs/etc/ssl/certs/ca-certificates.crt ]; then
      ln -sf /mnt/rootfs/etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
    fi
  fi
fi

exec /bin/vat vm-init
INIT
chmod 755 "$STAGE/init"

mkdir -p "$(dirname "$OUT_PATH")"
ABS_OUT="$(cd "$(dirname "$OUT_PATH")" && pwd)/$(basename "$OUT_PATH")"
(cd "$STAGE" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > "$ABS_OUT")
ls -lh "$ABS_OUT"
