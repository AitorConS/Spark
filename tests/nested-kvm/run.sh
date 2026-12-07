#!/bin/sh
# Runs Spark's KVM backend on a Mac, in a Linux host started for the purpose.
#
#   tests/nested-kvm/run.sh arm64    Linux ARM64 with nested virtualization
#                                    (Virtualization.framework; Apple M3 or
#                                    later, macOS 15 or later)
#   tests/nested-kvm/run.sh x86_64   Linux x86_64 under QEMU's emulation of
#                                    AMD SVM (slow; needs qemu-system-x86_64)
#
# The Linux host is Alpine's netboot kernel and initramfs (downloaded once
# into target/nested-kvm) with the tests added to the initramfs. Guests come
# from the environment; a section without its files is skipped:
#
#   JKERNEL   the new kernel (ELF) for the architecture
#   JPROGS    directory of its test programs (static ELF)
#   CKERNEL   the C kernel image          } ARM64 only: the fixtures are an
#   CDISK     a disk image that serves    } AdGuard Home image, port 3000
#
#   PROG_TIMEOUT  seconds one test program may take (default 120)
#   SNAPSHOTS     snapshot and restore cycles (default 5)
#   JT_SCRIPT     run this script in the host instead of guest/test.sh
#   JT_EXTRA      directory copied to /jt/extra (another monitor to compare
#                 against, for instance)
#   JT_TESTS      also build the monitor's unit tests for the host and run
#                 the confinement ones there, as root and as a user
#   JT_INITRAMFS  keep the host on its initial RAM file system (the
#                 monitor's jail then cannot pivot and covers the root)
#   SPARK_FEATURES  cargo features for the monitor (seccomp-audit)
#
# Exit status 0 when every check passed.
set -eu
arch=${1:?usage: run.sh arm64|x86_64}
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../.." && pwd)
case $arch in
  arm64) triple=aarch64-unknown-linux-musl; alpine=aarch64; con=hvc0 ;;
  x86_64) triple=x86_64-unknown-linux-musl; alpine=x86_64; con=ttyS0 ;;
  *) echo "unknown architecture $arch" >&2; exit 2 ;;
esac
work=$root/target/nested-kvm/$arch; mkdir -p "$work/dl"; cd "$work"
base=https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/$alpine/netboot
files="vmlinuz-lts initramfs-lts"; [ $arch = arm64 ] || files="$files modloop-lts"
for f in $files; do [ -s dl/$f ] || curl -sSfL -o dl/$f "$base/$f"; done

export RUSTFLAGS="-C linker=rust-lld"
(cd "$root" && cargo build --release -p spark --target $triple ${SPARK_FEATURES:+--features $SPARK_FEATURES})
unit=
if [ -n "${JT_TESTS:-}" ]; then
  unit=$(cd "$root" && cargo test --release -p spark --target $triple ${SPARK_FEATURES:+--features $SPARK_FEATURES} --no-run 2>&1 |
    sed -n 's/.*Executable unittests src\/main.rs (\(.*\))/\1/p')
  [ -n "$unit" ] || { echo "no unit test binary" >&2; exit 1; }
fi
(cd "$here/uapi" && cargo build --release --target $triple --target-dir "$work/uapi")

rm -rf ir; mkdir ir; (cd ir && gzip -dc ../dl/initramfs-lts | cpio -idm 2>/dev/null) || true
mkdir -p ir/jt/progs ir/tmp ir/etc
echo 0123456789abcdef0123456789abcdef > ir/etc/machine-id
cp "$here/guest/jinit" ir/jinit; chmod +x ir/jinit
cp "${JT_SCRIPT:-$here/guest/test.sh}" ir/jt/test.sh; cp "$here/guest/user.json" "$here/guest/config.json" ir/jt/
printf '10.0.2.15/24,10.0.2.2' > ir/jt/network; printf 'A=1\n' > ir/jt/env
cp "$root/target/$triple/release/spark" "$work/uapi/$triple/release/uapi" ir/jt/
[ -z "$unit" ] || cp "$root/$unit" ir/jt/unit
[ -z "${JKERNEL:-}" ] || cp "$JKERNEL" ir/jt/jkernel
[ -z "${JPROGS:-}" ] || for p in "$JPROGS"/*; do [ -f "$p" ] && [ -x "$p" ] && cp "$p" ir/jt/progs/; done
if [ -n "${CKERNEL:-}" ] && [ -n "${CDISK:-}" ]; then cp "$CKERNEL" ir/jt/ckernel.img; cp "$CDISK" ir/jt/disk.img; fi
[ -z "${JT_EXTRA:-}" ] || cp -R "$JT_EXTRA" ir/jt/extra
[ -z "${PROG_TIMEOUT:-}" ] || sed -i '' "s/^b=\/bin\/busybox$/b=\/bin\/busybox; PROG_TIMEOUT=$PROG_TIMEOUT; SNAPSHOTS=${SNAPSHOTS:-5}/" ir/jt/test.sh
(cd ir && find . | cpio -o -H newc 2>/dev/null | gzip -1 > ../initrd.gz)
cmdline="console=$con rdinit=/jinit quiet con=$con epoch=$(date +%s)${JT_INITRAMFS:+ jt_initramfs}"

if [ $arch = arm64 ]; then
  # The netboot kernel is an EFI zboot image; the framework wants the Image.
  [ -s Image ] || python3 - <<'PY'
import struct, zlib
d = open("dl/vmlinuz-lts", "rb").read()
assert d[4:8] == b"zimg" and d[0x18:0x1c] == b"gzip", "not a gzip zboot image"
off, size = struct.unpack_from("<II", d, 8)
open("Image", "wb").write(zlib.decompressobj(31).decompress(d[off:off + size]))
PY
  [ -x vmrun ] || { swiftc -O "$here/vmrun.swift" -o vmrun && codesign -s - --entitlements "$here/vz.entitlements" --force vmrun; }
  ./vmrun Image initrd.gz "$cmdline" 4 4096 < /dev/null | tee console.log
else
  qemu-system-x86_64 -machine q35 -accel tcg,thread=multi -cpu max -smp 4 -m 4096 -display none -no-reboot \
    -drive file=dl/modloop-lts,if=virtio,format=raw,readonly=on \
    -serial stdio -kernel dl/vmlinuz-lts -initrd initrd.gz -append "$cmdline" < /dev/null | tee console.log
fi
grep -q "^JT: RESULT 0 failed" console.log
