#!/bin/sh
# Runs the checks of guest/test.sh on this Linux host, with its own /dev/kvm,
# instead of in the Linux host run.sh starts: for CI runners and bare-metal
# machines, where Spark's guests are then one level of nesting less.
#
#   tests/nested-kvm/host.sh
#
# Run it as an ordinary user with sudo: Spark and the fixtures are built as
# that user, the checks run as root (they start VMs as root and as an
# ordinary user, read other processes' /proc, and change sysctls). The host
# is changed for the run and is meant to be a throwaway one:
#
#   - /jt holds the checks and their fixtures (removed and created again);
#   - a user `jt` is added if missing, and /dev/kvm is opened to everyone;
#   - unprivileged user namespaces are allowed (Ubuntu's AppArmor
#     restriction is lifted), so the jailed path is the one tested; the
#     checks themselves also forbid them once, for the fallback.
#
# Fixtures come from the environment, as for run.sh: JKERNEL, JPROGS,
# JT_EXTRA (a directory; the ticker is built into it when missing), JT_TESTS,
# PROG_TIMEOUT, SNAPSHOTS, TICKS, SPARK_FEATURES. CKERNEL and CDISK add the C
# kernel's sections. BURROW (the kernel's image tool, for this host) adds the
# snapshot cycles of crates/vmm/tests/snapshot_cycles.rs, which make the
# guest's image and volume with it.
#
# Unlike run.sh, a missing fixture is a failure, not a skipped section:
# JKERNEL and JPROGS (with hello-std in it) are required unless
# JT_PARTIAL=1. JT_LIMIT bounds the whole run in seconds (default 1800).
#
# Exit status 0 when every check passed and at least one ran. The log is
# also left in $JT_LOG (default target/nested-kvm/host.log).
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../.." && pwd)
case $(uname -m) in
  x86_64) triple=x86_64-unknown-linux-musl ;;
  aarch64) triple=aarch64-unknown-linux-musl ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 2 ;;
esac
[ "$(uname -s)" = Linux ] || { echo "host.sh runs on Linux; on a Mac, use run.sh" >&2; exit 2; }
[ -c /dev/kvm ] || { echo "no /dev/kvm on this host" >&2; exit 1; }
work=$root/target/nested-kvm/host; mkdir -p "$work"
log=${JT_LOG:-$work/host.log}

if [ -z "${JT_PARTIAL:-}" ]; then
  [ -n "${JKERNEL:-}" ] && [ -f "$JKERNEL" ] || { echo "JKERNEL is not a file (JT_PARTIAL=1 to run without it)" >&2; exit 1; }
  [ -n "${JPROGS:-}" ] && [ -f "$JPROGS/hello-std" ] || { echo "JPROGS has no hello-std (JT_PARTIAL=1 to run without it)" >&2; exit 1; }
fi
for tool in busybox sudo; do command -v $tool > /dev/null || { echo "needs $tool" >&2; exit 1; }; done

(cd "$root" && cargo build --locked --release -p spark --target $triple ${SPARK_FEATURES:+--features $SPARK_FEATURES})
unit=
if [ -n "${JT_TESTS:-}" ]; then
  unit=$(cd "$root" && CARGO_TERM_COLOR=never cargo test --locked --release -p spark --target $triple ${SPARK_FEATURES:+--features $SPARK_FEATURES} --no-run 2>&1 |
    sed -n 's/.*Executable unittests src\/main.rs (\(.*\))/\1/p')
  [ -n "$unit" ] || { echo "no unit test binary" >&2; exit 1; }
fi
cycles=
if [ -n "${BURROW:-}" ] && [ -n "${JKERNEL:-}" ]; then
  [ -x "$BURROW" ] || { echo "BURROW is not an executable" >&2; exit 1; }
  cycles=$(cd "$root" && CARGO_TERM_COLOR=never cargo test --locked --release -p spark --target $triple ${SPARK_FEATURES:+--features $SPARK_FEATURES} --test snapshot_cycles --no-run 2>&1 |
    sed -n 's/.*Executable tests\/snapshot_cycles.rs (\(.*\))/\1/p')
  [ -n "$cycles" ] || { echo "no snapshot_cycles test binary" >&2; exit 1; }
fi
(cd "$here/uapi" && cargo build --locked --release --target $triple --target-dir "$work/uapi")
extra=${JT_EXTRA:-}
if [ -n "${JKERNEL:-}" ] && [ -z "$extra" ]; then
  extra=$work/extra; mkdir -p "$extra"
  (cd "$here/ticker" && cargo build --locked --release --target $triple --target-dir "$work/ticker")
  cp "$work/ticker/$triple/release/ticker" "$extra/ticker"
fi

# Everything below is root's. `sudo` keeps no environment: what the checks
# read is passed on the command line.
sudo sh -eu -s -- "$root" "$here" "$work" "$triple" "$unit" "$extra" "$cycles" "${BURROW:-}" <<'ROOT'
root=$1; here=$2; work=$3; triple=$4; unit=$5; extra=$6; cycles=$7; burrow=$8
# The checks call /bin/busybox; where /bin is /usr/bin it is already there.
[ -x /bin/busybox ] || ln -s "$(command -v busybox)" /bin/busybox
rm -rf /jt; mkdir -p /jt/progs
cp "$root/target/$triple/release/spark" "$work/uapi/$triple/release/uapi" /jt/
cp "$here/guest/test.sh" "$here/guest/user.json" "$here/guest/config.json" /jt/
printf '10.0.2.15/24,10.0.2.2' > /jt/network; printf 'A=1\n' > /jt/env
[ -z "$unit" ] || cp "$root/$unit" /jt/unit
[ -z "$cycles" ] || { cp "$root/$cycles" /jt/cycles; cp "$burrow" /jt/burrow; }
[ -z "$extra" ] || cp -R "$extra" /jt/extra
chmod 755 /jt
id jt > /dev/null 2>&1 || useradd -M -d /tmp -s /bin/sh jt
chmod 666 /dev/kvm
[ ! -e /proc/sys/kernel/apparmor_restrict_unprivileged_userns ] || sysctl -qw kernel.apparmor_restrict_unprivileged_userns=0
# The C kernel's sections need cgroup v2 at the usual place, which a
# systemd host has; nothing to mount.
ROOT
[ -z "${JKERNEL:-}" ] || sudo cp "$JKERNEL" /jt/jkernel
if [ -n "${JPROGS:-}" ]; then
  for p in "$JPROGS"/*; do [ -f "$p" ] && [ -x "$p" ] && sudo cp "$p" /jt/progs/; done
fi
if [ -n "${CKERNEL:-}" ] && [ -n "${CDISK:-}" ]; then sudo cp "$CKERNEL" /jt/ckernel.img; sudo cp "$CDISK" /jt/disk.img; fi

status=0
# The log is the invoking user's, written outside sudo on purpose.
# shellcheck disable=SC2024
sudo env PROG_TIMEOUT="${PROG_TIMEOUT:-120}" SNAPSHOTS="${SNAPSHOTS:-5}" TICKS="${TICKS:-120}" \
  timeout -k 10 "${JT_LIMIT:-1800}" sh /jt/test.sh > "$log" 2>&1 || status=$?
cat "$log"
if [ $status -ne 0 ]; then echo "host.sh: the checks ended with status $status (124: out of time)" >&2; exit 1; fi
passed=$(grep -c '^JT: ok:' "$log" || true)
grep -q '^JT: RESULT 0 failed' "$log" || { echo "host.sh: $(grep -c '^JT: FAIL' "$log") checks failed" >&2; exit 1; }
[ "$passed" -gt 0 ] || { echo "host.sh: no check ran" >&2; exit 1; }
echo "host.sh: $passed checks passed"
