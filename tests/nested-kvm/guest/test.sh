# Runs inside the Linux host, as root, from /jt. Every check prints
# "JT: ok: ..." or "JT: FAIL: ..."; the last line is "JT: RESULT <n> failed".
b=/bin/busybox
cd /jt || exit 1
fails=0
# Alpine's busybox has pgrep; Debian's and Ubuntu's static one does not.
pg="$b pgrep"; $b --list | $b grep -qx pgrep || pg=pgrep
ok() { echo "JT: ok: $1"; }
bad() { echo "JT: FAIL: $1"; fails=$((fails+1)); }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got '$2', wanted '$3')"; fi; }
S=/tmp/api.sock
api() { ./uapi $S "$@"; }
get() { $b wget -q -T 2 -O - http://127.0.0.1:$1/control/install/get_addresses 2>/dev/null | $b head -c 14; }
serves() { i=0; while [ $i -lt ${2:-150} ]; do [ "$(get $1)" = '{"interfaces":' ] && return 0; $b sleep 0.1; i=$((i+1)); done; return 1; }
seccomp() { $b grep Seccomp: /proc/$1/status | $b tr -dc 0-9; }

echo "JT: == capabilities"
caps=$(./spark --capabilities); echo "JT: $caps"
case "$caps" in *'"backend":"kvm"'*) ok "the backend is KVM";; *) bad "the backend is KVM";; esac

if [ -f jkernel ]; then
  echo "JT: == new kernel: test programs, 4 vCPU"
  for p in progs/*; do
    $b timeout ${PROG_TIMEOUT:-120} ./spark run --kernel jkernel --cpus 4 --memory 256 --initrd $p > /tmp/o.log 2>&1
    last=$($b tail -1 /tmp/o.log | $b tr -d "\r")
    if [ "$last" = "jk: exit 0" ]; then ok "${p#progs/}"; else bad "${p#progs/}: $last"; $b grep -iE "fail|panic" /tmp/o.log | $b head -6; fi
  done
fi

field() { $b grep "^$2:" /proc/$1/status | $b sed 's/^[^:]*:[[:space:]]*//'; }
# What Firecracker's jailer gives its VMM, looked at from outside.
jail_checks() { # name, pid of the VMM, uid it must have
  n=$1; v=$2
  check "$n: the VMM is process 1 of its own PID namespace" "$(field $v NSpid | $b awk '{print NF, $NF}')" "2 1"
  check "$n: the VMM is under seccomp" "$(field $v Seccomp)" 2
  check "$n: the VMM cannot gain privileges" "$(field $v NoNewPrivs)" 1
  check "$n: the VMM has no capabilities" "$(field $v CapEff) $(field $v CapPrm) $(field $v CapBnd)" "0000000000000000 0000000000000000 0000000000000000"
  check "$n: the VMM runs as uid $3" "$(field $v Uid | $b awk '{print $2}')" "$3"
  for ns in mnt net ipc uts pid; do
    if [ "$($b readlink /proc/$v/ns/$ns)" != "$($b readlink /proc/self/ns/$ns)" ]; then ok "$n: a $ns namespace of its own"; else bad "$n: shares the host's $ns namespace"; fi
  done
  seen=$($b ls -A /proc/$v/root/ 2>&1 | $b tr '\n' ' ')
  if [ -e /proc/$v/root/etc ] || [ -e /proc/$v/root/bin ] || [ -e /proc/$v/root/lib ] || [ -e /proc/$v/root/jt/spark ] || [ -e /proc/$v/root/jt/test.sh ]; then
    bad "$n: the root holds the host's files: $seen"; else ok "$n: the root holds only what the VM was given ($seen)"; fi
  if [ -e /proc/$v/root/etc/passwd ] || [ -e /proc/$v/root/proc/1 ]; then bad "$n: /etc or /proc is visible"; else ok "$n: no /etc, no /proc"; fi
  $b grep -q " / / ro," /proc/$v/mountinfo && ok "$n: the root is read-only" || bad "$n: the root is writable: $($b grep ' / / ' /proc/$v/mountinfo)"
  vf=; mf=
  for t in /proc/$v/task/*; do
    f=$($b grep Seccomp_filters: $t/status | $b tr -dc 0-9)
    case "$($b cat $t/comm)" in vcpu*) vf="$vf$f";; spark) mf="$mf$f";; esac
  done
  # A VMM started by the supervisor also carries the supervisor's filter.
  case "$n" in api) want=2/33;; *) want=1/22;; esac
  check "$n: vCPU threads carry a filter more than the rest" "$mf/$vf" "$want"
}

cvm() { # name, who runs it (root or user), extra arguments
  name=$1; who=$2; shift 2
  $b cp disk.img /tmp/d.img; $b rm -rf /tmp/share; $b mkdir -p /tmp/share
  [ $who = root ] || $b chown 1000:1000 /tmp/d.img /tmp/share
  case " $* " in *" --sandbox-id "*) $b chown 1000:1000 /tmp/d.img /tmp/share;; esac
  args="run --kernel ckernel.img --profile legacy --cpus 2 --memory 512 --disk /tmp/d.img --power-button --fw-cfg opt/uni/network=network --net-user user.json --mac 02:00:00:00:00:01 $*"
  if [ $who = root ]; then ./spark $args > /tmp/c.log 2>&1 &
  else $b su jt -c "cd /jt && exec ./spark $args" > /tmp/c.log 2>&1 & fi
  pid=$!
  if serves 13777; then ok "$name: the guest serves HTTP through the forward"; else bad "$name: no HTTP"; $b tail -5 /tmp/c.log; fi
  # Confined, the process started is the relay and the VMM is its child;
  # the network helper is the VMM's child either way.
  case " $* " in *" --sandbox"*) vmm=$($pg -P $pid | $b head -1);; *) vmm=$pid;; esac
  vmm_filter=$(seccomp ${vmm:-0}); helper_filter=; helper=
  for c in $($pg -P ${vmm:-0}); do helper=$c; helper_filter=$(seccomp $c); done
  case " $* " in *" --sandbox"*)
    uid=0; [ $who = root ] || uid=1000; case " $* " in *" --sandbox-id "*) uid=1000;; esac
    jail_checks "$name" $vmm $uid
    check "$name: the network helper keeps the host's network" "$($b readlink /proc/$helper/ns/net)" "$($b readlink /proc/self/ns/net)";;
  esac
  $b kill -TERM $pid; wait $pid; check "$name: SIGTERM is an orderly guest shutdown" $? 0
  $b grep -iE "sandbox:|jail" /tmp/c.log | $b head -3
  check "$name: nothing is left in the temporary directory" "$($b ls /tmp | $b grep -c '^spark-')" 0
}
if [ -f ckernel.img ]; then
  echo "JT: == C kernel: disk, user network"
  cvm plain root
  check "plain: the network helper is under seccomp" "$helper_filter" 2
  echo "JT: == C kernel: confined as root without an identity is refused"
  out=$(./spark run --sandbox --kernel ckernel.img --profile legacy --cpus 1 --memory 128 2>&1); st=$?
  case "$out" in *"identity of its own"*) [ $st != 0 ] && ok "root: refused without an identity" || bad "root: refused but exit 0";; *) bad "root: not refused: $(echo "$out" | $b tail -2)";; esac
  echo "JT: == C kernel: confined, with a shared folder"
  cvm confined root --sandbox-id 1000:1000 --share virtfs0=/tmp/share --fw-cfg-string "opt/uni/mounts=virtfs0:/opt/adguardhome/work"
  check "confined: the monitor is under seccomp" "$vmm_filter" 2
  check "confined: the network helper is under seccomp" "$helper_filter" 2
  check "confined: the guest wrote into the shared folder" "$($b ls /tmp/share | $b head -1)" data
  echo "JT: == C kernel: confined, started by an ordinary user"
  cvm user user --sandbox --share virtfs0=/tmp/share --fw-cfg-string "opt/uni/mounts=virtfs0:/opt/adguardhome/work"
  check "user: the network helper is under seccomp" "$helper_filter" 2
  check "user: the guest wrote into the shared folder" "$($b ls /tmp/share | $b head -1)" data
  echo "JT: == C kernel: confined, started by root with an identity for the VM"
  cvm identity root --sandbox-id 1000:1000 --share virtfs0=/tmp/share --fw-cfg-string "opt/uni/mounts=virtfs0:/opt/adguardhome/work"
  check "identity: the guest wrote into the shared folder" "$($b ls /tmp/share | $b head -1)" data
  check "identity: what the guest wrote belongs to that identity" "$($b stat -c %u /tmp/share/data)" 1000
  echo "JT: == a guest killed with its monitor"
  $b cp disk.img /tmp/d.img; $b chown 1000:1000 /tmp/d.img
  ./spark run --sandbox-id 1000:1000 --kernel ckernel.img --profile legacy --cpus 2 --memory 512 --disk /tmp/d.img --power-button --fw-cfg opt/uni/network=network --net-user user.json --mac 02:00:00:00:00:01 > /tmp/c.log 2>&1 &
  pid=$!; serves 13777 || bad "kill: no HTTP"
  vmm=$($pg -P $pid | $b head -1); helper=$($pg -P $vmm | $b head -1)
  $b kill -KILL $pid; wait $pid 2>/dev/null; $b sleep 0.5
  if [ -d /proc/$vmm ] || [ -d /proc/$helper ]; then bad "kill: the VMM or its helper outlived the relay"; else ok "kill: SIGKILL of the relay takes the VMM and its helper with it"; fi
  $b rm -rf /tmp/spark-*

  echo "JT: == C kernel: API, pause, snapshots"
  waitstate() { i=0; while [ $i -lt 400 ]; do api GET / | $b grep -q "\"state\":\"$1\"" && return 0; $b sleep 0.05; i=$((i+1)); done; return 1; }
  sup() { $b rm -f $S; ./spark --api-sock $S "$@" > /tmp/sup.log 2>/tmp/sup.err & sp=$!; i=0; while [ ! -S $S ] && [ $i -lt 100 ]; do $b sleep 0.05; i=$((i+1)); done; }
  act() { api PUT /actions "{\"action_type\":\"$1\"}" > /dev/null; }
  sup --config-file config.json
  if waitstate Running && serves 18080; then ok "api: Running and serving"; else bad "api: start: $(api GET /)"; fi
  relay=$($pg -P $sp | $b head -1); jail_checks api "$($pg -P $relay | $b head -1)" 1000
  cg=$($b ls -d /sys/fs/cgroup/spark/spark-* 2>/dev/null | $b head -1)
  if [ -n "$cg" ] && [ "$($b cat $cg/memory.max)" -gt 0 ] 2>/dev/null && [ "$($b cat $cg/pids.max)" = 512 ] && [ "$($b wc -l < $cg/cgroup.procs)" -ge 2 ]; then
    ok "api: the VMM and its helper are in a cgroup with memory.max $($b cat $cg/memory.max)"; else bad "api: no cgroup: $cg $($b cat $cg/memory.max $cg/cgroup.procs 2>&1 | $b tr '\n' ' ')"; fi
  act Pause; waitstate Paused; check "api: a paused guest is silent" "$(get 18080)" ""
  act Resume; waitstate Running; if serves 18080 20; then ok "api: a resumed guest serves again"; else bad "api: resume"; fi
  case "$(api GET /capabilities)" in *'"snapshots":true'*) snapshots=yes;; *) snapshots=no; echo "JT: snapshots are not offered on this host";; esac
  k=1
  while [ $snapshots = yes ] && [ $k -le ${SNAPSHOTS:-5} ]; do
    dir=/tmp/snap$((k%2))
    act Pause; waitstate Paused
    api PUT /snapshot/create "{\"snapshot_path\":\"$dir\"}" > /dev/null; $b sleep 0.2; waitstate Paused
    if [ -f $dir/manifest.json ]; then ok "snapshot $k: created"; else bad "snapshot $k: $(api GET /operations | $b tail -c 200)"; break; fi
    act ForceStop; waitstate Exited; $b kill $sp; wait $sp
    sup
    api PUT /network-interfaces '[{"iface_id":"eth0","guest_mac":"52:54:00:12:34:56","backend":"slirp","forwards":[{"protocol":"tcp","host_addr":"127.0.0.1","host_port":18080,"guest_addr":"10.0.2.15","guest_port":3000}]}]' > /dev/null
    api PUT /security '{"version":1,"run_as":{"uid":1000,"gid":1000},"public_egress":true,"listeners":[{"protocol":"tcp","address":"127.0.0.1","port":18080}]}' > /dev/null
    api PUT /snapshot/load "{\"snapshot_path\":\"$dir\"}" > /dev/null; $b sleep 0.2
    if ! waitstate Paused; then bad "snapshot $k: load: $(api GET /operations | $b tail -c 200)"; break; fi
    act Resume; waitstate Running
    if serves 18080 50 && [ "$($b grep -c 'serving url' /tmp/sup.log)" = 0 ]; then ok "snapshot $k: restored and serving, without a reboot"; else bad "snapshot $k: restore"; fi
    k=$((k+1))
  done
  act Shutdown; waitstate Exited
  case "$(api GET /)" in *'"exit_code":0'*) ok "api: Shutdown ends the guest with code 0";; *) bad "api: shutdown: $(api GET /)";; esac
  $b kill $sp; wait $sp 2>/dev/null
  # A VM stopped by force leaves its cgroup, empty; the next VM to start,
  # ten seconds or more later, removes it, and removes its own on its way out.
  $b sleep 11; sup --config-file config.json
  if waitstate Running && serves 18080; then act Shutdown; waitstate Exited; fi; $b kill $sp; wait $sp 2>/dev/null
  # "Exited" is the VMM's word; its process and the relay end a moment later.
  i=0; while $pg -f vmm-child > /dev/null && [ $i -lt 100 ]; do $b sleep 0.1; i=$((i+1)); done
  check "api: no cgroup is left behind" "$($b ls /sys/fs/cgroup/spark 2>/dev/null | $b grep -c '^spark-')" 0
  $b grep -iE "sandbox" /tmp/sup.err | $b head -3
fi
if [ -f jkernel ] && [ -f progs/hello-std ]; then
  echo "JT: == new kernel, confined, as root and as an ordinary user"
  check "new kernel: confined as root, with an identity" "$(./spark run --sandbox-id 1000:1000 --kernel jkernel --cpus 4 --memory 256 --initrd progs/hello-std 2>&1 | $b tail -1 | $b tr -d '\r')" "jk: exit 0"
  check "new kernel: confined as a user" "$($b su jt -c 'cd /jt && ./spark run --sandbox --kernel jkernel --cpus 4 --memory 256 --initrd progs/hello-std' 2>&1 | $b tail -1 | $b tr -d '\r')" "jk: exit 0"
fi
if [ -f jkernel ] && [ -f progs/hello-std ] && [ -w /proc/sys/user/max_user_namespaces ]; then
  echo "JT: == a host that forbids user namespaces"
  was=$($b cat /proc/sys/user/max_user_namespaces); echo 0 > /proc/sys/user/max_user_namespaces
  case "$($b su jt -c 'cd /jt && ./spark --capabilities')" in *'"isolation":"seccomp+landlock"'*|*'"isolation":"seccomp"'*) ok "no namespaces: the capabilities say there is no jail";; *) bad "no namespaces: capabilities";; esac
  $b su jt -c 'cd /jt && ./spark run --sandbox --kernel jkernel --cpus 2 --memory 256 --initrd progs/hello-std' > /tmp/o.log 2>&1
  check "no namespaces: the VM runs, confined by Landlock and the filter" "$($b tail -1 /tmp/o.log | $b tr -d '\r')" "jk: exit 0"
  $b grep -q "sandbox: this host does not let" /tmp/o.log && ok "no namespaces: and says what it lacks" || bad "no namespaces: silent"
  if [ -x unit ]; then
    # Without a jail the switch's socket still comes from a process
    # outside, and the VMM has no `connect` of its own.
    $b su jt -c 'cd /jt && ./unit sandbox' > /tmp/u.log 2>&1; $b grep -q "test result: ok" /tmp/u.log && ok "no namespaces: unit tests as a user: $($b grep 'test result' /tmp/u.log)" || { bad "no namespaces: unit tests as a user"; $b grep -E "panicked|left|right|FAILED|probe" /tmp/u.log | $b head -12; }
  fi
  echo $was > /proc/sys/user/max_user_namespaces
fi
if [ -f jkernel ] && [ -f extra/ticker ]; then
  echo "JT: == new kernel under the supervisor: identity, processor ceiling, snapshots"
  waitstate() { i=0; while [ $i -lt 400 ]; do api GET / | $b grep -q "\"state\":\"$1\"" && return 0; $b sleep 0.05; i=$((i+1)); done; return 1; }
  sup() { $b rm -f $S; ./spark --api-sock $S "$@" >> /tmp/sup.log 2>>/tmp/sup.err & sp=$!; i=0; while [ ! -S $S ] && [ $i -lt 100 ]; do $b sleep 0.05; i=$((i+1)); done; }
  act() { api PUT /actions "{\"action_type\":\"$1\"}" > /dev/null; }
  jid=$($b id -u jt); jgid=$($b id -g jt); : > /tmp/sup.log; : > /tmp/sup.err
  $b cat > /tmp/tk.json <<J
{"boot-source":{"kernel_image_path":"/jt/jkernel","initrd_path":"/jt/extra/ticker","boot_protocol":"elf","boot_args":"env.TICKS=${TICKS:-120} env.THREADS=4"},
 "machine-config":{"vcpu_count":4,"mem_size_mib":256},"profile":"v1",
 "security":{"version":1,"run_as":{"uid":$jid,"gid":$jgid}},"limits":{"version":1,"cpu_percent":150}}
J
  sup --config-file /tmp/tk.json
  # A small ARM64 board under the processor ceiling takes longer than
  # 20 s to reach Running: give it a minute.
  if waitstate Running || waitstate Running || waitstate Running; then ok "ticker: Running"; else bad "ticker: start: $(api GET /) $($b tail -2 /tmp/sup.err)"; fi
  relay=$($pg -P $sp | $b head -1); vmm=$($pg -P $relay | $b head -1)
  check "ticker: the VMM runs as the configured identity" "$($b grep Uid: /proc/$vmm/status | $b tr -s '\t' ' ')" "Uid: $jid $jid $jid $jid"
  check "ticker: the relay keeps two capabilities" "$($b grep CapEff: /proc/$relay/status | $b grep -o '[0-9a-f]*$')" 0000000000000022
  check "ticker: the relay is under a filter" "$(seccomp $relay)" 2
  check "ticker: the supervisor is under a filter" "$(seccomp $sp)" 2
  cg=$(for d in /sys/fs/cgroup/spark/spark-$relay-*; do echo $d; done | $b head -1)
  check "ticker: cpu.max is the configured ceiling" "$($b cat $cg/cpu.max 2>&1)" "150000 100000"
  k=1
  # Snapshots hold a GICv3's registers; on a GICv2 host they are refused
  # with that reason, and the ticker just runs to its end.
  if ./spark --capabilities | $b grep -q '"gic":"v2"'; then
    act Pause; waitstate Paused
    api PUT /snapshot/create '{"snapshot_path":"/tmp/tsnap-v2"}' > /dev/null; $b sleep 0.3; waitstate Paused
    if [ ! -f /tmp/tsnap-v2/manifest.json ] && api GET /operations | $b grep -q GICv2; then ok "ticker: a snapshot on a GICv2 is refused with the reason"; else bad "ticker: snapshot on a GICv2: $(api GET /operations | $b tail -c 200)"; fi
    act Resume; waitstate Running
    k=$((${SNAPSHOTS:-5} + 1))
  fi
  while [ $k -le ${SNAPSHOTS:-5} ]; do
    $b sleep 0.6; dir=/tmp/tsnap$((k%2)); $b rm -rf $dir
    act Pause; waitstate Paused
    api PUT /snapshot/create "{\"snapshot_path\":\"$dir\"}" > /dev/null; $b sleep 0.3; waitstate Paused
    if [ ! -f $dir/manifest.json ]; then bad "ticker snapshot $k: $(api GET /operations | $b tail -c 200)"; break; fi
    act ForceStop; waitstate Exited; $b kill $sp; wait $sp
    sup
    # The policy is the restoring supervisor's: the identity is given again.
    api PUT /security "{\"version\":1,\"run_as\":{\"uid\":$jid,\"gid\":$jgid}}" > /dev/null
    api PUT /snapshot/load "{\"snapshot_path\":\"$dir\"}" > /dev/null; $b sleep 0.3
    if ! waitstate Paused; then bad "ticker snapshot $k: load: $(api GET /operations | $b tail -c 200) $($b tail -2 /tmp/sup.err)"; break; fi
    act Resume; waitstate Running && ok "ticker snapshot $k: restored and running"
    k=$((k+1))
  done
  # The ticker runs TICKS tenths of a second of guest time, plus what the
  # snapshot cycles took; wait for that, then a minute more.
  i=0; while [ $i -lt $((${TICKS:-120} + 600)) ]; do api GET / | $b grep -q '"state":"Exited"' && break; $b sleep 0.1; i=$((i+1)); done
  check "ticker: every thread kept its state and no clock ran backwards" "$($b tr -d '\r' < /tmp/sup.log | $b grep -E '^ticker:')" "ticker: ok"
  check "ticker: the guest never rebooted" "$($b grep -c 'Jerboa kernel' /tmp/sup.log)" 1
  $b kill $sp; wait $sp 2>/dev/null
  check "ticker: no cgroup is left behind" "$($b ls /sys/fs/cgroup/spark 2>/dev/null | $b grep -c '^spark-')" 0
  $b grep -vE "Spark API|^$" /tmp/sup.err | $b head -3
fi
if [ -f jkernel ] && [ -f extra/ticker ] && [ -x cycles ] && [ -x burrow ]; then
  echo "JT: == new kernel, v1 with its control channel, a network and a volume: snapshot cycles"
  # crates/vmm/tests/snapshot_cycles.rs, run by root for a VM that runs as
  # jt, as a daemon runs one: each cycle checks the guest still serves
  # without a reboot, its journal on the volume, and signals through the
  # control channel; the last Shutdown must end the program with 7.
  $b rm -rf /tmp/cycles
  SPARK_BIN=/jt/spark SPARK_CYCLES_KERNEL=/jt/jkernel SPARK_CYCLES_PROGRAM=/jt/extra/ticker \
    SPARK_CYCLES_BURROW=/jt/burrow SPARK_CYCLES=${SNAPSHOTS:-5} SPARK_CYCLES_DIR=/tmp/cycles \
    SPARK_CYCLES_RUN_AS="$($b id -u jt):$($b id -g jt)" ./cycles --nocapture > /tmp/cy.log 2>&1
  passed=$($b sed -n 's/^snapshot cycles: \([0-9]*\) passed$/\1/p' /tmp/cy.log)
  if ! $b grep -q "test result: ok" /tmp/cy.log || [ -z "$passed" ]; then
    bad "snapshot cycles"; $b grep -vE "^serve: ok|^$" /tmp/cy.log | $b tail -25; $b tail -15 /tmp/cycles/supervisor.log 2>/dev/null
  elif ./spark --capabilities | $b grep -q '"gic":"v2"'; then
    check "cycles: on a GICv2 none are taken, and Shutdown ends the program with 7" "$passed" 0
  else
    check "cycles: served, journal whole, signals through the control channel, Shutdown ends with 7" "$passed" "${SNAPSHOTS:-5}"
  fi
  check "cycles: no cgroup is left behind" "$($b ls /sys/fs/cgroup/spark 2>/dev/null | $b grep -c '^spark-')" 0
fi
if [ -x unit ]; then
  echo "JT: == the monitor's confinement tests, in this host"
  ./unit sandbox > /tmp/u.log 2>&1; $b grep -q "test result: ok" /tmp/u.log && ok "unit tests as root: $($b grep 'test result' /tmp/u.log)" || { bad "unit tests as root"; $b grep -E "panicked|left|right|FAILED|probe" /tmp/u.log | $b head -12; }
  $b su jt -c 'cd /jt && ./unit sandbox' > /tmp/u.log 2>&1; $b grep -q "test result: ok" /tmp/u.log && ok "unit tests as a user: $($b grep 'test result' /tmp/u.log)" || { bad "unit tests as a user"; $b grep -E "panicked|left|right|FAILED|probe" /tmp/u.log | $b head -12; }
fi
echo "JT: == what the system-call filters logged"
$b dmesg | $b grep "type=1326" | $b sed -E 's/.*comm="([^"]*)".*syscall=([0-9]+).*code=(0x[0-9a-f]+).*/\1 syscall \2 \3/' | $b sort | $b uniq -c | $b head -60
$b dmesg | $b grep -iE "segfault|oom-kill|audit.*seccomp" | $b tail -5
echo "JT: RESULT $fails failed"
