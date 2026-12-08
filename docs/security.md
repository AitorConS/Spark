# Security model

Spark runs code nobody vouches for: the guest. This document says what a
guest that has taken over part of the monitor can still reach, on each host,
and what is only assumed. "Verified" means it was executed and observed;
everything else is marked.

## Threat model

- **The guest is hostile.** It controls every byte it places in a virtqueue,
  every register write, every Ethernet frame and every 9p request.
- **The host user is trusted**, and so are the daemon and the configuration
  it writes. Spark does not defend against whoever starts it.
- **In scope:** a flaw in the device model, the 9p server or the user-mode
  network that lets the guest run code in a Spark process. The aim is that
  such code finds nothing worth having: no files beyond what the VM was
  given, no network beyond the VM's policy, no way to start programs.
- **Out of scope:** flaws in the hypervisor (KVM, Hypervisor.framework,
  WHP) or the host kernel; side channels between VMs; denial of service of
  the VM by its own guest (a guest can always stop itself).

## The processes of one VM

| Process | Holds | Does not hold |
|---|---|---|
| Supervisor (`--api-sock`) | the API socket, the child's control channel, the work directory | guest memory; it parses nothing the guest writes |
| VMM (`--vmm-child`, or `--no-api` / `spark run`) | guest memory, the vCPUs, open disks, share roots, the switch socket | the network; any file outside its allowances |
| Network helper (`spark usernet`) | host sockets, per the egress policy | guest memory, any file |

The helper exists so that the code that parses the guest's TCP/IP and talks
to the Internet is not in the process that maps guest memory, and so that
the process that maps guest memory has no network. Frames cross between
them on a pair of pipes as `u32` length + Ethernet frame.

With an external switch (`unix-stream`) there is no helper: the VMM connects
to the one socket path the configuration names.

On Linux a confined VMM has one more process, its parent, the **relay**:
it stays outside the jail, forwards signals, cleans up, and makes that
switch connection on the VMM's behalf (see the Linux section).

The supervisor is not jailed, by design, and it is the one process the
guest cannot reach except through the VMM. What it parses:

- The HTTP requests of the daemon: trusted (the threat model's host user).
- The VMM's events, one JSON object per line on the control channel. A
  VMM taken over by its guest controls these bytes, so this channel is
  treated as the boundary it is (`supervisor/guest.rs`, `read_events`):
  lines are read with a 64 KiB ceiling (a longer one is never held in
  memory), each must parse as an event of this build, counter names must
  be lower-case Prometheus names outside the supervisor's own prefixes
  (no injection into `/metrics`, no shadowing of the supervisor's
  figures), at most 512 counters per event, failure messages are cut to
  4 KiB and stripped of control characters, and more than 1000 events in
  a second is a flood. The first breach ends the VMM's whole group and
  fails the operation with `VMM_PROTOCOL_VIOLATION`: since the child is
  the same executable, a bad line means it no longer runs Spark's code.
  Snapshot component names are checked against the list the supervisor
  expects before any file is published. Seven unit tests feed it hostile
  input.

Why not a jail for the supervisor as well: it is what builds the VMM's
policy from the API (which disks, which shares, which identity). Any
process that can ask for a VM can ask for a VM with more access, so a
confined API process plus an unconfined launcher would only move the
trust, not reduce it. Firecracker draws the same line one level up: its
API thread is inside the jail, but the paths it accepts only make sense
inside a jail that an unconfined orchestrator (the jailer and whatever
started it) has already filled. In Spark the supervisor is that
orchestrator, and the guest's only way to it is the channel above.

## Start order

Confinement is entered in steps (`crates/vmm/src/sandbox/mod.rs`), all
before the guest runs:

1. `detach` (Linux only; nothing elsewhere) and `prepare`, first thing,
   single-threaded, before anything is opened for the guest. On Linux the
   network helper is started between the two, so that it is outside the
   jail `prepare` builds.
2. The kernel is loaded, disks and share roots are opened, the hypervisor VM
   is created, the network helper is started (other hosts), every device
   thread exists.
3. `enter`.
4. The vCPU threads are created; on Linux each narrows itself further
   (`enter_vcpu`) and then the guest runs its first instruction.

So the guest never runs in an unconfined VMM. What the VMM still opens by
name after step 3 is exactly: files under its work directory (which is also
its `TMPDIR`), files under shared folders, and the switch socket when it
reconnects. Disks are used through descriptors opened in step 2 and are not
named in any rule, so replacing a disk's path on the host re-authorises
nothing.

The helper does the same: `prepare` after reading its configuration,
`enter` after it has bound its forward listeners and read the host's
resolver settings, before it looks at the first frame.

A child starts by closing every descriptor it inherited except standard
input, output and error (`sandbox::close_inherited`), and the supervisor
starts the VMM with an empty environment (only `TMPDIR`, pointing at the
work directory).

`security.mode: "development"` skips the VMM's confinement, as in the first
Spark; the helper is confined regardless (its policy is then "allow
everything", but it still has no files). `spark run` is unconfined unless
`--sandbox` is given (or, on Linux, `--sandbox-id <uid>:<gid>`, which
implies it).

Failing to confine is fatal. A VM configured to run confined never runs
otherwise.

## macOS: Seatbelt — verified

Mechanism: `sandbox_init` with a generated profile (`sandbox/macos.rs`),
Darwin 25 (macOS 26) or newer; older kernels are refused. The first Spark
accepted only Darwin 25; this one also accepts newer kernels, on the
reasoning that an unknown rule fails the installation rather than widening
it.

VMM profile: `(deny default)` plus

- read and write below the work directory and below each writable share;
- read below each read-only share;
- metadata of the directories on the way to those paths (needed to follow
  `/var` → `/private/var` and the like; nothing can be listed or read);
- connect to the switch's Unix socket, by exact path;
- signal its own children (to end the helper).

Helper profile: `(deny default)`, `(allow network*)`, and reading the
interface list (`net.routetable` sysctl), which the egress policy needs to
tell which public addresses are this host's own. With `--stats <file>`, that
file and its `.tmp` sibling.

Verified by execution (`cargo test -p spark sandbox::`, each case in a
process of its own):

| Attempt | VMM | Helper |
|---|---|---|
| read through a descriptor opened before | allowed | allowed |
| read a file outside (a user file, `/etc/hosts`) | denied | denied |
| create a file outside | denied | denied |
| create / remove in the work directory | allowed | denied |
| read in a read-only share | allowed | denied |
| create in a read-only share | denied | denied |
| create / list in a writable share | allowed | denied |
| TCP connect, TCP listen | denied | allowed |
| connect to the named Unix socket | allowed | – |
| connect to another Unix socket | denied | – |
| start a program | denied | denied |
| create threads | allowed | allowed |
| read the interface list | – | allowed |

Verified end to end: the AdGuard Home image under the legacy kernel, through
`spark run --sandbox`, through `--api-sock` with a hardened configuration,
and through the unmodified daemon (user network with a published port, and
a named network over the switch socket). HTTP through the forward, a
database created in a 9p share, pause/resume, graceful shutdown with exit
status 0, and `sandbox_check` reporting the VMM and the helper as sandboxed
and the supervisor as not. Hypervisor.framework keeps working after
`enter` (vCPUs are created inside the sandbox).

## Linux: jail, cgroup, Landlock, seccomp — run on ARM64 and x86_64

The model is Firecracker's in production (the jailer, then seccomp), done
by Spark to itself: `/capabilities` reports `jail+seccomp+landlock`, or
`seccomp+landlock` on a host where no jail can be made (see below), and
`jail+seccomp` or `seccomp` on a kernel without Landlock.

Run on both architectures, as root, as an ordinary user, and as root with
an identity for the VM (`--sandbox-id`, or `security.run_as` in the
supervisor's configuration); through `spark run` and through the
supervisor:

- ARM64: Linux 6.12 (Landlock ABI 6) under nested KVM, with
  `tests/nested-kvm/run.sh arm64`; on a host whose root is a mounted file
  system (`pivot_root`) and on one whose root is the initramfs
  (`JT_INITRAMFS=1`, the `chroot` path).
- x86_64: Linux 6.18 on real hardware virtualization (Intel, an EC2
  instance with nested virtualization, Amazon Linux 2023), by hand with
  the steps of the test plan below.

### `detach`: before anything is opened

Single-threaded, first thing in `Machine::build` (`sandbox/linux.rs`):

- `PR_SET_NO_NEW_PRIVS`; no core dumps.
- A cgroup v2 for this VM: as root `/sys/fs/cgroup/spark/spark-<pid>-<n>`,
  as a user below the process's own cgroup when that one is delegated to
  it. `memory.max` from `limits.rss_mib`, `memory.swap.max = 0`,
  `pids.max = 512`. Without one (no cgroup v2, no delegation) a message
  says so and memory is bounded by the supervisor's sampling only.
- `unshare(CLONE_NEWUSER | CLONE_NEWPID)` as a user (identity mapped to
  itself, `setgroups` denied), `CLONE_NEWPID` alone as root; then `fork`.
  The child is process 1 of its namespace and becomes the VMM. It joins the
  cgroup and asks to be killed when its parent dies
  (`PR_SET_PDEATHSIG(SIGKILL)`, set again after every change of identity).
- The parent stays outside as the **relay**: it forwards `TERM`, `INT`,
  `HUP`, `QUIT`, `USR1`, `USR2`, exits with the child's status (or dies of
  the child's signal), removes the work directory and the cgroup, and
  serves one request: connecting to the switch socket (below). It holds no
  guest memory and reads nothing the guest writes except that request, one
  path it compares with the profile's list. It keeps `no_new_privs` and,
  when not root, no capabilities; it has no filter.

The network helper is started next, by the VMM, **before the VMM's jail**
(that jail has no network). With `--sandbox-id` it runs under that
identity. It is in the VMM's PID namespace and cgroup, and then jails
itself apart (`jail_helper`): a user namespace of its own when not root,
`unshare(CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS)` (the network
namespace stays the host's: reaching it is the helper's job), a tmpfs
root holding only `/dev/null`, `/dev/urandom`, the resolver's files
(`/etc/resolv.conf` and the file it links to, `/etc/hosts`,
`/etc/nsswitch.conf`, `/etc/gai.conf`, read-only) and its statistics
directory, every capability dropped, then Landlock and its filter.
Measured on x86_64: own mount, IPC, UTS and user namespaces, the host's
network namespace, `CapEff`/`CapBnd` zero, `Seccomp: 2`, and its root
listing exactly the files above. Where the host forbids user
namespaces it says so and keeps Landlock and the filter only.

### `prepare`: the jail

- `unshare(CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS)`.
  The network namespace is empty (a loopback that is down).
- A tmpfs becomes the root. Into it go detached copies (`open_tree`,
  `mount_setattr`, `move_mount`) of exactly what the profile names, at the
  same paths as outside: the work directory and writable shares
  read-write; read-only shares, the kernel, the initrd and read-only disks
  read-only; writable disks; `/dev/kvm`, `/dev/null`, `/dev/urandom`.
  Everything `nosuid`, `noexec`, and `nodev` but the three devices. There
  is no `/proc`, no `/sys`, no `/etc`, no executable. `pivot_root` and a
  lazy unmount of the old root; where the root is the initramfs, which
  cannot be pivoted, `MS_MOVE` and `chroot`. The tmpfs is then remounted
  read-only.
- As root: `setgroups([])`, `setresgid`, `setresuid` to `--sandbox-id`
  or `security.run_as`. Without one a confined VMM refuses to start
  (as Firecracker's jailer requires `--uid --gid`): root's files would
  still be its own inside the jail. `security.mode: "development"` is the
  explicit way to run unconfined. A restore takes its policy from the
  supervisor that restores, so the identity is given there again.
- Every capability is dropped from the effective, permitted, inheritable
  and ambient sets and from the bounding set.
- Landlock on top, at the kernel's ABI (1–6), with the same list. It is
  the second layer inside the jail and the only file-system layer where no
  jail can be made. ABI 4+: TCP bind and connect denied. ABI 6+: abstract
  Unix sockets and signals outside the domain denied.

**A host that forbids unprivileged user namespaces** (and Spark not root):
no jail. A message on standard error says which layers are missing, the
VM runs under Landlock and the filter, `/capabilities` says
`seccomp+landlock`. Run in the harness by setting
`user.max_user_namespaces` to 0. Without Landlock too (kernel older than
5.13) another message says the file system is confined by permissions
only.

### The switch socket

A jailed VMM has no `connect` and no `socket` call at all. The relay
connects to the switch (after checking the path against the profile, the
file's owner and the peer's credentials) and passes the connected
descriptor over a `SOCK_SEQPACKET` pair with `SCM_RIGHTS`; the same on
reconnection. This closes the gap of the first version, where a confined
VMM could connect to any Unix socket its user could open.

Without a jail (a host that forbids user namespaces to an ordinary user)
the same process is still left outside whenever the profile names a
switch, for this purpose alone: the VMM gets its socket from it and has
no `connect` or `socket` either. Landlock could not have done it: it does
not mediate `connect` on a path socket.

### `enter`: the system-call filter

A seccomp filter on every thread (`TSYNC`), an allowlist whose default is
`SECCOMP_RET_KILL_PROCESS`. A call through another architecture's table
kills too. Eight calls answer `ENOSYS` instead, because the C library or
the Rust standard library tries them first and falls back to a call that
is in the list: `clone3` (its flags are behind a pointer, where a filter
cannot check them), `faccessat2`, `openat2`, `close_range`, `epoll_pwait2`,
`futex_waitv`, `pidfd_open`, `membarrier`. Argument checks answer an error
and do not kill:

- `clone` only with `CLONE_THREAD`; `fork`, `vfork`, `execve`, `ptrace`,
  `mount`, `chroot`, `setuid` and the rest are simply absent, so fatal;
- VMM: `socket` denied whenever a process outside connects for it (always
  in a jail), else `AF_UNIX` only;
- helper: `socket` only `AF_INET`, `AF_INET6`, `AF_NETLINK`; `ioctl` only
  four descriptor requests of the standard library;
- every filter: `mmap` and `mprotect` without `PROT_EXEC` (the program is
  all the code there is), and `fcntl` held to descriptor flags, status
  flags, duplicates and record locks.

`ioctl` is filtered by exact request number, and one outside the list is
fatal like any other call. The lists live with the backend
(`crates/hv/src/kvm_filter.rs`), computed from the kernel's structures so
that they cannot drift from what is called: per architecture, and per
kind of thread. The VMM's threads may raise interrupts and read or write
the in-kernel devices' state for a snapshot; a vCPU's thread may run its
vCPU, place its entry point, raise an interrupt of a device emulated on
it, and capture or restore its own registers. Creating VMs, vCPUs or
devices, CPUID and memory slots are in neither list: they happen before
the filter.

Each vCPU thread stacks a second, narrower filter before it first enters
the guest (`sandbox::enter_vcpu`): what `KVM_RUN`, the device callbacks
made on that thread, the kick signal and thread exit need: 29 plain
calls, `clone` for threads and its KVM requests; no call that opens a
file or makes a socket.

The relay (the process left outside the jail) has a filter of its own:
waiting, signalling, the switch's socket and removing what the VM leaves.
As root it keeps two capabilities (`CAP_KILL`, `CAP_DAC_OVERRIDE`) and
gives up the rest, bounding set included.

The supervisor (`--api-sock`) installs a filter before it reads its first
request. A filter is inherited across `execve`, so this one is an
allowlist as wide as the union of what the supervisor, a VMM building its
jail and the network helper do; each of those then narrows it with its
own. What it leaves out is what none of them uses: `ptrace`,
`process_vm_readv`/`writev`, `bpf`, `perf_event_open`, `io_uring`,
`userfaultfd`, kernel modules, `kexec`, keys, swap, setting the clock,
I/O ports. The supervisor takes no Landlock domain: one forbids every
change of mount topology to the processes that inherit it, and the VMM
builds its jail with exactly those.

The lists were found by running with the build feature `seccomp-audit`
(`SPARK_FEATURES=seccomp-audit` in the harness), which logs instead of
killing (`type=1326` in the kernel log, or `type=SECCOMP` in
`/var/log/audit/audit.log` where `auditd` runs), and then confirmed with
the default build, where the log must show nothing but the unit tests'
deliberate violations.

A killed VMM is seen by the supervisor as a child ended by `SIGSYS`.

### Spark and Firecracker, side by side

| | Firecracker (jailer + firecracker) | Spark |
|---|---|---|
| Who builds the jail | a separate program started as root, which then `exec`s the VMM | the VMM itself, before it opens anything for the guest; needs no root |
| Root directory | `pivot_root` into a per-VM directory; the operator hard-links kernel and disks into it | `pivot_root` onto a tmpfs holding bind copies of what the configuration names, at their own paths. Same result: nothing else exists |
| Executable inside | the firecracker binary is copied in | none; every mount is `noexec` |
| Mount namespace | yes | yes |
| PID namespace | optional (`--new-pid-ns`) | always |
| Network namespace | joins one the operator made (`--netns`), where the tap device lives | a new empty one; frames travel on inherited descriptors, there is no tap |
| IPC, UTS namespaces | no | yes |
| User namespace | no (runs as root, then drops) | yes when not root; that is what lets an ordinary user have all of the above |
| uid / gid | mandatory `--uid --gid` | root: mandatory, `--sandbox-id uid:gid` or `security.run_as`; refused without one. User: stays itself |
| Capabilities | lost by the change of uid across `exec` | dropped explicitly, bounding set included, whatever the uid |
| `no_new_privs` | set with the filter | set first |
| cgroups | v1 or v2, any controller file the operator names | v2 only: `memory.max`, `memory.swap.max`, `pids.max`, and `cpu.max` from `limits.cpu_percent`. No cpuset |
| rlimits | `--resource-limit` for `fsize` and `no-file` | `limits.file_size_bytes`, `limits.open_files`; core dumps off |
| Descriptors, environment | closes all inherited, clears the environment | the same (`close_inherited`; the supervisor passes only `TMPDIR`) |
| Daemonise | optional | no; the supervisor owns the process |
| seccomp default action | the shipped filters trap (`SIGSYS`), and the handler ends the process | `KILL_PROCESS`, no handler in between |
| seccomp per thread | three filters: API, VMM, vCPU | VMM filter plus a vCPU filter on top; the API is another process (the supervisor) with its own filter, and so is the relay |
| Debugger | a build-time feature (`gdb`) meant for development builds | `--gdb` in any build, also confined: the listener is bound before the jail (in the host's network namespace), and only then do the filters add `accept` and the debug requests (`KVM_SET_GUEST_DEBUG`, `KVM_GET/SET_FPU`). On macOS the Seatbelt profile gains one `network-inbound` rule for that port. Run confined on x86_64 (user and root with an identity) and macOS: registers, a hardware breakpoint, a single step, continue |
| seccomp arguments | each `ioctl` by request number, `socket`, `mmap` flags, `fcntl` commands | each `ioctl` by request number per kind of thread, `socket` by family (or none), `clone` by flags, `mmap`/`mprotect` without `PROT_EXEC`, `fcntl` by command |
| File system inside | whatever is in the chroot, by ownership | the same, plus Landlock |
| Custom filters | `--seccomp-filter` | no |

What still differs from Firecracker, and why:

- **The supervisor is outside the jail**, with a filter wide enough to
  start the VMM (which builds its jail with `mount`, `unshare`,
  `pivot_root`…). It plays the part of Firecracker's orchestrator, not of
  its API thread; the guest reaches it only through the hardened event
  channel described at the top. See "The processes of one VM".
- **The helper keeps the host's network namespace** (it is the network).
  It is otherwise jailed like the VMM: own root, mount, IPC, UTS and user
  namespaces, no capabilities. Firecracker has no such process: the tap
  device does that work in the kernel, outside any jail.
- **A user namespace is itself kernel attack surface** that Firecracker's
  root-started jailer does not expose. Running Spark as root with an
  identity for the VM avoids it.
- **No cpuset, no custom filter file.** Not needed by the daemon so far.
- **Fatal by `KILL_PROCESS`**, not by a `SIGSYS` handler that logs first:
  the audit log has the call number, Spark's own log does not.

## Windows: a broker, a restricted token, a job, mitigation policies

Windows has no call by which a running process gives up reading files or
using the network: both follow from the process token, and a process
cannot replace its own. So the process that is asked to run a confined VM
does not run it. It stays outside as the **broker** and starts a second
copy of the executable that is born confined, as browsers start their
renderers. `/capabilities` names the result
(`restricted-token+job-object+low-integrity+mitigations`).

The broker is whoever would otherwise have been the VMM: `spark run
--sandbox`, the supervisor's `--vmm-child`, and `--no-api --config-file`
(every hardened configuration). A VMM asked to confine itself that was not
started by a broker refuses to run.

State: everything in this section has run on Windows Server 2025 (x86_64,
WHP, an EC2 instance with nested virtualization): the probe test, guests
under `spark run --sandbox` (hello, the disk self-test with a writable
disk, threads on 4 vCPUs, conform, a 40 s workload), the network helper
confined and adopted by a confined VMM, and the supervisor with a hardened
configuration (`GET /`, `/capabilities`, `/metrics`, Pause, Resume,
Shutdown, ForceStop). Not run: a guest that uses the network (there is no
x86_64 network guest yet), a writable shared folder mounted by a guest
(the probe exercises the share's host side), Windows 10/11 client
editions, ARM64.

### The tokens

- The **lockdown token** is the broker's with a second access check
  (`CreateRestrictedToken`) that only one identity passes: a SID made up
  for this VM from 128 random bits, held by nobody. Whatever does not name
  that SID in its access list is out of reach: every file of the user,
  every other process, the registry, the process's own token.
- For the VMM the lockdown token has **no privilege at all**, not even
  `SeChangeNotifyPrivilege`, which lets a path be walked without checking
  every directory on the way. Without it no file opens by path, granted or
  not, and no socket can be made (the network driver is reached through a
  path): `connect` and `bind` fail with `WSAEACCES`, or the socket library
  does not start. The VMM needs neither: it holds its disks, and a shared
  folder is served with opens relative to a handle of its directory.
- The network helper's lockdown token keeps that one privilege and with it
  the network. It has a SID of its own that is granted nothing, so it
  opens no file.
- The first thread of either process starts with an **initial token**
  (impersonation), equal in access to the broker's: with it the process
  loads its libraries, opens its disks and shares, and creates the
  hypervisor partition, which a lockdown token is refused. `enter` gives
  it up for good (`RevertToSelf`) before the guest runs. No other thread
  ever has it.

The broker names the VM's SID in the access list of exactly what the
profile lists (kernel, initrd, disks, shares, the private work directory)
for as long as the VM lives and removes it afterwards. It writes the list
down first (`%LOCALAPPDATA%\Spark\grants`), so that what a broker that
was killed could not undo is undone by the next broker to start, and by
the supervisor after `ForceStop`. Only the handles a child is meant to
have are inherited (an explicit handle list).

The helper cannot ask the host for its interfaces or its resolver either
(both are refused to its token), and it needs them to keep the guest away
from the host's own networks. The broker reads them and sends them down a
pipe, again when they change.

### What `prepare` and `enter` still do

- `prepare`: the process joins a new job: every process of the VM ends when
  the broker does, a commit ceiling from `limits.rss_mib`, and the desktop
  restrictions (clipboard, global atoms, other processes' window handles,
  system parameters, display settings, logoff).
- `enter`, in this order:
  1. every privilege left is removed from the token for good (the helper
     keeps `SeChangeNotifyPrivilege`);
  2. the integrity level drops to Low, unless the VM has a writable shared
     folder (a Low process could not create files there; the restricted
     token confines it all the same);
  3. mitigation policies, all one-way:

     | policy | effect | if refused |
     |---|---|---|
     | extension points | no AppInit DLLs, window hooks, IMEs, legacy Winsock providers | error |
     | image load | no images from a network share or labelled Low; system directories first | error |
     | signed images | only Microsoft-signed images from here on | error |
     | dynamic code | no new executable memory, no page made executable | error |
     | strict handles | using an invalid handle ends the process | error |
     | child processes | process creation denied | error |
     | fonts | only system fonts | message |
     | win32k | no window-system calls | message |

  4. the initial token is dropped.

`SPARK_SANDBOX_RELAX=name,...` (the names of the table, with dashes, or
`privileges`, `integrity`) skips a step with a warning on standard error.
It reaches only a VMM started directly: the supervisor clears its child's
environment. It cannot relax the token.

### The switch relay

A VM on a Jerboa network (`unix-stream`) needs a client of the switch's
`AF_UNIX` socket, and neither confined process can be one: the VMM opens
no socket, and the helper's token opens no file, which the socket is. The
broker starts a third process, `spark netrelay`, with its own unrestricted
token, in the job, inheriting only its two pipes. It copies frames between
the pipes and the socket and parses nothing but their lengths, like the
broker, which handles the API but never guest data. A flaw that reached it
would have the user's access, as one in the broker would; what crosses it
is the guest's frames, which the switch receives anyway.

### What the probe asserts

`sandbox::tests_windows` starts the test binary through the broker in each
role and asserts every line (Server 2025):

| attempt, after `enter` | VMM | network helper |
|---|---|---|
| read a handle opened before | allowed | allowed |
| write a work file held open | allowed | – |
| read, list and create in a shared folder (through its handle) | allowed | – |
| read a file of the user by path | **denied** | **denied** |
| read a granted file by path | denied | denied |
| create, overwrite or remove a file outside | denied | denied |
| create a file in the work directory by path | denied | denied |
| create a file in the work directory through the held handle (snapshot capture; run end to end, not by the probe) | allowed | – |
| TCP connect | **denied** | allowed |
| TCP listen | **denied** | allowed |
| know the host's networks and resolver (told by the broker) | – | allowed |
| start a process | denied | denied |
| make memory executable | denied | denied |
| open the parent process for writing | denied | denied |
| read its own token | denied | denied |
| start threads | allowed | allowed |

### Snapshots

The confined VMM opens nothing by path once it has dropped its initial
token, not even in its work directory (see the probe). So in `prepare`,
while it still may, it opens its work directory and keeps the handle
(`os::hold_work_directory`); a capture creates `snapshot\` and its files
(`state.bin`, `ram.bin`, `disk-N.bin`) one name at a time with
`NtCreateFile` relative to that handle, with `FILE_OPEN_REPARSE_POINT`
(`os::open_in_work`). The supervisor removes what a failed capture left
there before the next one, since the VMM cannot.

The supervisor publishes: it creates the staging directory with a
protected access list of one entry, full access for the user who runs
Spark, inherited by everything in it (`D:P(A;OICI;FA;;;<user SID>)`, set
at creation, so the directory is never open to anyone else); it moves the
child's files in and resets each one's access list to the inherited entry
alone (whatever it had in the work directory, including the VM's SID, is
dropped); it refuses a file that is a reparse point, that has more than
one name, or whose size is not the one the child reported; then it renames
the directory into place. A restore is read by the VMM before it confines
itself, with the snapshot directory granted to the VM's SID by the broker
for the life of the VM (`extra_read`) and revoked afterwards. Checked on
Server 2025 with `icacls`: the snapshot directory lists only the user with
`(OI)(CI)(F)`, each file only the user with `(I)(F)`, and no VM SID is
left after the VM ends.

### The supervisor

The supervisor (`--api-sock`) puts its child in a job of its own before
the child runs its first instruction, so a supervisor that dies takes the
broker, the VM and the helper with it. The API socket is a Windows
`AF_UNIX` socket whose file is given, before the socket listens, an access
list of one entry: the user who runs Spark (checked with `icacls`).
Neither the listener nor a connection is inheritable. The control channel
is two anonymous pipes, which the broker hands on to the VMM untouched.

### What was tried and dropped

- **AppContainer.** The process starts only with a registered profile
  (`CreateProcess` fails with error 2 for a derived SID without one), and
  inside one `WHvGetCapability` fails with `0x80070005`: the hypervisor
  platform refuses the container. Its network rules also forbid the
  loopback listeners that published ports are.
- **An AppContainer SID as the restricting SID** (`S-1-15-2-*`):
  `CreateRestrictedToken` refuses it (error 87).
- **Keeping `SeChangeNotifyPrivilege` in the VMM's token**
  (`DISABLE_MAX_PRIVILEGE`): files are denied but sockets are not.

### What is left

- The grants are entries in the access lists of the user's own files. A
  broker killed outright leaves them until the next confined VM starts
  (or `ForceStop` through the supervisor, which removes them at once);
  until then they name a SID that no token holds.
- The supervisor itself and the broker are not confined (as on macOS):
  they parse the configuration and the API, never guest data.
- The VMM is its user: an administrator's VMM starts from an
  administrator's token. The second access check removes what that would
  give (measured: the administrator's own files are denied), but a Low
  integrity level is not applied when a share is writable.
- The helper's token keeps the network whole: what the guest may reach is
  the helper's policy, not the kernel's, as on the other systems.
- Not verified: Windows 10/11, ARM64, a host whose security product
  injects DLLs (the signed-images policy would refuse them).

## Limits

| `limits` key | Where it is enforced |
|---|---|
| `open_files`, `file_size_bytes` | `setrlimit` in the VMM (Unix); also no core dumps |
| `nice` | `setpriority` in the VMM (Unix) |
| `cpu_seconds`, `rss_mib` | sampled every 100 ms: by the supervisor over the VMM's process group (`RESOURCE_LIMIT` fault, group killed), and by the headless role over itself (exit status 137) |
| `rss_mib` on Windows | the job's commit ceiling |
| `rss_mib` on Linux, confined | also `memory.max` of the VM's cgroup (VMM and helper together, no swap); plus `pids.max = 512` |
| `cpu_percent` (Linux) | `cpu.max` of the VM's cgroup: hundredths of one processor, 0 for none. Refused on other hosts. Without a writable cgroup (an ordinary user without delegation) a message says the ceiling is not in force |
| `disk_*`, `network_*` | token buckets in the devices, on every host |

macOS: a finite inherited `RLIMIT_CPU` is refused
(`HVF_UNSUPPORTED_INHERITED_CPU_LIMIT`), because it stalls
Hypervisor.framework; `cpu_seconds` is therefore sampled, not a kernel limit.

## Known gaps

- Linux: the supervisor's filter is an allowlist wide enough for the
  processes it starts. See "The processes of one VM" for why it is not
  jailed and how its one guest-reachable input is bounded.
- Linux: the switch-socket broker has run in the process-level test (a
  listening socket and a second one that must be refused), with and
  without a jail, not against a real switch.
- Linux: the cgroup has run as root only. Below a delegated cgroup, as a
  user, it is written and not run; a user without delegation gets the
  message and no cgroup (seen on x86_64).
- Linux x86_64: the `legacy` profile (the C kernel) has never run there:
  no image. Its in-kernel devices' requests are in the filter by
  reasoning.
- Linux: a kernel without Landlock has not been tried.
- macOS and Windows: the supervisor has no profile or restricted token
  of its own (on macOS a process with a Seatbelt profile cannot take a
  second, narrower one, so its VMM could not). Its guest-reachable input
  is the event channel, bounded as on Linux.
- Snapshots: a confined VMM can write only below its work directory. A
  snapshot destination elsewhere must be staged there by the supervisor and
  published by it; and a restore must add the snapshot directory to the
  profile's read-only list.
- The helper's memory is bounded by its own per-flow and global caps, not
  by a kernel limit, and the headless role's ceilings do not count it.
- Seatbelt's `sandbox_init` is deprecated by Apple and has no public
  replacement for self-confinement.
- macOS: the VMM may read metadata (not contents) of the directories that
  lead to its allowed paths.
- Windows: see "What is left" in the Windows section. The file and
  network confinement that was missing is done with a broker and a
  restricted token.
- Windows: a snapshot cannot be replaced while a file in it is open
  (Windows renames no directory with an open file inside); a VMM holds
  `ram.bin` only while it loads it.

## Test plan for a Linux host

`tests/nested-kvm/run.sh arm64` does all of this on ARM64. On x86_64 it
was done by hand on a host with KVM (the harness's x86_64 mode runs under
an emulated SVM that is too unreliable for the multi-vCPU steps).

1. The unit tests, built for the host (`cargo test --release -p spark
   --no-run`), run as root and as a user: `<binary> sandbox`. Four tests;
   one of them expects a forbidden call to end the process with `SIGSYS`.
2. `spark run --sandbox` as a user, `spark run --sandbox-id <uid>:<gid>`
   as root, and the supervisor with a hardened configuration: with a disk,
   a writable share, the user network with a forward, 1 and 4 vCPUs. For
   each VMM: `NSpid` with two values ending in 1, `Seccomp: 2`,
   `NoNewPrivs: 1`, `CapEff`, `CapPrm`, `CapBnd` all zero, the five
   namespace links different from the shell's, `/proc/<pid>/root` holding
   only the VM's files, two filters on the vCPU threads
   (`Seccomp_filters: 2`).
3. `dmesg | grep type=1326` (or `grep type=SECCOMP
   /var/log/audit/audit.log`) must show only the unit tests' own
   violations after a default build. To find a
   missing call without losing the VM, build with `--features
   seccomp-audit` and read the same log.
4. `kill -9` the relay: the VMM and the helper must be gone.
5. With `sysctl user.max_user_namespaces=0`, as a user: the VM runs, with
   the message, and `--capabilities` says `seccomp+landlock`.
6. Snapshots under the supervisor, confined: pause, create, stop by
   force, load in a new supervisor, resume; several cycles with 1 and 4
   vCPUs, with `tests/nested-kvm/ticker` as the guest program. Its last
   line must be `ticker: ok` (no thread lost state, no clock ran
   backwards) and the kernel's banner must appear once.
7. As root with `security.run_as` and `limits.cpu_percent`: the VMM's
   `Uid`, the relay's `CapEff` (`0x22`), `cpu.max` of the VM's cgroup, and
   no cgroup left after a forced stop.
