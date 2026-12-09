# Spark on Windows

Spark runs on Windows 10 (1809 or later) and Windows 11, x86_64, directly on
the Windows Hypervisor Platform (WHP). It is one user process per VM. There
is no Hyper-V virtual machine, no WSL2 distribution, no Docker Desktop and no
service in between, and it needs no administrator rights to run.

> **Status.** The backend has run on Windows Server 2025 (build 26100,
> x86_64, nested virtualization on EC2): the kernel's tests, 4 and 8
> vCPUs, disks, the confined VMM (`--sandbox` and the supervisor's
> hardened configurations), snapshots, and `jerboad.exe` starting VMs
> through the supervisor (`build`, `run` with published ports, volumes,
> `logs`, `stop`). Not yet run: Windows 10/11 client editions, AMD hosts,
> and the steps of the test plan below that no run has covered (13, 15,
> 16, 17). A `unix-stream` network (a Jerboa switch) goes through a relay
> process (below); it type-checks and its tests pass on macOS, and has not
> run on Windows yet.

## What the host needs

- A CPU with virtualization extensions (Intel VT-x with EPT, or AMD-V with
  NPT) enabled in the firmware.
- The optional feature **Windows Hypervisor Platform**. Enabling it is the
  only step that needs an administrator, once, followed by a reboot:

  ```powershell
  Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All
  ```

  or *Turn Windows features on or off* → *Windows Hypervisor Platform*.
  The *Hyper-V* feature itself (its management tools and virtual machine
  service) is not needed. Windows Home has the feature too.
- Inside another hypervisor (a cloud instance, a CI runner), nested
  virtualization must be exposed to the Windows guest.

Spark links `WinHvPlatform.dll` and `WinHvEmulation.dll`, both part of the
feature. Without it the process fails to start with a missing-DLL error;
with the feature installed but the hypervisor not running, `spark run` fails
with `WHvGetCapability (the Windows Hypervisor Platform feature is not
enabled)`.

## How the backend works

| Piece | Mechanism |
|---|---|
| Partition | `WHvCreatePartition`, `WHvSetupPartition` |
| Guest memory | `VirtualAlloc`, mapped with `WHvMapGpaRange` |
| Local APIC, APIC timer, `hlt`, INIT/SIPI | emulated by the hypervisor (`XApic` mode) |
| Device interrupts | MSI only, `WHvRequestInterrupt` |
| MMIO, string port I/O | `WinHvEmulation.dll`, two passes per read (see `whp.rs`) |
| `in` / `out` | decoded from the exit, no emulator |
| CPUID `0x4000_0000`, `0x4000_0010` | CPUID exit list; frequencies from `WHvGetCapability` |
| Unknown MSRs | read zero, writes ignored |
| Disk | `ReadFile`/`WriteFile` at offsets; `FlushFileBuffers` for every guest flush |
| Discard | sparse file, `FSCTL_SET_ZERO_DATA` |
| Entropy | `BCryptGenRandom` (system-preferred generator) |

Differences from the other hosts that a guest or an operator can see:

- Only the contract's `v1` profile is offered. There is no IOAPIC, so a
  wired interrupt has nowhere to go: `set_line` logs once and does nothing.
  The serial port works for output; its receive interrupt does not exist.
- The APIC is xAPIC (`0xfee0_0000`). x2APIC is not available to the guest.
- Hypervisor CPUID leaf `0x4000_0000` reports the maximum leaf
  `0x4000_0010` and an empty vendor string.
- Secondary vCPUs must be run without `set_entry`: they wait inside the
  hypervisor for INIT/SIPI from the guest.
- A writable disk image is opened with no sharing: no other process can
  open it, even for reading, while the VM runs.
- There is no writeback pacing (`start_writeback` is a no-op); Windows'
  lazy writer does that job.

## A Jerboa switch (`unix-stream`)

The switch listens on a Windows `AF_UNIX` socket, one per VM. A confined
VMM can open no socket, so it is not the switch's client: the broker
starts `spark netrelay --socket PATH` beside it, in the VM's job, with the
broker's own token, and the VMM gets the relay's standard input and output
as it gets the user-mode network's pipes. The relay connects to the
socket, copies whole frames both ways (it checks their lengths and reads
nothing else) and reconnects once a second when the switch goes away. An
unconfined VMM starts the relay itself. Unlike on macOS and Linux, the
relay does not check who owns the socket file or the process behind it.

## Snapshots

`PUT /snapshot/create` and `/snapshot/load` work as on KVM x86_64
(`snapshots: true` in `/capabilities`; the API is in
[snapshots.md](snapshots.md)). The design is in
`crates/hv/src/whp_snapshot.rs`; in short:

| Saved per vCPU | How |
|---|---|
| general, segment, table, control and debug registers, `XCR0`, EFER, APIC base, PAT, `sysenter`/`syscall` MSRs, `KERNEL_GS_BASE`, `TSC_AUX` | `WHvGetVirtualProcessorRegisters`, one call |
| `SPEC_CTRL`, `MTRR_DEF_TYPE`, `XSS` | each alone, kept where the host has it |
| x87/SSE/AVX state | `WHvGetVirtualProcessorXsaveState` (10688 bytes on a Sapphire Rapids host) |
| local APIC (with its timer) | `WHvGetVirtualProcessorInterruptControllerState2` (4096 bytes), and `TSC_DEADLINE` |
| time-stamp counter | `WHvX64RegisterTsc` |
| pending interruption, interrupt shadow, pending event, activity state (halted, waiting for SIPI) | the `WHvRegister*` event registers, written last |
| an instruction under emulation and exits not yet reported | the exit context, the pending read, the queued exits |

The clock: a pause suspends the partition's time
(`WHvSuspendPartitionTime`), so every vCPU's counter stands still and the
paused time never shows in the guest; resuming resumes it. A capture
therefore reads the same counter on every vCPU. A restore suspends the
new partition's time before any vCPU exists, writes each counter back and
leaves the time suspended until `Resume`: the guest continues from the
saved instant on all vCPUs at once and its clock never runs backwards
(measured: the counter read back after a restore equals the saved value
and does not move while the VM stays paused). The VM state is only a
header, the vCPU count and the counter frequency, which must match.

The calls above are looked up at run time: a Windows without them runs VMs
but fails a capture with a message naming them. A snapshot is restored
only on the machine (`MachineGuid`) and system build (`CurrentBuild.UBR`)
that took it, by the same `spark.exe`. Guest memory is read back from
`ram.bin` into ordinary memory (only the ranges the sparse file has
allocated), not mapped from the file. How the confined VMM writes its
capture is in `docs/security.md`, "Windows", "Snapshots".

## Building

On Windows, with the MSVC toolchain:

```powershell
rustup target add x86_64-pc-windows-msvc
cargo build --release -p spark
```

From another host, only the type-check is possible without the Windows SDK
libraries: `cargo check -p spark --target x86_64-pc-windows-msvc`.

## Test plan for a real Windows host

Run every step on Windows 11 and on Windows 10 22H2, on one Intel and one
AMD machine if possible. Record the Windows build number with each result.

1. **Unit tests.** `cargo test --workspace`.
   Expected: the `spark-core` suite passes exactly as on macOS and Linux.
2. **Feature missing.** On a machine without the feature, run
   `spark --capabilities` and `spark run --kernel <any ELF>`.
   Expected: a clear error naming the Windows Hypervisor Platform, exit
   status 2, no crash dialog.
3. **Capabilities.** `spark --capabilities`.
   Expected: `"backend":"whp"`, `"arch":"x86_64"`.
4. **First instructions.** Boot a minimal PVH payload that writes a string
   to port `0x3f8` and then a byte to port `0x501`.
   Expected: the string on stdout and the exit status the contract defines.
   This covers partition setup, memory mapping, the PVH entry state and the
   plain port I/O path.
5. **CPUID.** From the payload, read leaves `1`, `0x4000_0000` and
   `0x4000_0010`.
   Expected: `ecx` bit 31 set; `eax = 0x4000_0010`; TSC kHz within 0.1 % of
   the host's nominal frequency and a non-zero APIC bus frequency. Calibrate
   the APIC timer against the TSC in the guest and compare with `ebx`.
6. **MMIO through the emulator.** Read and write the PCI ECAM and a virtio
   BAR with 1, 2, 4 and 8-byte `mov`, with `movzx`, with a read-modify-write
   (`or dword [bar], 1`) and with `rep movsb` from RAM to a BAR.
   Expected: every device sees each access exactly once and in order;
   registers after each instruction match a reference run under KVM. This is
   the step that validates the two-pass emulation, in particular that an
   abandoned first pass changes no register.
7. **String port I/O.** `rep outsb` of a buffer to `0x3f8`; `insb` from a
   port.
   Expected: the buffer on stdout, once.
8. **MSI.** Boot the kernel with a virtio-blk disk and virtio-rng.
   Expected: MSI-X interrupts arrive on the right vector and vCPU, including
   with 4 vCPUs and interrupts bound to a vCPU other than 0.
9. **Timer and idle.** Leave a guest idle for a minute.
   Expected: host CPU use of the process near zero (the hypervisor handles
   `hlt`), and the guest's timer keeps firing. If the process shows a
   steady 1 kHz of `X64Halt` exits instead, the hypervisor is not handling
   `hlt` on that build and the fallback in `run` is what is keeping it
   alive: report it.
10. **SMP.** Boot with 2, 4 and 8 vCPUs.
    Expected: every secondary starts through INIT/SIPI and none runs before
    it. If a secondary dies with "the guest jumped to unmapped memory" near
    `0xffff_fff0`, it ran from the reset vector: the startup-suspended
    state did not apply on that build.
11. **Stop and kick.** Stop a busy 4-vCPU VM from the host a hundred times.
    Expected: every vCPU thread leaves `run` at once and the process exits
    cleanly each time.
12. **Triple fault and unknown MSRs.** Load an empty IDT and fault; read
    and write an unimplemented MSR.
    Expected: exit status 3 (reset) for the first; the second reads zero
    and the guest continues.
13. **Disk durability.** Run the block conformance and power-loss tests
    used on the other hosts against NTFS and ReFS, with the image on an SSD
    and on a USB drive.
    Expected: no acknowledged flush is lost when the machine is powered off
    (not merely when the process is killed).
14. **Exclusive open.** Start two VMs on the same writable image.
    Expected: the second fails with "is in use by another process".
15. **Discard.** `fstrim`-equivalent from the guest, then compare the
    image's size on disk (`Get-Item`/`fsutil sparse queryrange`).
    Expected: allocated size drops on NTFS; on exFAT discard is not offered
    to the guest.
16. **Performance baseline.** Boot time to `READY`, sequential and 4K
    random I/O, and an HTTP benchmark, against the same guest under KVM on
    comparable hardware. MMIO reads cost two emulator passes here; if a
    device read turns out to be hot, that is where to look first.
17. **Coexistence.** Repeat steps 4 and 8 with WSL2 and Docker Desktop
    running, and with Hyper-V VMs running.
    Expected: no interference; they are separate partitions.
18. **Snapshots.** Under the supervisor, with the ticker
    (`tests/nested-kvm/ticker` built for `x86_64-unknown-linux-musl`) as
    the guest program: pause, create, `ForceStop`, load in a new
    supervisor, resume; five cycles with 1 and 4 vCPUs, confined (the
    default) and in development mode, and with a drive.
    Expected: `ticker: ok`, the kernel banner once, no "clock went
    backwards". Done on Server 2025 (build 26100.33822, Xeon 8488C, nested
    on EC2): all pass; a capture takes about 0.3 s and a load about 0.5 s
    for 256 MiB.
