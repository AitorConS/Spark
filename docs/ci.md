# Continuous integration

Spark's CI follows Firecracker's: every change passes style and
supply-chain checks, unit tests on every platform, and then runs on real
hardware virtualization with guests that do real work. Firecracker runs
its pytest suites on bare-metal instances through Buildkite. Spark runs
on GitHub Actions: Linux runners there have `/dev/kvm`, and HVF, WHP and
ARM64 KVM go to machines of our own.

## Workflows

| Workflow | When | What |
|---|---|---|
| `ci.yml` | every pull request, every push to `main` | everything below, except the nightly runs |
| `nightly.yml` | every night, or by hand | fuzzing for 15 minutes per target, AddressSanitizer, 50 snapshot cycles, the suite with the filters only logging, KVM on ARM64 if the runner has it |
| `hardware.yml` | by hand | macOS HVF, Windows WHP, Linux ARM64 KVM, on self-hosted machines |
| `build.yml` | called by `ci.yml` and `release.yml` | the release binaries for five platforms |
| `release.yml` | a `vX.Y.Z` tag | the binaries, `SHA256SUMS` and GitHub build provenance |

## What each check stands for

| Firecracker | Spark | Where |
|---|---|---|
| `cargo fmt`, clippy, gitlint | rustfmt for every crate; clippy `-D warnings` on all targets on Linux, macOS and Windows, x86_64 and ARM64; `type(scope): summary` subjects; shellcheck; actionlint | `ci.yml` style, unit, commits |
| `cargo deny`, `cargo audit`, dirty `Cargo.lock` | `cargo deny` (licences, advisories, duplicate versions, sources) on the workspace and the fuzzer; every lock file up to date | `ci.yml` supply-chain |
| unit tests with coverage | unit tests on five platforms, the stress runs of the fuzz harnesses, `cargo doc -D warnings`, line coverage | `ci.yml` unit, coverage |
| functional integration tests (boot, API, snapshots, devices) | the Jerboa kernel's whole conformance suite, booted by Spark under KVM; the API, pause, resume, snapshot and restore cycles of a guest that checks its own registers and clocks, and of a `v1` guest with its control channel, a forwarded user network and a volume (`crates/vmm/tests/snapshot_cycles.rs`, also run by hand on macOS) | `ci.yml` kvm-conformance, kvm-functional |
| security tests (jailer, seccomp) | as root and as a user: the VMM's namespaces, seccomp filters per thread, capabilities, read-only root with nothing of the host's, cgroup limits, the network helper's confinement, a host without user namespaces, SIGKILL taking the whole tree; the sandbox unit tests as root and as a user | `ci.yml` kvm-functional (`tests/nested-kvm/host.sh`) |
| A/B performance tests | boot time and peak memory of the base and of the change, interleaved, with a permutation test | `ci.yml` performance (reported), `tests/perf/ab.py --strict` on a quiet machine |
| fuzzing | every cargo-fuzz target for 45 s per change and 15 min per night, from the harnesses' seeds and the corpus of earlier runs | `ci.yml` fuzz, `nightly.yml` fuzz |
| sanitizers | AddressSanitizer on the device model and the user network | `nightly.yml` |
| several host kernels and CPUs | x86_64 KVM on GitHub; ARM64 KVM, HVF and WHP on self-hosted machines | `hardware.yml` |

## The guests

The functional jobs boot the Jerboa kernel
([AitorConS/jerboa-kernel](https://github.com/AitorConS/jerboa-kernel)) at
the commit `tests/kernel.rev` pins, built with its own `cargo xtask build`
by `.github/actions/kernel-fixtures`. The conformance suite is the
kernel's `cargo xtask test --vmm spark`. Moving the pin is a pull request
to Spark, and these jobs test it.

`tests/nested-kvm/host.sh` runs the checks of `tests/nested-kvm/guest/test.sh`
on the machine it is started on, and fails when a required fixture is
missing instead of skipping its section. `tests/nested-kvm/run.sh` runs the
same checks on a Mac, in a Linux host it starts for the purpose.

## Not covered on every change

- HVF, WHP and ARM64 KVM need `hardware.yml`, and a self-hosted runner
  with the labels it names, registered to this repository.
- The C kernel's sections of `test.sh` (an AdGuard Home image) run only
  where `CKERNEL` and `CDISK` are given.
- Performance on shared runners is reported, not enforced.
