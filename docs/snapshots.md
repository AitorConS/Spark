# Snapshots

A paused VM can be captured to a directory and restored from it later, by
the same Spark build on the same host and system. The layout of the
directory and the checks made on it are described at the top of
`crates/vmm/src/snapshot.rs`; this page is the API.

`GET /capabilities` says what this build offers:

| field | meaning |
|---|---|
| `snapshots` | `true` where the hypervisor backend captures and restores a VM |
| `snapshot_format_version` | the directory layout this build writes and reads (1) |
| `snapshot_restore_state` | the state a loaded VM is left in: `Paused` |
| `snapshot_drive_overrides` | `true` where `PUT /snapshot/load` takes `drive_overrides` |

## `PUT /snapshot/create`

```json
{"snapshot_path": "/abs/path/snap"}
```

The VM must be `Paused`. The answer is `202` with an `operation_id`; the
operation (`SnapshotCreate` in `GET /operations`) ends with the snapshot in
place, whole, or with a `SNAPSHOT_FAILED` fault and nothing there. An
existing snapshot at that path is replaced in one step; any other directory
is never replaced. Every drive is copied into the snapshot as `disk-N.bin`
(the root first, then the others in their order), with a clone where the
file system makes them.

## `PUT /snapshot/load`

```json
{
  "snapshot_path": "/abs/path/snap",
  "drive_overrides": [
    {"drive_id": "data", "path_on_host": "/abs/path/volumes/data.img"}
  ]
}
```

No VM may be active. Before the load, the supervisor is given what binds
a VM to this host, as for a start: `PUT /network-interfaces` (the saved
interface, with the same id, MAC and backend), `PUT /security`, and
optionally `limits` and the run options. The machine itself is the
snapshot's.

The answer is `202` with an `operation_id`; the operation (`SnapshotLoad`)
checks every file of the snapshot against its manifest, and ends with the VM
`Paused` (`Resume` runs it) or with a `SNAPSHOT_FAILED` fault.

By default every drive is restored onto a private copy of its
`disk-N.bin`: what the restored guest writes is discarded when the VM ends,
and the snapshot stays intact.

### `drive_overrides`

Optional. Each entry restores one drive of the snapshot onto a file of the
host's instead of a private copy, so that what the guest writes after the
restore stays in that file (a named volume, for instance):

| field | |
|---|---|
| `drive_id` | a drive of the snapshot's configuration; the root drive too |
| `path_on_host` | an absolute path |

- A `drive_id` the snapshot does not have, one named twice, or a relative
  path is refused at once with `400`, and nothing starts.
- The file must hold exactly what the snapshot holds for that drive: the
  same size and the same SHA-256 as its `disk-N.bin`. The VMM checks it on
  the file it has opened (and locked) for the guest, never by opening the
  path again, before any vCPU runs. If it differs the load fails with the
  fault `SNAPSHOT_FAILED` and the message `drive "data" changed since the
  snapshot`, in `GET /` (`last_error`) and in the `SnapshotLoad` operation;
  the VM ends `Failed`, and the load can be tried again.
- The drive is used in place, with no copy, read-write unless the snapshot's
  configuration has it `is_read_only`.
- The file is made reachable to the confined VMM as any drive is (the
  Seatbelt profile on macOS, the jail and Landlock on Linux, an access grant
  for the VM's identity on Windows), and only for that VM.
- The check reads the whole file: a load with large overrides takes longer
  to report `Paused`.
