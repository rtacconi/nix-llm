# MicroVM sandbox backend (optional, default off)

**Status:** design. Nothing here is implemented yet.
**Scope:** milestone M10 in [design.md §18](../design.md#18-roadmap-experiments-and-open-decisions),
minus forensic replay. This document supersedes the "Interface" section of
[microvm.md](../microvm.md) once it is accepted.

Today a profile with `backend = "microvm"` is parsed, carried through
`narrow()`, and rejected at admission with `unsupported_feature`
(`crates/nsbx-supervisor/src/linux.rs`, `start_job`). The orchestrator
hard-codes `microvm: false` in `/v1/health` and in the environment endpoint.
This design turns that stub into a working backend that an operator must
switch on, and defines how to show that it works.

---

## 1. Goals and non-goals

### Goals

| ID | Goal |
|----|------|
| V1 | **Default off.** With no microVM option set, the binary, the module and the API behave as they do today: `backend = "microvm"` is rejected with `unsupported_feature`, `features.microvm` is `false`, and nothing VM-related is built or started. |
| V2 | **One VM per job.** Each job runs in its own Firecracker microVM with its own guest kernel, a read-only erofs root built by Nix, vsock for control and output, and no network device. |
| V3 | **The VMM is jailed** with the namespace machinery that already exists: user, mount, PID, net, IPC and UTS namespaces, the job cgroup, the slot UID, no capabilities, `NO_NEW_PRIVS`, Landlock, and seccomp on every thread. |
| V4 | **Same contract above the backend.** Orchestrator, HTTP API, `narrow()`, the `nsbx/1` frames, the warden, the status record, termination reasons and artefact rules are the same for both backends. A client sees only `backend` in the result. |
| V5 | **Co-built policy covers the VM.** Kernel, root image, VMM binary and command line are pinned in `policy.json` by store path and hash. The supervisor refuses a microVM job whose files do not match. |
| V6 | **Fail closed.** If microVM is enabled and any prerequisite is missing, the supervisor does not start. A microVM profile never falls back to the namespace backend, and a namespace profile never runs in a VM. |
| V7 | **Complete teardown.** Every exit path, including a killed supervisor, removes the VMM process, its cgroup, its socket directory and the slot. |
| V8 | **Verified.** The namespace probe suite runs inside the guest through the same API. VMM confinement is checked from the host. Lifecycle, limits and crash tests pass in a NixOS VM test with nested KVM, and B1, B4 and B10 are measured on both backends. |

### Non-goals

- Forensic replay (`nsbx replay`, design §15.4). It depends on this backend but
  is a separate piece of work.
- The pre-warmed pool, VM snapshots and memory ballooning for microVM jobs.
  Every microVM job boots cold.
- Networking. `egress-proxy` stays `unsupported_feature` on both backends. No
  virtio-net device is ever attached.
- Inline input (`files`, `stdin_b64`). The namespace backend rejects it today
  with `input_unsupported`. The microVM backend keeps that behaviour. §3.9
  shows where input would go later.
- A writable block device, virtio-fs, 9p, or any shared host directory.
- aarch64. The design is written for x86_64. See open question Q5.
- Running the Firecracker `jailer`. It needs root, and the supervisor has no
  host capabilities. The existing namespace jail does its job instead (§3.3).
- Changing how the namespace backend behaves.

---

## 2. Interfaces

There are no cross-repository contracts. Everything below lives in this
repository. The external pins are the `nixpkgs` input in `flake.lock`, which
supplies `firecracker`, the guest kernel sources and `erofs-utils`.

### 2.1 Admin profile (TOML)

`backend = "microvm"` profiles gain one required table. The table is an error
on a namespace profile.

```toml
backend = "microvm"

[vm]
vcpus = 1                       # 1..=vcpus_max of the host config; integer
boot_timeout_ms = 10_000        # VMM exec -> guest "setup done" record
vmm_overhead_bytes = 67_108_864 # host memory for the VMM on top of guest RAM
```

Validation (`Profile::validate`):

- `vm` is present exactly when `backend = "microvm"`.
- `limits.memory_bytes` and `defaults.memory_bytes` are multiples of 1 MiB.
  Firecracker takes memory in MiB.
- `limits.memory_bytes >= storage.storage_floor()`, the rule namespace profiles
  already follow. Guest tmpfs pages come out of guest RAM.
- `vcpus >= 1`, and `boot_timeout_ms <= limits.wall_ms`.
- `network.mode = "none"`. A microVM profile that says `egress-proxy` is
  invalid, not merely unsupported.
- `is_narrower_or_equal` already requires an equal `backend`. It also
  requires `vm` to be equal, because the request has no VM fields.

The request (`JobRequest`) is unchanged. `vcpus` and the overhead come only
from the profile, so a request cannot widen them.

### 2.2 `narrow()`

`narrow()` keeps its signature. For a microVM profile, the effective
`memory_bytes` is rounded **down** to a whole MiB after the usual min. If the
result is below `storage_floor()`, the request is denied with
`{category: policy, code: "memory_below_floor", field: "limits.memory_bytes",
requested, allowed: "<floor>"}`. The Kani proof for numeric limits must still
hold: rounding down cannot widen.

### 2.3 Co-built policy (`policy.json`) and Nix

`mkRuntime { name; packages; profile; }` reads `backend` from the profile. For
`microvm` it additionally builds:

| Output | Contents |
|--------|----------|
| `guest-image` | erofs image. `/nix/store/...` holds the runtime closure plus a static `nsbx-stage2`. `/init` is a symlink to stage 2. `/etc` is the generated skeleton. Built with `mkfs.erofs` using fixed timestamps and UUID so it is reproducible. |
| `guest-kernel` | Uncompressed `vmlinux` from a pinned `linuxPackages_6_12` source with a minimal config (§2.4). Shared by all microVM runtimes. |
| `vmm-seccomp` | The outer BPF filter for the jailed VMM, compiled by `nsbx-policy` from `policy/seccomp/vmm.toml`. |

`policy.json` gains a `vm` object. It is present exactly for microVM profiles:

```json
"vm": {
  "vmm": "/nix/store/...-firecracker-X.Y.Z/bin/firecracker",
  "vmm_version": "X.Y.Z",
  "kernel": "/nix/store/...-nsbx-guest-kernel/vmlinux",
  "kernel_sha256": "...",
  "image": "/nix/store/...-python-compute-guest.erofs",
  "image_sha256": "...",
  "cmdline": "console=none 8250.nr_uarts=0 reboot=k panic=-1 ro root=/dev/vda rootfstype=erofs init=/init nsbx.spec=/dev/vdb",
  "vmm_seccomp_sha256": "...",
  "vsock_ports": { "status": 1024, "stdout": 1025, "stderr": 1026 }
}
```

`tie_runtime` checks the `vm` object the way it already checks the runtime
path. Each path must be a store path. Each hash is recomputed, at supervisor
start and again when the job is claimed. `cmdline` must equal the string
compiled into the supervisor for this `policy.json` schema version.

Flake outputs:

- `packages.x86_64-linux.nsbx-guest-kernel`
- `packages.x86_64-linux.<runtime>-guest` for each microVM runtime
- `checks.x86_64-linux.microvm`, the NixOS VM test in §4. It needs
  `requiredSystemFeatures = [ "kvm" "nixos-test" "nested-kvm" ]` (§5, CI
  runner change). A builder without it fails the check (design §14.1).

The default runtimes `python-compute` and `cli-text` remain namespace
profiles. A new `python-compute-vm` profile and runtime are added for tests
and as an example. `nix build .#nsbx` does not build any guest artefact.

### 2.4 Guest kernel config (contract with stage 2)

Built in, with no loadable modules: `VIRTIO_MMIO`, `VIRTIO_BLK`,
`VIRTIO_VSOCKETS`, `EROFS_FS`, `TMPFS`, `CGROUPS` (v2, with the `memory`,
`pids` and `cpu` controllers), `SECURITY_LANDLOCK` with `lsm=landlock`,
`SECCOMP_FILTER`, `PID_NS` and `USER_NS=n`.

Off: `NET` apart from vsock, `MODULES`, `KVM`, `BPF_SYSCALL`, `IO_URING`,
`USERFAULTFD`, `PERF_EVENTS`, `KEXEC`, `DEVMEM`, `SERIAL_8250_CONSOLE` and
`VIRTIO_NET`.

Stage 2 in guest mode checks the Landlock ABI (≥ 3) and the cgroup v2
controllers at boot, and stops on a mismatch (§3.5).

### 2.5 Supervisor CLI

```text
nsbx-supervisor ... [--microvm --vm-dir DIR --vcpus-max N]
```

- `--microvm` absent (the default): microVM is off (V1). `--vm-dir` and
  `--vcpus-max` without `--microvm` are an error.
- `--vm-dir`: a directory owned by the supervisor, mode 0700, used for per-job
  socket and spec directories. Startup removes any `vm-<id>/` left in it.
- `--check --microvm` runs the host checks in §3.2 and exits.

### 2.6 `nsbx/1` protocol

No new frame types. Two schema changes:

- `HelloAck.features` is now filled in: `{"namespace": true, "microvm":
  <enabled>, "egress_proxy": false}`.
- `ResultV1` gains `backend: "namespace" | "microvm"`. Because of
  `deny_unknown_fields`, the orchestrator and the supervisor must ship
  together. They already ship from one flake. The protocol version stays
  `nsbx/1`, and the orchestrator decoder treats a missing `backend` as
  `"namespace"`.

New `stage` values on `setup_failed`: `vm_config`, `vmm_jail`, `vmm_exec`,
`boot`, `vsock`, and `guest:<stage>` (a stage 2 stage reported from inside the
guest).

### 2.7 HTTP API

- `GET /v1/health`: `features.microvm` comes from the supervisor's
  `HelloAck`, no longer a constant. When disconnected, it is `false`.
- `GET /v1/profiles/{name}/environment`: `implemented.microvm` is true only
  when the profile is a microVM profile **and** the supervisor reported
  `microvm: true`. A microVM profile also gets a `vm` section (`vcpus`, guest
  kernel version) and the note "Runs in a dedicated VM with its own kernel;
  /proc and /sys describe the guest."
- `JobView.result.backend` passes through from `ResultV1`.
- `GET /v1/profiles` still lists microVM profiles when microVM is off, so
  agents can see that they exist. The environment endpoint says they are not
  implemented, and submitting to one returns `422 unsupported_feature`.

### 2.8 NixOS module

```nix
services.nsbx.microvm = {
  enable = lib.mkEnableOption "the microVM backend";   # default false
  vmDir = lib.mkOption { type = lib.types.path; default = "/run/nsbx/vm"; };
  vcpusMax = lib.mkOption { type = lib.types.ints.positive; default = 2; };
};
```

When enabled, the module:

- asserts that `virtualisation.kvm` or the `kvm-intel`/`kvm-amd` module is
  available on x86_64;
- keeps `/dev/kvm` at the systemd default (0666, group `kvm`) and asserts that
  no other rule changes it (Q2, resolved);
- passes `--microvm --vm-dir … --vcpus-max …` to the supervisor unit;
- adds `vmDir` to the unit's `RuntimeDirectory=` so systemd removes it on stop.

When it is disabled, the module output is byte-identical to today.

### 2.9 Guest channel (contract between guest stage 2 and the warden)

Firecracker forwards a guest connection to vsock port `P` on CID 2 to a Unix
socket at `<uds_path>_P` on the host. Before the VMM starts, the supervisor
binds and listens on three sockets in the job's directory:

| Port | Direction | Content | Host reader |
|------|-----------|---------|-------------|
| 1024 `status` | guest → host, plus one control byte host → guest | The existing fixed-size status record and artefact frames (`nsbx-proto::status`) | Warden |
| 1025 `stdout` | guest → host | Raw workload stdout | Warden |
| 1026 `stderr` | guest → host | Raw workload stderr | Warden |

The supervisor accepts **exactly one** connection per port, passes each
accepted fd to the warden over its `SOCK_SEQPACKET` socketpair (the same path
that pipes take today), then closes the listeners. Any further connection
attempt is refused because nobody is listening. The supervisor never reads
these fds. TB4 is unchanged: only the warden parses bytes that came from the
sandbox.

The host-to-guest control byte on the `status` connection is written by the
supervisor through a dup it keeps for writing only. It is never read. Its
values are `0x01` (TERM: forward SIGTERM to the workload's process group) and
nothing else.

---

## 3. Behaviour

### 3.1 Off (default)

With no `--microvm`, `start_job` keeps its current branch. A profile whose
backend is not `Namespace` is rejected with
`Rejected{category: policy, code: "unsupported_feature", field: "backend",
requested: "microvm"}`, and nothing is allocated (F1). The `HelloAck` says
`microvm: false`. No guest artefact is built unless a microVM runtime is
named explicitly.

### 3.2 Startup with microVM on

These run in order. Any failure stops the supervisor with a message naming
the check (V6, F18):

1. `--vm-dir` exists, is owned by the supervisor's UID, has mode 0700, and is
   not a symlink. Leftover `vm-*` entries are removed.
2. Open `/dev/kvm` read/write. `KVM_GET_API_VERSION` returns 12.
3. In a throwaway user namespace mapped like a job (one slot, quarantined
   afterwards), open `/dev/kvm` and run `KVM_CREATE_VM`. This is E7 run as a
   startup probe, and it decides experiment E14.
4. For each microVM profile, `tie_runtime` checks `policy.json.vm`: store
   paths exist, `kernel_sha256` and `image_sha256` match, the VMM binary is
   executable, and the BPF hash matches.
5. `vm.vcpus <= --vcpus-max` for every microVM profile.

Namespace profiles do not depend on these checks. Still, one failed microVM
check refuses the whole start, not just the microVM profiles: the operator
asked for microVM explicitly (Q7, resolved).

### 3.3 Job setup (microVM)

Lifecycle states are the same as the namespace backend's (design §3), with
these steps behind them. Each step has one undo action, run in reverse order
(design §16).

| # | Step | Undo | Failure → reason |
|---|------|------|------------------|
| 1 | Narrow, check backend and network as today, and `tie_runtime` including `vm` | — | F1 `Rejected` |
| 2 | Allocate a slot. Create `jobs/job-<id>` with `memory.max = guest_mem + vmm_overhead_bytes`, `memory.swap.max = 0`, `memory.oom.group = 1`, `pids.max = 64`, `cpu.max` from the profile | rmdir | `setup_failed{cgroup}` |
| 3 | Create `vm-dir/vm-<id>/` (0700): write `spec` (the sealed job spec, size-capped, the same bytes stage 2 reads today), and `fc.json` (Firecracker config, §3.4). Bind and listen on `v.sock_1024`, `_1025` and `_1026` | rm -r | `setup_failed{vm_config}` |
| 4 | `clone3` into the cgroup with new user, PID, mount, net, IPC, UTS and cgroup namespaces, then `execveat` stage 2 in **VMM-jail mode**. idmap maps the slot | `cgroup.kill`, reap | `setup_failed{vmm_jail}` / `{map}` |
| 5 | Stage 2 (jail mode) builds the root: tmpfs `/`, ro binds of the Firecracker closure, the kernel, the image, `spec` and `fc.json`; an rw bind of `vm-<id>/` at `/vm`; `/dev/kvm` and `/dev/null` binds only; no `/proc` beyond `subset=pid`; no `/sys`. It pivots, drops to the slot's workload UID, clears all capabilities, sets `NO_NEW_PRIVS`, and applies Landlock (read and exec on the closure, read on the inputs, read/write on `/dev/kvm`, create and connect in `/vm`) and the `vmm` seccomp filter | as 4 | `setup_failed{vmm_jail}` |
| 6 | Exec `firecracker --no-api --config-file /fc.json --id <id> --level Error`. stdout and stderr go to `/dev/null`. Firecracker's own per-thread seccomp filters stay on (`--no-seccomp` is never passed) | as 4 | `setup_failed{vmm_exec}` |
| 7 | Accept one connection on each vsock listener, bounded by `boot_timeout_ms` from step 6. Pass the fds to a new warden | as 4 | `setup_failed{vsock}` or `{boot}` |
| 8 | Warden reads the guest's setup record (§3.5). On success → `Started` | as 4 | `setup_failed{guest:<stage>}` |

The jailed VMM is the "init" for host-side authority: the supervisor holds
its pidfd and the cgroup dirfd. As in the namespace backend, wall, CPU budget
and output caps are enforced on the host.

### 3.4 Firecracker config

Generated from the effective config and nothing else:

```json
{
  "boot-source": { "kernel_image_path": "/vmlinux", "boot_args": "<policy.json vm.cmdline>" },
  "drives": [
    { "drive_id": "root", "path_on_host": "/image.erofs", "is_root_device": true,  "is_read_only": true },
    { "drive_id": "spec", "path_on_host": "/spec",        "is_root_device": false, "is_read_only": true }
  ],
  "machine-config": { "vcpu_count": <vm.vcpus>, "mem_size_mib": <effective memory / 1 MiB>, "smt": false },
  "vsock": { "guest_cid": 3, "uds_path": "/vm/v.sock" }
}
```

It has no `network-interfaces`, `balloon`, `mmds-config`, `entropy`, `logger`
or `metrics` section. Firecracker's block device does not use io_uring unless
`io_engine = "Async"` is set, and it is never set. The supervisor serialises
this config with a fixed struct; it never takes strings from the request.

### 3.5 Inside the guest

`nsbx-stage2` runs as PID 1 in **guest mode**. Its typestate is the same, but
the entry state differs: there is no user namespace, and stage 2 is real root
in the guest.

1. Mount `/proc` (`subset=pid`), a cgroup2 mount at a private path, and
   tmpfs on `/workspace`, `/tmp` and `/dev/shm` with the profile's sizes.
   Check Landlock ABI ≥ 3 and the controllers. A failure → setup record
   `guest:features`.
2. Read `/dev/vdb` up to the spec size cap and parse it with the existing
   spec decoder. A bad spec → `guest:spec`.
3. Connect vsock ports 1024, 1025 and 1026 on CID 2. Failure → stage 2 exits,
   the kernel panics and reboots, and Firecracker exits. The host sees no
   setup record and reports `setup_failed{vsock}`.
4. Create a workload cgroup with `memory.max = guest_mem − headroom_bytes`,
   `oom.group = 1` and `pids.max` from the effective limits.
5. Write the setup-done status record. This is the moment the host emits
   `Started`.
6. Fork the workload with the existing privilege drop: setsid, uid/gid 1000,
   no capabilities, securebits locked, `NO_NEW_PRIVS`, Landlock, and the
   profile's seccomp filter. stdout and stderr are the vsock fds.
7. As init, reap, and forward TERM when control byte `0x01` arrives.
8. After the workload exits: `kill(-1, SIGKILL)`, reap until `ECHILD`, collect
   artefacts with the existing `collect.rs` (`openat2`, `RESOLVE_BENEATH |
   NO_SYMLINKS | NO_MAGICLINKS`, byte-capped), and write the exit record plus
   artefact frames.
9. `sync`, then `reboot(LINUX_REBOOT_CMD_RESTART)`. With `reboot=k`,
   Firecracker exits on the guest reset.

Defence in depth: the workload is confined by seccomp and Landlock inside the
guest **and** by the VM boundary. A guest kernel bug gives the attacker the
guest, not the host.

### 3.6 Run, limits and termination

| Event | Detection | Action | Reason |
|-------|-----------|--------|--------|
| Workload exits | Exit record from the guest | Normal teardown | `exited` / `signaled` |
| Guest OOM | Exit record carries guest `memory.events oom_kill > 0` | Normal teardown | `oom` |
| Host-side OOM of the VMM cgroup | Host `memory.events oom_kill > 0` and the VMM is gone | Teardown and a security event. This means guest RAM plus overhead was misconfigured, or the VMM misbehaved | `sandbox_died{stage: vmm_oom}` |
| Wall deadline | Host monotonic timer | Epoch bump, TERM byte, grace, `cgroup.kill` | `wall_timeout` |
| CPU budget | Host polls `cpu.stat` of the VMM cgroup, which includes VMM overhead (conservative) | `cgroup.kill` | `cpu_budget` |
| Output cap | Warden byte caps | Warden stops reading and the supervisor kills the VM | `output_limit` |
| Seccomp kill in the guest | Exit record signal `SIGSYS` | Normal teardown | `seccomp_kill` |
| Cancel | `Cancel` frame | Epoch bump, TERM byte, wait `min(grace, profile)`, `cgroup.kill` | `cancelled{stage}` |
| Guest init dies, guest panics, or the VMM exits with no exit record | VMM pidfd readable and the warden saw EOF without a record | Teardown and a security event | `sandbox_died` |
| VMM killed by its own seccomp | VMM exit signal `SIGSYS` | Teardown and a security event | `sandbox_died{stage: vmm_seccomp}` |
| Warden crash or malformed frame | As today (F12) | Kill the VM | `sandbox_died` |
| Orchestrator disconnects | As today (F14) | Kill the VM | `cancelled` |

When credits run out, the warden stops reading. The vsock buffer fills, the
guest blocks in `write`, and deadlines keep running. This is the same as the
pipe behaviour.

### 3.7 Teardown

1. `cgroup.kill` on `jobs/job-<id>`. This kills the jail's stage 2 and the
   VMM, and with them the whole guest.
2. Reap the jail's init through its pidfd.
3. Wait for `populated 0`, bounded by `cleanup_timeout`.
4. Read the host accounting: `memory.peak`, `cpu.stat`, `memory.events`.
   `memory_peak_bytes` in the result is the **guest** peak from the exit
   record when there is one, and the host cgroup peak otherwise. A flag in the
   result says which one it is.
5. `rm -r vm-dir/vm-<id>`. This step opens no file in that directory with
   follow semantics: it uses `unlinkat` relative to a dirfd opened with
   `O_DIRECTORY | O_NOFOLLOW`. The VMM could have created entries there.
6. `rmdir` the cgroup, then release the slot.

If step 3 times out: `cleanup: stuck`, the slot is quarantined, and a retry is
scheduled (F13). If step 5 fails, the job directory is renamed to
`vm-dir/stale-<id>` and a startup sweep removes it. The slot is still
released, because the processes are gone.

**Supervisor killed:** the systemd unit's `KillMode=control-group` kills every
VMM. On restart, `reap_abandoned` removes the job cgroups (it does this today)
and step 1 of §3.2 removes `vm-*` directories. Because of
`RuntimeDirectory=`, a stopped unit leaves nothing behind.

### 3.8 Edge cases and errors

- **Effective memory not a whole MiB.** Rounded down (§2.2). Below the floor:
  `memory_below_floor` denial, and nothing allocated.
- **microVM on, `/dev/kvm` removed at runtime** (module unloaded). Step 6 or 7
  fails: `setup_failed{vmm_exec}` or `{boot}`. Admission continues. After 3
  consecutive `vmm_exec` failures, the supervisor marks itself degraded for
  microVM, rejects further microVM submits with `unsupported_feature` and
  `retryable: true`, and logs a feature event. It never routes them to the
  namespace backend.
- **The guest opens extra vsock connections** or connects to other ports.
  Nothing listens, so Firecracker gets `ECONNREFUSED` and the guest sees a
  reset. This is not an error.
- **The guest connects to ports in the wrong order, or twice.** The supervisor
  accepts only the first connection per port. The warden sees the order only
  through the setup record; a missing record → `setup_failed{boot}`.
- **The guest writes to stdout before the setup record.** The warden buffers
  output up to its caps. `Started` is still sent only after the record. This
  is the same rule the namespace backend has for pre-start output.
- **The guest sends more than one exit record, or frames after the exit
  record.** The warden treats this as malformed: `sandbox_died` (F12).
- **The guest never shuts down after its exit record.** Teardown starts when
  the exit record arrives. The host does not wait for the guest to reboot.
- **Boot hangs** in the kernel or in stage 2 before the setup record. When
  `boot_timeout_ms` expires: `setup_failed{boot}`.
- **Cancel before the VMM exec.** Undo steps 3 and 2, and the reason is
  `cancelled{vm_config}`. Cancel during boot gives `cancelled{boot}` and
  `cgroup.kill`. There is no TERM byte, because no workload exists yet.
- **Duplicate cancel.** No-op, as today.
- **Hash mismatch between `policy.json` and the files at claim time.** This
  means the store was mutated. The job is rejected with
  `setup_failed{vm_config}`, a security event is logged, and the profile is
  disabled until restart.
- **Namespace profile when microVM is on.** It runs exactly as today. The
  backend comes from the profile, never from the request.
- **A request names a microVM profile but asks for `network:
  "egress-proxy"`.** `narrow()` denies it, because the profile's mode is
  `none`.
- **Host has fewer CPUs than `vcpus`.** The startup check compares against
  `--vcpus-max`. The admin sets that value; it is not compared to the CPU
  count. Overcommit is allowed, and `cpu.max` still caps host time.

### 3.9 Where input will go (not in this work)

When inline input is added, it goes on the `spec` drive as a size-capped,
read-only tar-like stream written by the supervisor and unpacked by guest
stage 2 into `/workspace`. Nothing the guest writes is ever mounted on the
host.

---

## 4. Test plan

Tiers are from design §14.1. "VM test" means `checks.x86_64-linux.microvm`: a
NixOS test node with nested KVM, `services.nsbx.microvm.enable = true`, and the
`python-compute-vm` runtime. A runner without nested KVM **fails** the check.
It does not skip. Each probe has its positive control and benign twin, as
§14.2 requires.

### Default off (V1)

1. **T0** `Profile::validate`: `[vm]` on a namespace profile → error; a
   microVM profile without `[vm]` → error; non-MiB memory, `vcpus = 0`,
   `boot_timeout_ms > wall_ms`, or `network = egress-proxy` → error naming the
   field.
2. **T0** The supervisor argument parser: `--vm-dir` or `--vcpus-max` without
   `--microvm` → error. No microVM flags → microVM disabled.
3. **T2** With microVM off, submitting to `python-compute-vm` returns
   `Rejected{unsupported_feature, field: backend}`. Nothing is created under
   `jobs/`, and no `vm-*` directory exists. This is the regression test that
   today's behaviour is kept.
4. **T0** Orchestrator: `/v1/health` reports `features.microvm` from
   `HelloAck` (both true and false, using the fake supervisor). When
   disconnected it is `false`. The environment endpoint's
   `implemented.microvm` follows the table in §2.7.
5. **T3** The NixOS module with `microvm.enable = false` produces the same
   unit file and the same `ExecStart` as before this change (compared against
   a golden file).

### Policy and narrowing

6. **T1** Property test: for microVM profiles, `effective ⊆ request ⊆
   principal ⊆ profile` still holds, and effective memory is a multiple of
   MiB and ≤ the request.
7. **T1** Kani: the numeric-limit proof extended with MiB rounding. Rounding
   never increases a limit.
8. **T0** `narrow()` denies with `memory_below_floor` when rounding drops
   below `storage_floor()`.
9. **T0** `tie_runtime`: wrong `kernel_sha256`, wrong `image_sha256`, a
   non-store path, a cmdline other than the compiled one, or a missing `vm`
   object on a microVM profile → each rejected with a distinct message.
10. **Build** `nix build .#python-compute-vm-guest --rebuild` and `nix build
    .#nsbx-guest-kernel --rebuild` are bit-for-bit reproducible.
11. **Build** The guest kernel `.config` contains every symbol required in
    §2.4, and none of the forbidden ones. The check is a script over the
    config in the derivation.
12. **Build** `closure-audit` over the guest image lists exactly the runtime's
    allowlisted executables plus `/init`.

### Startup (V6)

13. **T3** VM test: a node with microVM enabled and no `/dev/kvm` (KVM module
    blacklisted) → the supervisor refuses to start, and the error names check
    2.
14. **T3** `vm-dir` that is a symlink, has mode 0755, or has another owner →
    refuses to start.
15. **T3** A tampered guest image (one byte flipped in a copied store path,
    with `policy.json` pointing at the original) → refuses to start, naming
    `image_sha256`.
16. **T3** `vm.vcpus > --vcpus-max` → refuses to start.

### Functional (V2, V4)

17. **T3** `POST /v1/run` with `python3 -c 'print(1)'` on
    `python-compute-vm` → `exited`, exit code 0, stdout `1\n`,
    `backend: "microvm"`, `insecure_dev_mode: false`.
18. **T3** An artefact written to `/workspace/out/x` is returned with its size
    and sha256. A symlink artefact is not collected. A file named `flake.nix`
    is flagged.
19. **T3** Output larger than the credit window streams completely and in
    order. With the orchestrator not crediting, the guest blocks and the wall
    deadline still fires.

### Probe suite in the guest (V8)

20. **T3** Run every existing `nsbx-probe` subcommand (`caps`, `fs-read`,
    `fs-write`, `meminfo`, `cpuinfo`, `spawn`, `net-connect`) on
    `python-compute-vm`. Expected: the workload's `CapEff` is 0, `NoNewPrivs`
    is 1 and `Seccomp` is 2. Reads of `/etc/shadow`-class paths fail. Writes
    outside `/workspace`, `/tmp` and `/dev/shm` fail. `net-connect` to the
    host's IP, the gateway, `169.254.169.254` and `127.0.0.1:<host listener>`
    all fail with no route. `spawn` respects `pids.max`.
21. **T3** Differential: the same probe lines from the namespace backend and
    the microVM backend. Any probe where the microVM result is weaker is a
    failure. Expected differences (guest `/proc` values) are listed in the
    test.
22. **T3** Harness reachability: from the guest, the supervisor socket path,
    the idmap socket and `vm-dir` do not exist. A vsock connect to CID 2 on
    any port except 1024–1026 is refused. A vsock connect to CID 1 and CID 3
    fails.

### VMM confinement, checked from the host (V3)

23. **T3** While a job runs, read `/proc/<vmm>/task/*/status` for **every**
    thread. Each one has `CapEff 0`, `NoNewPrivs 1` and `Seccomp 2`, and
    `Seccomp_filters` ≥ 2 (ours plus Firecracker's).
24. **T3** The VMM's `/proc/<vmm>/mountinfo` matches the expected list
    exactly. Its netns has only `lo`. Its uid and gid are the slot's mapped
    workload IDs. `/proc/<vmm>/fd` holds only `/dev/kvm`, the image, the spec,
    the vsock sockets and KVM anon-inodes.
25. **T3** Ablation positive control: a test-only build whose jail skips
    Landlock lets a deliberately misconfigured `fc.json` (a drive path outside
    the closure) open the host file. The production build gets
    `setup_failed{vmm_exec}` or `{boot}`.
26. **T3** `fc.json` content check: no network, balloon, MMDS, entropy, logger
    or metrics section, and every drive is read-only.

### Limits and lifecycle (V7)

27. **T3** Guest memory exhaustion → `oom`. The host cgroup shows no
    `oom_kill`. The next job runs normally.
28. **T3** `vmm_overhead_bytes` set below need in a test-only profile → host
    OOM → `sandbox_died{vmm_oom}`, and a security event is logged.
29. **T3** A busy loop exceeds `cpu_ms` → `cpu_budget`. An infinite sleep
    exceeds `wall_ms` → `wall_timeout`. A workload that ignores TERM is
    killed after the grace period.
30. **T3** Output past `output_bytes` → `output_limit`, and supervisor RSS
    stays bounded.
31. **T3** A forbidden syscall in the guest → `seccomp_kill`.
32. **T3** Cancel at each stage (`vm_config`, `vmm_jail`, `vmm_exec`, `boot`,
    `running`) gives exactly one terminal state, the right `cancelled{stage}`,
    no leftover process, cgroup or `vm-*` directory, and a free slot.
33. **T3** Guest self-crash: the workload (uid 1000) cannot kill guest init,
    so this uses a test-only guest image whose init exits early →
    `sandbox_died`. Separately,
    `kill -9` on the VMM from the host → `sandbox_died`.
34. **T3** Crash injection: kill the supervisor at each setup step and while
    running. After the systemd restart there are no Firecracker processes, no
    `jobs/job-*`, no `vm-*`, and all slots are free.
35. **T3** Boot timeout: a test-only cmdline that hangs before init →
    `setup_failed{boot}` within `boot_timeout_ms` plus the cleanup bound.
36. **T3** Concurrency: 20 microVM jobs and 20 namespace jobs submitted
    together, with random cancels. Slots are unique, each job reaches one
    terminal state, there are no leftovers, and each result's `backend`
    matches its profile.
37. **T3** Fault injection: `EPERM` or `ENOMEM` at each new `nsbx-sys` call
    site used by the jail and the vsock listeners → exact reverse cleanup.

### Protocol and warden

38. **T1** Warden fuzz corpus extended with vsock-shaped input: records split
    across reads, records before the setup record, double exit records, and
    frames after exit. Expected: no panic, and `sandbox_died` where §3.8 says
    so.
39. **T0** `ResultV1` round trip with `backend`, and an orchestrator decode
    of an old payload with no `backend` → `"namespace"`.

### Benchmarks (record, do not gate)

40. **T4** B1 (`true`, cold), B4 (`python3 -c pass`) and B10 (50 idle
    sandboxes: per-job host memory, VMM RSS, supervisor RSS) on both backends,
    with the §15.2 method. Results go in the benchmark JSON. No number is
    written into the docs until this run exists.

### Docs

41. **Review** After tests 1–39 pass in the GitHub Actions workflows (§5): update the README status row,
    `docs/microvm.md` ("Not done") and design.md §3 (the backend table names
    Firecracker) in the same PR. Until then the README keeps saying "Not
    implemented".

---

## 5. Open questions

### Resolved (2026-12-13)

| # | Decision |
|---|----------|
| Q1 | **Firecracker** is the VMM, run with `--no-api` and its own per-thread seccomp, without the `jailer`. design.md §3 (backend table and hardening list) and R30 are updated to say Firecracker in the PR that ships this backend (test 41). |
| Q2 | `/dev/kvm` stays at the systemd default (0666, group `kvm`). The module asserts it. idmap's contract is not widened. |
| Q3 | CI lives in the repository as GitHub Actions. Hosted runners run check, build and the existing kernel VM test. A self-hosted `nested-kvm` runner runs the microVM check, and never for fork PRs. See "CI in the repository" below. |
| Q7 | A failed microVM startup check refuses the whole supervisor start. Losing KVM at runtime degrades only microVM (§3.8). |

#### CI in the repository: GitHub Actions (part of the implementation)

The repository has no CI today. The implementation adds it under
`.github/workflows/`. Stage names follow design §15.5. Every job runs `nix`
from the flake, so CI and local runs execute the same derivations.

**Common to every workflow:**
- `permissions: contents: read` at the top level. No secrets are used, and no
  job has write tokens.
- Third-party actions are pinned by full commit SHA: `actions/checkout` and
  one Nix installer action (`cachix/install-nix-action`), with flakes enabled
  via `extra_nix_config`.
- `concurrency` groups on `${{ github.workflow }}-${{ github.ref }}` with
  cancel-in-progress for pull requests.
- No step uses `continue-on-error`. A job that cannot get KVM fails; it does
  not skip (design §14.1).

**`ci.yml`**: on `pull_request`, and `push` to `main`. GitHub-hosted
`ubuntu-latest`.

| Job | Contents |
|-----|----------|
| `check` | `nix flake check --no-build`, then the existing non-VM checks: fmt, clippy `-D warnings`, `cargo test --workspace`, and the Python check (ruff, mypy, pytest). Built with `nix build .#checks.x86_64-linux.<name>`, the same derivations `nix flake check` uses |
| `build` | `nix build .#nsbx .#python-compute .#cli-text`, plus `.#nsbx-guest-kernel .#python-compute-vm-guest` with `--rebuild` for the reproducibility tests (10, 11, 12) |
| `vm-kernels` | Enables KVM on the hosted runner (a udev rule giving `/dev/kvm` mode 0666, which GitHub documents for Linux runners), then builds `checks.x86_64-linux.kernels`, the existing M6 three-kernel NixOS test. This is a two-level nest (runner VM → NixOS test VM) |

**`microvm.yml`**: `checks.x86_64-linux.microvm` needs three levels (runner →
NixOS test VM → Firecracker). GitHub-hosted runners do not guarantee nested
KVM inside their VM, so this check runs on a self-hosted runner:
- `runs-on: [self-hosted, linux, x64, nested-kvm]`.
- Triggers: `push` to `main`, `workflow_dispatch`, and `pull_request` only
  when the PR has the label `run-microvm` **and** comes from this repository
  (`github.event.pull_request.head.repo.full_name == github.repository`). The
  repository is public, and a self-hosted runner must never run code from a
  fork.
- The job builds `checks.x86_64-linux.microvm`, which runs tests 13–37, and
  uploads the NixOS test log as an artefact.
- `timeout-minutes` is set. A run that times out counts as failed.

**`nightly.yml`**: on `schedule` and `workflow_dispatch`, on the self-hosted
runner. It runs the microVM check against `nixpkgs` updated in a scratch
checkout (`nix flake update --output-lock-file`), as the first half of the pin
bump watcher (Q6). It also runs B1, B4 and B10 (test 40) and uploads the
benchmark JSON. It never commits or opens PRs.

**Self-hosted runner setup** (documented in a new `docs/ci.md`, which the
README links to):
1. The runner host is NixOS with nested virtualisation:
   `boot.extraModprobeConfig = "options kvm_amd nested=1"` (or `kvm_intel`).
   The current candidate host already reports
   `/sys/module/kvm_amd/parameters/nested = 1`.
2. Nix advertises the feature:
   `nix.settings.system-features = [ "nixos-test" "benchmark" "big-parallel"
   "kvm" "nested-kvm" ]`. The candidate host lacks only `nested-kvm`.
3. The runner is registered to `rtacconi/nix-llm` with the labels
   `self-hosted, linux, x64, nested-kvm`, through
   `services.github-runners.<name>` with `ephemeral = true` and a dedicated
   user that is not in `wheel`.
4. In repository settings, "Require approval for all outside collaborators"
   is on for workflows.

**Flake side:** `checks.x86_64-linux.microvm` sets `requiredSystemFeatures = [
"kvm" "nixos-test" "nested-kvm" ]`, and the test node sets
`virtualisation.qemu.options = [ "-cpu host" ]` so it sees SVM/VMX. Its first
step asserts that `/dev/kvm` exists in the node. A builder without
`nested-kvm` cannot schedule the check, so it fails instead of passing
silently.

### Still open

| # | Question | Default taken in this design |
|---|----------|------------------------------|
| Q4 | **microvm.nix.** Should the guest be built with the `microvm.nix` flake instead of hand-written derivations? | No. It targets full NixOS guests with systemd, while this guest's init is stage 2. It would also add a flake input. Revisit if the guest needs more than stage 2. |
| Q5 | **aarch64.** Firecracker on aarch64 needs a PE `Image` kernel and has different device details. | x86_64 only. The flake outputs are guarded by system. |
| Q6 | **Guest kernel line and bump policy.** Which kernel series? How are the advisory watcher and the pin-bump automation (R30, §15.5 nightly) wired? | `linuxPackages_6_12` (LTS), bumped with nixpkgs. The watcher is a follow-up task, tracked in the PR. |
| Q8 | **Which memory peak is reported.** Guest peak, host peak, or both? | Guest peak when there is an exit record, otherwise host peak, plus a flag. Adding a second field would be a larger schema change. |
| Q9 | **Entropy in the guest.** With no virtio-rng, the guest depends on RDRAND and jitter entropy for `getrandom`. Is that acceptable for Python workloads at early boot? | Accept, and check in test 17 that `python3 -c 'import os; os.urandom(16)'` does not block. Add Firecracker's entropy device only if it does. |
| Q10 | **Experiment E14** (new): can Firecracker run with the slot UID map, the Landlock rules and the `vmm` seccomp filter from §3.3, and what is the conformance trace for the outer filter? | Run it before writing the jail code. The `vmm.toml` seccomp source comes from its trace. |
