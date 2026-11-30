# MicroVM backend

The namespace backend shares the host kernel. It is the right backend when
every job acts for one principal and the host holds nothing more valuable
than the job's inputs. It is not a substitute for a guest kernel. Admission
of `backend: microvm` returns `unsupported_feature` and does not start a
namespace job.

## Interface

The orchestrator and the supervisor protocol stay as they are. A submit
whose profile says `backend = "microvm"` is a different `Backend`
implementation behind the same `Accepted` / `Started` / `Exited` frames.
The effective configuration still comes from `narrow()`. The runtime is
still the `mkRuntime` store path named by `policy.json`.

Each job gets its own VM:

- a jailed VMM process, not a container runtime
- a guest kernel distinct from the host
- an immutable root built by Nix (erofs or an equivalent read-only image)
- a virtio drive or vsock for the workspace and for artefacts
- explicit vCPU and memory caps taken from the profile limits
- no host network device unless the profile's network mode is the egress
  proxy, which is itself not implemented
- teardown that destroys the VM, the image mounts and the cgroup around the
  VMM, including when the supervisor is killed

Firecracker is the candidate VMM. The host needs `/dev/kvm` and a kernel
with `CONFIG_KVM`. Experiment E7 checked that a user namespace can still
open `/dev/kvm` on this host; that is not a VMM.

## Not done

- No VMM binary is built or invoked.
- No guest kernel or root image is produced.
- No vsock transport, no artefact extraction from a guest, no VM cgroup.
- No probe from the namespace suite has been run against a guest.
- Jailer configuration, seccomp for the VMM, and the pin-bump check for the
  VMM and the guest kernel are unspecified beyond design §17 and milestone M10.

Until those exist, untrusted repositories and mutually distrusting tenants
are outside what this tree can enforce.
