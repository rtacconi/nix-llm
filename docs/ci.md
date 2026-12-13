# CI in the repository

The CI lives under `.github/workflows/` as GitHub Actions and runs every
derivation through `nix` from the flake, so CI and a local `nix build` execute
the same code. Stage names follow design §15.5.

## Workflows

| Workflow | Triggers | Runner | Contents |
|----------|----------|--------|----------|
| `ci.yml` | pull request, push to `main` | GitHub-hosted `ubuntu-latest` | `check` (`nix flake check --no-build` plus fmt, clippy, `cargo test`, and the Python check), `build` (`.#nsbx .#python-compute .#cli-text` plus the reproducible microVM artefacts with `--rebuild`), and `vm-kernels` (the existing three-kernel NixOS test, with `/dev/kvm` exposed 0666) |
| `microvm.yml` | push to `main`, `workflow_dispatch`, pull request with the `run-microvm` label from this repository | self-hosted `nested-kvm` | `checks.x86_64-linux.microvm`, which runs design tests 13–37 |
| `nightly.yml` | nightly schedule, `workflow_dispatch` | self-hosted `nested-kvm` | bumps `nixpkgs` in a scratch checkout, runs the microVM check, and records B1/B4/B10 benchmarks |

Every workflow sets `permissions: contents: read`, pins third-party actions by
full commit SHA, groups concurrent runs with `concurrency`, and has no step with
`continue-on-error`: a job that cannot get KVM fails, it does not skip (design
§14.1).

## The `nested-kvm` runner

`checks.x86_64-linux.microvm` needs three levels of virtualisation (runner →
NixOS test VM → Firecracker). GitHub-hosted runners do not guarantee nested KVM
inside their VM, so the check runs on a self-hosted runner with the
`nested-kvm` feature. Because the repository is public, a self-hosted runner
must never execute code from a fork: `microvm.yml` only runs pull requests that
come from this repository and carry the `run-microvm` label.

Setup, on a NixOS host:

1. Nested virtualisation:
   `boot.extraModprobeConfig = "options kvm_amd nested=1"` (or `kvm_intel`).
   Check `/sys/module/kvm_amd/parameters/nested = 1`.
2. Advertise the features to Nix:
   ```nix
   nix.settings.system-features = [ "nixos-test" "benchmark" "big-parallel" "kvm" "nested-kvm" ];
   ```
3. Register the runner to the repository with the labels
   `self-hosted, linux, x64, nested-kvm` through
   `services.github-runners.<name>`, with `ephemeral = true` and a dedicated
   user that is not in `wheel`.
4. In repository settings, enable "Require approval for all outside
   collaborators" for workflows.

The flake's `checks.x86_64-linux.microvm` sets
`requiredSystemFeatures = [ "kvm" "nixos-test" "nested-kvm" ]`, and the test
node sets `virtualisation.qemu.options = [ "-cpu host" ]` so it sees SVM/VMX.
A builder without `nested-kvm` cannot schedule the check, so it fails instead
of passing silently.
