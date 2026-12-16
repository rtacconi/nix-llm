"""Adversarial tests for guest kernel config, policy-json, narrow(), orchestrator API, NixOS module, and CI."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import REPO_ROOT, build_dev_binaries, nix_build_out


class PolicyKernelNixCiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bin_dir = build_dev_binaries()

    def test_guest_kernel_config_disables_forbidden_symbols(self) -> None:
        """Design §2.4, Test 11 & round-2 ruling: the guest kernel .config must build in
        required drivers and disable every forbidden symbol (USER_NS, MODULES, KVM,
        BPF_SYSCALL, IO_URING, USERFAULTFD, KEXEC, DEVMEM, SERIAL_8250_CONSOLE,
        VIRTIO_NET, INET). PERF_EVENTS=y is expected on x86_64; flake.nix must not
        request `PERF_EVENTS = no`, and no policy/seccomp/*.toml may allow perf_event_open."""
        kernel_out = nix_build_out(".#nsbx-guest-kernel")
        config_path = kernel_out / ".config"
        self.assertTrue(config_path.is_file(), f"missing {config_path}")

        cfg: dict[str, str] = {}
        for line in config_path.read_text().splitlines():
            if line.startswith("CONFIG_") and "=" in line:
                k, v = line.split("=", 1)
                cfg[k] = v

        required_yes = [
            "CONFIG_VIRTIO_MMIO",
            "CONFIG_VIRTIO_BLK",
            "CONFIG_VIRTIO_VSOCKETS",
            "CONFIG_EROFS_FS",
            "CONFIG_TMPFS",
            "CONFIG_CGROUPS",
            "CONFIG_MEMCG",
            "CONFIG_CGROUP_PIDS",
            "CONFIG_SECURITY_LANDLOCK",
            "CONFIG_SECCOMP_FILTER",
            "CONFIG_PID_NS",
            "CONFIG_PERF_EVENTS",
        ]
        for sym in required_yes:
            self.assertEqual(cfg.get(sym), "y", f"required symbol {sym} is {cfg.get(sym)!r}, want 'y'")

        forbidden = [
            "CONFIG_USER_NS",
            "CONFIG_MODULES",
            "CONFIG_KVM",
            "CONFIG_BPF_SYSCALL",
            "CONFIG_IO_URING",
            "CONFIG_USERFAULTFD",
            "CONFIG_KEXEC",
            "CONFIG_DEVMEM",
            "CONFIG_SERIAL_8250_CONSOLE",
            "CONFIG_VIRTIO_NET",
            "CONFIG_INET",
        ]
        enabled_forbidden = {sym: cfg[sym] for sym in forbidden if cfg.get(sym) in ("y", "m")}
        self.assertEqual(
            enabled_forbidden,
            {},
            f"forbidden guest kernel config symbols are enabled: {enabled_forbidden}",
        )

        # Round-2 ruling: flake.nix must not request `PERF_EVENTS = no` (silently ignored).
        flake_text = (REPO_ROOT / "flake.nix").read_text()
        self.assertNotRegex(
            flake_text,
            r"(?m)^\s*PERF_EVENTS\s*=\s*no\b",
            "flake.nix still requests `PERF_EVENTS = no` contrary to design §2.4 and round-2 ruling",
        )

        # Round-2 ruling: no seccomp profile may allow `perf_event_open`.
        for toml_path in sorted((REPO_ROOT / "policy" / "seccomp").glob("*.toml")):
            text = toml_path.read_text()
            self.assertNotRegex(
                text,
                r'name\s*=\s*"perf_event_open"',
                f"{toml_path.name} must not allow perf_event_open",
            )

    def test_policy_json_rejects_vm_json_for_namespace_profile(self) -> None:
        """Design §2.3: policy.json's `vm` object must be present *exactly* for microVM
        profiles. `nsbx-policy policy-json` must reject `--vm-json` on a namespace profile."""
        tmp = Path(tempfile.mkdtemp(prefix="nsbx-adv-poljson-", dir="/tmp"))
        try:
            store_paths = tmp / "store-paths"
            store_paths.write_text(f"/nix/store/{'a' * 32}-python-compute-env\n")
            vm_json = tmp / "vm.json"
            vm_json.write_text(
                json.dumps(
                    {
                        "vmm": f"/nix/store/{'b' * 32}-firecracker/bin/firecracker",
                        "vmm_version": "1.15.1",
                        "kernel": f"/nix/store/{'c' * 32}-kernel/vmlinux",
                        "kernel_sha256": "a" * 64,
                        "image": f"/nix/store/{'d' * 32}-guest.erofs",
                        "image_sha256": "b" * 64,
                        "cmdline": "console=none 8250.nr_uarts=0 reboot=k panic=-1 ro root=/dev/vda rootfstype=erofs init=/init nsbx.spec=/dev/vdb lsm=landlock",
                        "vmm_seccomp_sha256": "c" * 64,
                        "vsock_ports": {"status": 1024, "stdout": 1025, "stderr": 1026},
                    }
                )
            )
            out_json = tmp / "policy.json"
            res = subprocess.run(
                [
                    str(self.bin_dir / "nsbx-policy"),
                    "policy-json",
                    "--profile-toml",
                    str(REPO_ROOT / "policy" / "profiles" / "python-compute.toml"),
                    "--seccomp-dir",
                    str(REPO_ROOT / "policy" / "seccomp"),
                    "--store-paths",
                    str(store_paths),
                    "--runtime",
                    f"/nix/store/{'e' * 32}-python-compute-runtime",
                    "--out",
                    str(out_json),
                    "--vm-json",
                    str(vm_json),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                res.returncode,
                0,
                f"nsbx-policy policy-json accepted --vm-json for a namespace profile and wrote:\n"
                f"{out_json.read_text() if out_json.exists() else '<missing>'}",
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_narrow_memory_below_floor_reports_original_requested(self) -> None:
        """Design §2.2: when MiB rounding drops memory below storage_floor(), the denial
        must report the caller's requested memory_bytes in `requested`, not the mutated
        post-rounding value."""
        py_script = f"""
import json
from nsbx_policy import Policy, PolicyDenied

p = Policy.from_dir({str(REPO_ROOT / 'policy' / 'profiles')!r})
principal = json.dumps({{"id": "a", "profiles": ["python-compute-vm"]}})
req = json.dumps({{
    "profile": "python-compute-vm",
    "argv": ["python3", "-c", "1"],
    "limits": {{"memory_bytes": 469762047}},
}})
try:
    p.narrow(principal, req)
    raise SystemExit("narrow unexpectedly succeeded")
except PolicyDenied as e:
    d = json.loads(e.args[0])
    print(json.dumps(d))
"""
        res = subprocess.run(
            ["nix", "develop", "--command", "python3", "-c", py_script],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"python probe failed:\n{res.stdout}\n{res.stderr}")
        denial = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertEqual(denial["code"], "memory_below_floor")
        self.assertEqual(
            denial["requested"],
            "469762047",
            f"denial reported mutated post-rounding value as requested: {denial}",
        )

    def test_orchestrator_microvm_off_returns_422_unsupported_feature(self) -> None:
        """Design §2.7: when the supervisor has microvm disabled, submitting to a microVM
        profile via POST /v1/jobs must return HTTP 422 unsupported_feature (not 202 Accepted)."""
        py_script = f"""
import asyncio, json, shutil, sys, tempfile
sys.path.insert(0, {str(REPO_ROOT / 'python')!r})
import httpx
from nsbx_policy import Policy
from nsbx_orchestrator.app import create_app
from nsbx_orchestrator.auth import Principal, TokenAuth
from nsbx_orchestrator.jobs import JobManager
from nsbx_orchestrator.supervisor import SupervisorClient
from tests.fake_supervisor import FakeSupervisor

async def main():
    d = tempfile.mkdtemp(prefix="nsbx-adv-api-", dir="/tmp")
    try:
        sock = f"{{d}}/s.sock"
        sup = FakeSupervisor(["python-compute", "python-compute-vm"])
        await sup.start(sock)
        client = SupervisorClient(sock)
        jobs = JobManager(client)
        await jobs.start()
        auth = TokenAuth({{
            TokenAuth.digest("tok"): Principal("agent-a", frozenset({{"python-compute", "python-compute-vm"}})),
        }})
        policy = Policy.from_dir({str(REPO_ROOT / 'policy' / 'profiles')!r})
        transport = httpx.ASGITransport(app=create_app(jobs, auth, policy))
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as http:
            r = await http.post(
                "/v1/jobs",
                json={{"profile": "python-compute-vm", "argv": ["python3", "-c", "print(1)"]}},
                headers={{"Authorization": "Bearer tok"}},
            )
            print(json.dumps({{"status": r.status_code, "body": r.json()}}))
        await client.close()
        await sup.stop()
    finally:
        shutil.rmtree(d, ignore_errors=True)

asyncio.run(main())
"""
        res = subprocess.run(
            ["nix", "develop", "--command", "python3", "-c", py_script],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"orchestrator probe failed:\n{res.stdout}\n{res.stderr}")
        out = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertEqual(
            out["status"],
            422,
            f"expected 422 unsupported_feature when microvm is off, got: {out}",
        )
        self.assertEqual(out["body"]["error"]["code"], "unsupported_feature")

    def test_nixos_module_wires_microvm_options(self) -> None:
        """Design §2.8: when services.nsbx.microvm.enable = true, vmDir and vcpusMax must
        actually be wired into the supervisor unit (--microvm --vm-dir ... --vcpus-max ...)
        and RuntimeDirectory=, not silently ignored dead options."""
        expr = f"""
        let
          flake = builtins.getFlake "{REPO_ROOT}";
          nixpkgs = flake.inputs.nixpkgs;
          eval = nixpkgs.lib.nixosSystem {{
            system = "x86_64-linux";
            modules = [
              {REPO_ROOT}/nix/module.nix
              ({{ pkgs, ... }}: {{
                services.nsbx = {{
                  enable = true;
                  package = pkgs.hello;
                  microvm = {{
                    enable = true;
                    vmDir = "/run/nsbx/custom-vm-dir";
                    vcpusMax = 4;
                  }};
                }};
                boot.loader.grub.device = "nodev";
                fileSystems."/" = {{ device = "nodev"; fsType = "ext4"; }};
                system.stateVersion = "25.05";
              }})
            ];
          }};
          svcs = builtins.mapAttrs (_: s: s.serviceConfig or {{}}) eval.config.systemd.services;
        in builtins.toJSON svcs
        """
        res = subprocess.run(
            ["nix", "eval", "--impure", "--raw", "--expr", expr],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"nix eval failed:\n{res.stderr}")
        rendered = res.stdout
        self.assertIn(
            "--microvm",
            rendered,
            "nix/module.nix with microvm.enable=true never passes --microvm to any systemd service!",
        )
        self.assertIn(
            "/run/nsbx/custom-vm-dir",
            rendered,
            "nix/module.nix completely ignores services.nsbx.microvm.vmDir!",
        )
        self.assertIn(
            "--vcpus-max",
            rendered,
            "nix/module.nix completely ignores services.nsbx.microvm.vcpusMax!",
        )

    def test_nixos_module_supervisor_unit_is_valid_systemd(self) -> None:
        """Design §2.8: the generated nsbx-supervisor.service unit must have a single
        valid ExecStart= command (not 6 separate ExecStart= lines from a Nix list),
        derive RuntimeDirectory= from services.nsbx.microvm.vmDir, and set Delegate=yes."""
        expr = f"""
        let
          flake = builtins.getFlake "{REPO_ROOT}";
          nixpkgs = flake.inputs.nixpkgs;
          eval = nixpkgs.lib.nixosSystem {{
            system = "x86_64-linux";
            modules = [
              {REPO_ROOT}/nix/module.nix
              ({{ pkgs, ... }}: {{
                services.nsbx = {{
                  enable = true;
                  package = pkgs.hello;
                  microvm = {{
                    enable = true;
                    vmDir = "/run/nsbx/custom-vm-dir";
                    vcpusMax = 4;
                  }};
                }};
                boot.loader.grub.device = "nodev";
                fileSystems."/" = {{ device = "nodev"; fsType = "ext4"; }};
                system.stateVersion = "25.05";
              }})
            ];
          }};
        in eval.config.systemd.units."nsbx-supervisor.service".text
        """
        res = subprocess.run(
            ["nix", "eval", "--impure", "--raw", "--expr", expr],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"nix eval failed:\n{res.stderr}")
        unit_text = res.stdout
        exec_lines = [line for line in unit_text.splitlines() if line.startswith("ExecStart=")]
        self.assertEqual(
            len(exec_lines),
            1,
            f"nsbx-supervisor.service has {len(exec_lines)} ExecStart= lines (invalid systemd unit from Nix list):\n{unit_text}",
        )
        self.assertIn("--microvm", exec_lines[0])
        self.assertIn("--vm-dir /run/nsbx/custom-vm-dir", exec_lines[0])
        self.assertIn("--vcpus-max 4", exec_lines[0])
        self.assertIn(
            "RuntimeDirectory=nsbx/custom-vm-dir",
            unit_text,
            f"RuntimeDirectory does not match configured vmDir=/run/nsbx/custom-vm-dir:\n{unit_text}",
        )
        self.assertIn(
            "Delegate=yes",
            unit_text,
            f"nsbx-supervisor.service is missing Delegate=yes required for cgroup delegation:\n{unit_text}",
        )
        self.assertIn(
            "NSBX_DELEGATED=1",
            unit_text,
            "nsbx-supervisor.service sets Delegate=yes and User=nsbx (a system user with no user systemd bus) "
            "without setting NSBX_DELEGATED=1, so ensure_delegated() immediately crashes trying to run "
            f"`systemd-run --user --scope`:\n{unit_text}",
        )

    def test_orchestrator_disconnected_supervisor_returns_503_for_microvm(self) -> None:
        """Design §2.7: when the supervisor is disconnected, submitting to a microVM
        profile must return 503 supervisor_unavailable (retryable), NOT 422 unsupported_feature."""
        py_script = f"""
import asyncio, json, shutil, sys, tempfile
sys.path.insert(0, {str(REPO_ROOT / 'python')!r})
import httpx
from nsbx_policy import Policy
from nsbx_orchestrator.app import create_app
from nsbx_orchestrator.auth import Principal, TokenAuth
from nsbx_orchestrator.jobs import JobManager
from nsbx_orchestrator.supervisor import SupervisorClient
from tests.fake_supervisor import FakeSupervisor

async def main():
    d = tempfile.mkdtemp(prefix="nsbx-adv-disc-", dir="/tmp")
    try:
        sock = f"{{d}}/s.sock"
        sup = FakeSupervisor(["python-compute", "python-compute-vm"])
        await sup.start(sock)
        client = SupervisorClient(sock)
        jobs = JobManager(client)
        await jobs.start()
        await sup.drop_connections()
        await asyncio.sleep(0.05)
        auth = TokenAuth({{
            TokenAuth.digest("tok"): Principal("agent-a", frozenset({{"python-compute", "python-compute-vm"}})),
        }})
        policy = Policy.from_dir({str(REPO_ROOT / 'policy' / 'profiles')!r})
        transport = httpx.ASGITransport(app=create_app(jobs, auth, policy))
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as http:
            r = await http.post(
                "/v1/jobs",
                json={{"profile": "python-compute-vm", "argv": ["python3", "-c", "print(1)"]}},
                headers={{"Authorization": "Bearer tok"}},
            )
            print(json.dumps({{"status": r.status_code, "body": r.json()}}))
        await client.close()
        await sup.stop()
    finally:
        shutil.rmtree(d, ignore_errors=True)

asyncio.run(main())
"""
        res = subprocess.run(
            ["nix", "develop", "--command", "python3", "-c", py_script],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"orchestrator probe failed:\n{res.stdout}\n{res.stderr}")
        out = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertEqual(
            out["status"],
            503,
            f"expected 503 supervisor_unavailable when disconnected, got: {out}",
        )
        self.assertEqual(out["body"]["error"]["code"], "supervisor_unavailable")

    def test_ci_workflow_flake_targets_and_commands_are_valid(self) -> None:
        """Design §4 & §5: every flake output built by .github/workflows/*.yml must exist,
        microvm.yml must actually create result/log.html before uploading it, nightly.yml's
        benchmark command must be runnable, and checks.microvm must actually start the
        supervisor and run a microVM job."""
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text()
        targets = re.findall(r"\.#([A-Za-z0-9_.-]+)", ci_text)
        self.assertTrue(targets, "no flake targets found in ci.yml")
        for target in sorted(set(targets)):
            attr = target if target.startswith("checks.") else f"packages.x86_64-linux.{target}"
            ev = subprocess.run(
                ["nix", "eval", f".#{attr}.name"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                ev.returncode,
                0,
                f"ci.yml references non-existent flake target .#{target}:\n{ev.stderr}",
            )

    def test_ci_rebuild_builds_targets_before_rebuilding(self) -> None:
        """Design §5 (.github/workflows/ci.yml): `nix build --rebuild` fails on a fresh runner
        when the target output is not already in /nix/store (and cannot be substituted).
        Every target passed to `nix build ... --rebuild` in ci.yml must be built without
        `--rebuild` earlier in the same job."""
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text()
        # Extract the `build:` job block.
        m = re.search(r"^  build:\n(.*?)(?=^  \S|\Z)", ci_text, flags=re.M | re.S)
        self.assertIsNotNone(m, "could not find `build:` job in .github/workflows/ci.yml")
        build_job = m.group(1)

        built_normally: set[str] = set()
        for line in build_job.splitlines():
            for part in re.split(r"&&|;", line):
                stripped = part.strip()
                if "nix build" not in stripped:
                    continue
                targets = re.findall(r"\.#([A-Za-z0-9_.-]+)", stripped)
                if "--rebuild" in stripped:
                    missing = [t for t in targets if t not in built_normally]
                    self.assertEqual(
                        missing,
                        [],
                        f"ci.yml `build` job runs `nix build --rebuild` on target(s) {missing} that were "
                        "never built earlier in the job! On a fresh ubuntu-latest runner (no cache), "
                        "`nix build --rebuild` fails immediately with 'some outputs ... are not valid, "
                        "so checking is not possible'. Build them once without --rebuild first.",
                    )
                else:
                    built_normally.update(targets)

    def test_microvm_workflow_creates_artifact_before_upload(self) -> None:
        """Design §5: microvm.yml uploads result/log.html, so its nix build step must not
        pass --no-link (which prevents the `result` symlink from being created)."""
        microvm_yml = (REPO_ROOT / ".github" / "workflows" / "microvm.yml").read_text()
        if "path: result/log.html" in microvm_yml:
            self.assertNotIn(
                "nix build .#checks.x86_64-linux.microvm --no-link",
                microvm_yml,
                "microvm.yml passes --no-link so result/log.html is never created for upload-artifact!",
            )

    def test_nightly_benchmark_invocation_is_accepted_by_script(self) -> None:
        """Design §5: nightly.yml runs `python3 scripts/measure_bench.py > benchmarks.json`,
        which fails immediately with exit code 2 because --nsbx-run and --socket are required."""
        nightly_yml = (REPO_ROOT / ".github" / "workflows" / "nightly.yml").read_text()
        self.assertIn("scripts/measure_bench.py", nightly_yml)
        # Extract the exact python3 scripts/measure_bench.py invocation line.
        match = re.search(r"(python3\s+scripts/measure_bench\.py[^\n>]*)", nightly_yml)
        self.assertIsNotNone(match, "could not find measure_bench.py invocation in nightly.yml")
        cmd = match.group(1).strip().split()
        # Run under `nix develop` with PYTHONPATH=python (where nsbx_orchestrator is
        # importable) to prove the exact invocation in nightly.yml fails argparse with exit code 2.
        import os

        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "python")
        res = subprocess.run(
            ["nix", "develop", "--command", *cmd],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(
            res.returncode,
            2,
            f"nightly.yml command `{match.group(1).strip()}` fails CLI argument parsing:\n{res.stderr}",
        )

    def test_microvm_nixos_check_boots_a_microvm_job(self) -> None:
        """Design §4 (tests 13-37): checks.x86_64-linux.microvm must actually start
        nsbx-supervisor with --microvm and run real microVM jobs, with a valid
        User=nsbx RuntimeDirectory for its socket and checking the real `firecracker`
        host VMM process (not `nsbx-stage2`, which execs firecracker)."""
        flake_text = (REPO_ROOT / "flake.nix").read_text()
        idx = flake_text.find('name = "nsbx-microvm";')
        self.assertNotEqual(idx, -1, "nsbx-microvm check not found in flake.nix")
        section = flake_text[idx : idx + 3500]
        self.assertIn(
            "nsbx-run",
            section,
            "checks.x86_64-linux.microvm never submits a single microVM job (tests 13-37 are absent)!",
        )
        with self.subTest("runtime-dir-owns-socket-parent"):
            # systemd.exec(5): RuntimeDirectory=nsbx-vm/vm only chowns the innermost
            # directory (/run/nsbx-vm/vm) to User=nsbx; /run/nsbx-vm stays root:root 0755,
            # so `--socket /run/nsbx-vm/sock` fails with EACCES unless nsbx-vm itself is
            # also declared as a RuntimeDirectory (or socket lives in an nsbx-owned dir).
            if "--socket /run/nsbx-vm/sock" in section and "User=nsbx" in section:
                has_parent_rt = (
                    "RuntimeDirectory=nsbx-vm " in section
                    or "RuntimeDirectory=nsbx-vm\"" in section
                    or "RuntimeDirectory=nsbx-vm'" in section
                )
                self.assertTrue(
                    has_parent_rt,
                    "checks.x86_64-linux.microvm passes `-p RuntimeDirectory=nsbx-vm/vm` with "
                    "`User=nsbx` and `--socket /run/nsbx-vm/sock`: per systemd.exec(5), only the "
                    "innermost dir is chowned to nsbx, so binding /run/nsbx-vm/sock fails with EACCES!",
                )
        with self.subTest("vmm-process-is-firecracker-not-stage2"):
            # In microVM mode, `nsbx-stage2 vmm` calls execve("firecracker", ...), so while
            # a microVM job is running there is no host `nsbx-stage2` process — only `firecracker`.
            self.assertNotIn(
                "pgrep -x nsbx-stage2 && exit 0",
                section,
                "checks.x86_64-linux.microvm polls `pgrep -x nsbx-stage2` while a microVM job runs, "
                "but `nsbx-stage2 vmm` execs `firecracker` so `pgrep -x nsbx-stage2` times out and fails!",
            )
            self.assertIn(
                "firecracker",
                section[section.find("pgrep") :] if "pgrep" in section else "",
                "checks.x86_64-linux.microvm never checks that the `firecracker` process started and exited!",
            )

    def test_rust_fmt_and_clippy_pass(self) -> None:
        """Design §5 (.github/workflows/ci.yml): `cargo fmt --all -- --check` and
        `cargo clippy --workspace --all-targets -- -D warnings` must both pass."""
        with self.subTest("cargo-fmt"):
            fmt = subprocess.run(
                ["nix", "develop", "-c", "cargo", "fmt", "--all", "--", "--check"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                fmt.returncode,
                0,
                f"cargo fmt --all -- --check failed (CI check job will fail):\n{fmt.stdout[:2000]}\n{fmt.stderr[:2000]}",
            )
        with self.subTest("cargo-clippy"):
            clippy = subprocess.run(
                [
                    "nix",
                    "develop",
                    "-c",
                    "cargo",
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                clippy.returncode,
                0,
                f"cargo clippy -D warnings failed (CI check job will fail):\n{clippy.stdout[:2000]}\n{clippy.stderr[:2000]}",
            )


if __name__ == "__main__":
    unittest.main()
