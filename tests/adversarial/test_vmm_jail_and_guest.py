"""Adversarial tests for VMM jail confinement (vmm.rs) and guest init (guest.rs)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import (
    REPO_ROOT,
    boot_direct_firecracker_guest,
    build_dev_binaries,
)


class VmmJailAndGuestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bin_dir = build_dev_binaries()

    def test_vmm_jail_does_not_leak_report_fd_or_allow_writes_to_root_and_spec(self) -> None:
        """Design V3, §3.3 steps 5-6 & Test 24:
        Inside nsbx-stage2 vmm mode, the exec'd VMM process must NOT:
        1. inherit fd 3 (the supervisor's report pipe, letting a compromised VMM forge ERR records);
        2. have write access to /vm/spec or /vm/fc.json (shared inode with /spec and /fc.json);
        3. have a writable root filesystem '/'.
        """
        # Build a tiny store-resident executable script (python3 shebang) to act as a probe VMM.
        expr = f"""
        let
          flake = builtins.getFlake "{REPO_ROOT}";
          pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
        in pkgs.writeScript "vmm-jail-probe" ''
          #!${{pkgs.python3Minimal}}/bin/python3
          import json, os

          result = {{}}
          # 1. Check if fd 3 (supervisor report pipe) was leaked open & writable!
          try:
              os.write(3, b"FORGED_FROM_VMM\\n")
              result["fd3_writable"] = True
          except OSError as e:
              result["fd3_writable"] = False
              result["fd3_errno"] = e.errno

          # 2. Check if /vm/spec (the guest's spec drive) is writable from the VMM!
          try:
              with open("/vm/spec", "w") as f:
                  f.write("TAMPERED_SPEC")
              result["vm_spec_writable"] = True
          except OSError as e:
              result["vm_spec_writable"] = False
              result["vm_spec_errno"] = e.errno

          # 3. Check if root '/' is writable!
          try:
              with open("/root-write-test", "w") as f:
                  f.write("x")
              result["root_writable"] = True
          except OSError as e:
              result["root_writable"] = False
              result["root_errno"] = e.errno

          # 4. Check if KVM_GET_API_VERSION ioctl succeeds on /dev/kvm under Landlock!
          # On Linux 6.10+ (Landlock ABI >= 5), AccessFs::IoctlDev is required on /dev/kvm.
          import fcntl
          try:
              kvm_fd = os.open("/dev/kvm", os.O_RDWR)
              try:
                  result["kvm_api_version"] = fcntl.ioctl(kvm_fd, 0xAE00, 0)
              finally:
                  os.close(kvm_fd)
          except OSError as e:
              result["kvm_ioctl_errno"] = e.errno

          # 5. Check if host stdin/PTY was leaked on fd 0!
          result["stdin_isatty"] = os.isatty(0)

          with open("/vm/probe-result.json", "w") as f:
              json.dump(result, f)
        ''
        """
        build = subprocess.run(
            ["nix", "build", "--impure", "--no-link", "--print-out-paths", "--expr", expr],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(build.returncode, 0, f"failed to build probe script: {build.stderr}")
        probe_bin = build.stdout.strip().splitlines()[-1]

        closure_res = subprocess.run(
            ["nix-store", "-qR", probe_bin],
            capture_output=True,
            text=True,
            check=True,
        )
        closure = [line.strip() for line in closure_res.stdout.splitlines() if line.strip()]

        # Compile the real vmm seccomp filter so we test under the real seccomp policy too.
        tmp = Path(tempfile.mkdtemp(prefix="nsbx-adv-vmmjail-", dir="/tmp"))
        try:
            seccomp_bin = tmp / "vmm-seccomp.bin"
            sc = subprocess.run(
                [
                    str(self.bin_dir / "nsbx-policy"),
                    "vmm-seccomp",
                    "--seccomp-dir",
                    str(REPO_ROOT / "policy" / "seccomp"),
                    "--out",
                    str(seccomp_bin),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(sc.returncode, 0, sc.stderr)

            (tmp / "spec").write_text("ORIGINAL_SPEC")
            (tmp / "fc.json").write_text("{}")
            dummy_kernel = tmp / "vmlinux"
            dummy_kernel.write_bytes(b"k")
            dummy_image = tmp / "image.erofs"
            dummy_image.write_bytes(b"i")

            vm_spec = "\n".join(
                [
                    "vmm",
                    probe_bin,
                    str(dummy_kernel),
                    str(dummy_image),
                    str(tmp),
                    "closure",
                    str(len(closure)),
                    *closure,
                    "identity",
                    "dev",
                ]
            ) + "\n"

            report_r, report_w = os.pipe()
            sync_r, sync_w = os.pipe()
            spec_r, spec_w = os.pipe()
            os.write(spec_w, vm_spec.encode("utf-8"))
            os.close(spec_w)
            os.write(sync_w, b"x")
            os.close(sync_w)

            # Attach a real PTY slave to fd 0 to test deterministically that vmm.rs
            # redirects stdin (fd 0) to /dev/null instead of leaking the supervisor's
            # stdin/TTY into Firecracker (which causes VmmObserverInit TCSETS2 ENOSYS).
            pty_master, pty_slave = os.openpty()

            def setup_child() -> None:
                os.dup2(pty_slave, 0)
                os.dup2(report_w, 3)
                os.dup2(sync_r, 4)
                os.dup2(spec_r, 5)
                os.set_inheritable(0, True)
                os.set_inheritable(3, True)
                os.set_inheritable(4, True)
                os.set_inheritable(5, True)

            # Run nsbx-stage2 vmm inside a fresh user+mount+pid+net namespace (same as clone3).
            proc = subprocess.Popen(
                [
                    "unshare",
                    "--user",
                    "--map-root-user",
                    "--mount",
                    "--pid",
                    "--fork",
                    "--net",
                    str(self.bin_dir / "nsbx-stage2"),
                    "vmm",
                    "advprobe",
                ],
                pass_fds=(3, 4, 5),
                preexec_fn=setup_child,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            os.close(pty_slave)
            os.close(report_w)
            os.close(sync_r)
            os.close(spec_r)

            try:
                _, stderr = proc.communicate(timeout=10)
            finally:
                os.close(pty_master)
            report_data = os.read(report_r, 4096).decode("utf-8", errors="replace")
            os.close(report_r)

            result_file = tmp / "probe-result.json"
            self.assertTrue(
                result_file.exists(),
                f"probe VMM did not run (rc={proc.returncode}, report={report_data!r}, stderr={stderr!r})",
            )
            res = json.loads(result_file.read_text())

            self.assertFalse(
                res["fd3_writable"],
                f"VMM jail leaked writable fd 3 (supervisor report pipe) into VMM! report={report_data!r}",
            )
            self.assertFalse(
                res["vm_spec_writable"],
                f"VMM jail allowed VMM to overwrite /vm/spec! spec now={(tmp / 'spec').read_text()!r}",
            )
            self.assertFalse(
                res["root_writable"],
                "VMM jail left root filesystem '/' writable instead of remounting read-only!",
            )
            self.assertEqual(
                res.get("kvm_api_version"),
                12,
                f"VMM jail blocked ioctl(/dev/kvm, KVM_GET_API_VERSION) (missing Landlock AccessFs::IoctlDev on ABI>=5?): {res}",
            )
            self.assertFalse(
                res.get("stdin_isatty"),
                "VMM jail leaked host stdin/TTY on fd 0 instead of redirecting fd 0 to /dev/null! "
                "When supervisor runs on a TTY, Firecracker calls TCSETS2 on fd 0 and crashes with VmmObserverInit(Error(38)).",
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_guest_production_workspace_writable_and_collects_artifacts(self) -> None:
        """Design §3.5 & Test 18: in production mode (uid 1000), guest stage 2 must
        create collect prefixes and chown /workspace (and prefixes) to uid/gid 1000
        so the workload can write /workspace/out/x and have it collected."""
        res = boot_direct_firecracker_guest(
            [
                "python3",
                "-c",
                "open('/workspace/out/x', 'w').write('hello'); print('WROTE_OK')",
            ],
            production=True,
            collect_prefixes=["out"],
        )
        self.assertIn(
            "WROTE_OK",
            res["stdout"],
            f"production uid-1000 guest workload could not write /workspace/out/x!\n"
            f"stdout={res['stdout']!r}\nstderr={res['stderr']!r}\nstatus={res['status_parsed']!r}",
        )
        exits = [r for r in res["status_parsed"] if "exit" in r]
        self.assertTrue(exits, f"no exit record: {res['status_parsed']}")
        self.assertEqual(exits[-1]["exit"], 0, f"exit record: {exits[-1]}")
        arts = {a["path"]: a for a in exits[-1].get("artifacts", [])}
        self.assertIn("out/x", arts, f"artifact out/x not collected: {exits[-1]}")

    def test_guest_tmpfs_mounts_enforce_nosuid_nodev_noexec(self) -> None:
        """Design §3.5 & V4: guest tmpfs mounts (/workspace with workspace_exec=false,
        /tmp, /dev/shm) must enforce nosuid, nodev, and noexec."""
        res = boot_direct_firecracker_guest(
            ["python3", "-c", "print(open('/proc/self/mountinfo').read())"],
            production=False,
        )
        mounts: dict[str, list[str]] = {}
        for line in res["stdout"].splitlines():
            parts = line.split()
            if len(parts) >= 6:
                mounts[parts[4]] = parts[5].split(",")
        for mp in ("/workspace", "/tmp", "/dev/shm"):
            self.assertIn(mp, mounts, f"mountpoint {mp} missing from mountinfo:\n{res['stdout']}")
            opts = set(mounts[mp])
            for flag in ("nosuid", "nodev", "noexec"):
                self.assertIn(
                    flag,
                    opts,
                    f"guest mount {mp} is missing {flag}! mount opts={sorted(opts)}",
                )

    def test_guest_signaled_workload_not_reported_as_exit_99(self) -> None:
        """Design §3.6: a workload killed by a signal (e.g. SIGKILL) must NOT be reported
        as a normal exit with exit=99 (which causes supervisor finish_vm to return Exited(99)
        instead of Signaled)."""
        res = boot_direct_firecracker_guest(
            ["python3", "-c", "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"],
            production=False,
        )
        exits = [r for r in res["status_parsed"] if "exit" in r or "signal" in r]
        self.assertTrue(exits, f"no exit record: {res['status_parsed']}")
        rec = exits[-1]
        self.assertEqual(rec.get("signal"), 9, f"expected signal 9: {rec}")
        self.assertIsNone(
            rec.get("exit"),
            f"signaled workload was given fake exit code {rec.get('exit')!r} in {rec}",
        )

    def test_guest_forwards_term_control_byte_to_workload(self) -> None:
        """Design §2.9 & §3.5 step 7: writing control byte 0x01 on the status vsock
        connection must cause guest PID 1 to forward SIGTERM to the workload's process group."""
        script = (
            "import signal, sys, time; "
            "signal.signal(signal.SIGTERM, lambda s, f: (print('GOT_SIGTERM', flush=True), sys.exit(0))); "
            "time.sleep(10)"
        )
        res = boot_direct_firecracker_guest(
            ["python3", "-c", script],
            production=False,
            send_term_after=0.3,
            timeout=5.0,
        )
        self.assertIn(
            "GOT_SIGTERM",
            res["stdout"],
            f"guest PID 1 ignored control byte 0x01 and never forwarded SIGTERM!\n"
            f"stdout={res['stdout']!r} stderr={res['stderr']!r} status={res['status_parsed']!r}",
        )

    def test_guest_perf_event_open_killed_by_seccomp(self) -> None:
        """Design §2.4, Test 11 & round-2 ruling: since PERF_EVENTS=y on x86_64,
        a guest workload invoking perf_event_open (syscall 298) must be killed by
        seccomp (SIGSYS = 31)."""
        # Build a tiny guest erofs image containing nsbx-stage2, the repo's real
        # policy/seccomp/*.toml, and a minimal C binary that calls perf_event_open(2).
        expr = f"""
        let
          flake = builtins.getFlake "{REPO_ROOT}";
          pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
          nsbx = flake.packages.x86_64-linux.nsbx;
          probe = pkgs.runCommand "perf-probe" {{ nativeBuildInputs = [ pkgs.stdenv.cc ]; }} ''
            mkdir -p $out/bin
            cat > probe.c <<'EOF'
            #include <unistd.h>
            #include <sys/syscall.h>
            int main(void) {{
              syscall(SYS_perf_event_open, 0, 0, -1, -1, 0);
              return 0;
            }}
            EOF
            cc -O2 probe.c -o $out/bin/perf-probe
          '';
          info = pkgs.closureInfo {{ rootPaths = [ probe nsbx ]; }};
          image = pkgs.runCommand "perf-probe-guest.erofs" {{ nativeBuildInputs = [ pkgs.erofs-utils ]; }} ''
            root=$TMPDIR/root
            mkdir -p "$root"
            for p in $(cat ${{info}}/store-paths); do
              mkdir -p "$root/$(dirname "$p")"
              cp -a "$p" "$root/$p"
            done
            ln -s ${{nsbx}}/bin/nsbx-stage2 "$root/init"
            ln -s ${{probe}}/bin "$root/bin"
            mkdir -p "$root/etc/nsbx/seccomp" "$root/dev" "$root/proc" "$root/sys" \
              "$root/tmp" "$root/workspace" "$root/dev/shm" "$root/.nsbx/cg"
            cp ${{flake}}/policy/seccomp/*.toml "$root/etc/nsbx/seccomp/"
            mkfs.erofs -T 0 -U 00000000-0000-0000-0000-000000000000 --quiet "$out" "$root"
          '';
        in pkgs.runCommand "perf-probe-bundle" {{}} ''
          mkdir -p $out
          ln -s ${{probe}} $out/env
          ln -s ${{image}} $out/image.erofs
          cp ${{info}}/store-paths $out/store-paths
        ''
        """
        build = subprocess.run(
            ["nix", "build", "--impure", "--no-link", "--print-out-paths", "--expr", expr],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(build.returncode, 0, f"failed to build perf-probe bundle: {build.stderr}")
        bundle = Path(build.stdout.strip().splitlines()[-1])

        res = boot_direct_firecracker_guest(
            ["perf-probe"],
            production=False,
            image_override=bundle / "image.erofs",
            env_override=str((bundle / "env").resolve()),
            closure_override=[p for p in (bundle / "store-paths").read_text().splitlines() if p],
        )
        exits = [r for r in res["status_parsed"] if "exit" in r or "signal" in r]
        self.assertTrue(exits, f"no exit record: {res['status_parsed']}")
        self.assertEqual(
            exits[-1].get("signal"),
            31,
            f"expected SIGSYS (31) for perf_event_open in guest, got: {exits[-1]}",
        )


if __name__ == "__main__":
    unittest.main()
