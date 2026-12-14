"""Adversarial tests for nsbx-supervisor microVM default-off, startup checks, policy tying, and VM launch."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import (
    FT_ACCEPTED,
    FT_EXITED,
    FT_HELLO,
    FT_HELLO_ACK,
    FT_OUTPUT,
    FT_REJECTED,
    FT_STARTED,
    FT_SUBMIT,
    REPO_ROOT,
    build_dev_binaries,
    encode_json_frame,
    make_minimal_etc,
    nix_build_out,
    python_runtime_dir,
    recv_frame,
    start_supervisor,
    stop_supervisor,
)


class SupervisorMicrovmTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bin_dir = build_dev_binaries()

    def test_default_off_rejects_microvm_profile_without_vm_runtime(self) -> None:
        """Design V1 & Test 3: with --microvm off (and no microVM --runtime passed),
        submitting to python-compute-vm must return Rejected{unsupported_feature, field: backend},
        not crash with 'no --runtime for python-compute-vm'."""
        tmp = Path(tempfile.mkdtemp(prefix="nsbx-adv-v1-", dir="/tmp"))
        try:
            etc = make_minimal_etc(tmp)
            principals = tmp / "principals.json"
            principals.write_text(
                json.dumps([{"id": "agent-a", "profiles": ["python-compute", "python-compute-vm"]}])
            )
            sock_path = tmp / "s.sock"
            log_path = tmp / "sup.log"
            proc = start_supervisor(
                self.bin_dir,
                [
                    "--policy",
                    str(REPO_ROOT / "policy" / "profiles"),
                    "--seccomp",
                    str(REPO_ROOT / "policy" / "seccomp"),
                    "--principals",
                    str(principals),
                    "--etc",
                    str(etc),
                    "--runtime",
                    f"python-compute={python_runtime_dir()}",
                ],
                sock_path,
                log_path,
            )
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.connect(str(sock_path))
                    s.sendall(encode_json_frame(FT_HELLO, {"proto": [1], "client": "adv"}))
                    ftype, payload = recv_frame(s)
                    self.assertEqual(ftype, FT_HELLO_ACK)
                    ack = json.loads(payload)
                    self.assertIs(ack["features"]["microvm"], False)

                    req = {"profile": "python-compute-vm", "argv": ["python3", "-c", "print(1)"]}
                    req_hash = hashlib.sha256(json.dumps(req, sort_keys=True).encode()).hexdigest()
                    s.sendall(
                        encode_json_frame(
                            FT_SUBMIT,
                            {
                                "job_id": str(uuid.uuid4()),
                                "request_hash": req_hash,
                                "principal": "agent-a",
                                "request": req,
                            },
                        )
                    )
                    try:
                        ftype, payload = recv_frame(s, timeout=5.0)
                    except EOFError as exc:
                        self.fail(
                            "supervisor dropped the connection instead of sending Rejected{unsupported_feature}; "
                            f"log:\n{log_path.read_text(errors='replace')}\n({exc})"
                        )
                    self.assertEqual(
                        ftype,
                        FT_REJECTED,
                        f"expected Rejected frame, got type={ftype:#x} payload={payload!r}",
                    )
                    rej = json.loads(payload)
                    self.assertEqual(rej["error"]["code"], "unsupported_feature")
                    self.assertEqual(rej["error"]["field"], "backend")
                    self.assertEqual(rej["error"]["requested"], "microvm")
            finally:
                stop_supervisor(proc, sock_path)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_check_microvm_rejects_missing_symlink_and_bad_mode_vm_dir(self) -> None:
        """Design §2.5, §3.2 & Test 14: `--check --microvm` must run the host microVM
        checks (vm-dir existence, non-symlink, mode 0700, KVM) and refuse to succeed
        when --vm-dir is missing, a symlink, or mode 0755."""
        tmp = Path(tempfile.mkdtemp(prefix="nsbx-adv-chk-", dir="/tmp"))
        try:
            missing = tmp / "does-not-exist"
            bad_mode = tmp / "mode755"
            bad_mode.mkdir(mode=0o755)
            os.chmod(bad_mode, 0o755)
            real_dir = tmp / "real700"
            real_dir.mkdir(mode=0o700)
            os.chmod(real_dir, 0o700)
            link_dir = tmp / "symlink-vm-dir"
            os.symlink(real_dir, link_dir)

            for label, vm_dir in [
                ("missing", missing),
                ("mode-0755", bad_mode),
                ("symlink", link_dir),
            ]:
                res = subprocess.run(
                    [
                        str(self.bin_dir / "nsbx-supervisor"),
                        "--check",
                        "--microvm",
                        "--vm-dir",
                        str(vm_dir),
                        "--vcpus-max",
                        "2",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(
                    res.returncode,
                    0,
                    f"--check --microvm succeeded for {label} vm-dir ({vm_dir}): "
                    f"stdout={res.stdout!r} stderr={res.stderr!r}",
                )
                self.assertIn(
                    "vm-dir",
                    res.stderr,
                    f"--check --microvm error did not name --vm-dir for {label}: {res.stderr!r}",
                )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_tie_runtime_rejects_tampered_image_sha256(self) -> None:
        """Design V5, §2.3, §3.2 step 4, Tests 9 & 15: supervisor must recompute
        kernel_sha256 and image_sha256 against the files on disk and refuse to start
        when image_sha256 does not match the actual erofs image."""
        # Build a valid /nix/store runtime whose policy.json has a flipped image_sha256.
        expr = f"""
        let
          flake = builtins.getFlake "{REPO_ROOT}";
          pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
          realRt = flake.packages.x86_64-linux.python-compute-vm;
        in pkgs.runCommand "tampered-vm-runtime" {{ nativeBuildInputs = [ pkgs.jq ]; }} ''
          mkdir -p $out
          ln -s $(readlink -f ${{realRt}}/env) $out/env
          ln -s $(readlink -f ${{realRt}}/etc) $out/etc
          cp ${{realRt}}/store-paths $out/store-paths
          cp ${{realRt}}/profile.toml $out/profile.toml
          jq --arg rt "$out" '.runtime = $rt | .vm.image_sha256 = ("0" * 64)' ${{realRt}}/policy.json > $out/policy.json
        ''
        """
        build = subprocess.run(
            ["nix", "build", "--impure", "--no-link", "--print-out-paths", "--expr", expr],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(build.returncode, 0, f"failed to build tampered fixture: {build.stderr}")
        tampered_rt = Path(build.stdout.strip().splitlines()[-1])

        tmp = Path(tempfile.mkdtemp(prefix="nsbx-adv-tamper-", dir="/tmp"))
        try:
            vm_dir = tmp / "vm"
            vm_dir.mkdir(mode=0o700)
            os.chmod(vm_dir, 0o700)
            principals = tmp / "principals.json"
            principals.write_text(json.dumps([{"id": "agent-a", "profiles": ["python-compute-vm"]}]))
            sock_path = tmp / "s.sock"
            log_path = tmp / "sup.log"
            etc_path = (tampered_rt / "etc").resolve()

            log_f = log_path.open("wb")
            proc = subprocess.Popen(
                [
                    "systemd-run",
                    "--user",
                    "--scope",
                    "-p",
                    "Delegate=yes",
                    "--setenv=NSBX_DELEGATED=1",
                    "--",
                    str(self.bin_dir / "nsbx-supervisor"),
                    "--socket",
                    str(sock_path),
                    "--policy",
                    str(REPO_ROOT / "policy" / "profiles"),
                    "--seccomp",
                    str(REPO_ROOT / "policy" / "seccomp"),
                    "--principals",
                    str(principals),
                    "--etc",
                    str(etc_path),
                    "--runtime",
                    f"python-compute-vm={tampered_rt}",
                    "--microvm",
                    "--vm-dir",
                    str(vm_dir),
                    "--vcpus-max",
                    "2",
                ],
                stdout=log_f,
                stderr=subprocess.STDOUT,
            )
            log_f.close()
            try:
                try:
                    # Unoptimized debug-build SHA-256 of the ~150 MiB erofs image
                    # takes several seconds; allow enough time before concluding it started.
                    rc = proc.wait(timeout=20.0)
                except subprocess.TimeoutExpired:
                    stop_supervisor(proc, sock_path)
                    self.fail(
                        "nsbx-supervisor --microvm STARTED AND ACCEPTED a policy.json with a tampered "
                        f"image_sha256 (0000...0000)! log:\n{log_path.read_text(errors='replace')}"
                    )
                self.assertNotEqual(rc, 0)
                log_text = log_path.read_text(errors="replace")
                self.assertIn(
                    "image_sha256",
                    log_text,
                    f"supervisor exited {rc} without naming image_sha256:\n{log_text}",
                )
            finally:
                stop_supervisor(proc, sock_path)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_microvm_supervisor_runs_job_end_to_end_and_cleans_up(self) -> None:
        """Design V2, V7 & Test 17: real nsbx-supervisor --microvm must boot a Firecracker
        guest for python-compute-vm, return stdout '1\\n' with backend='microvm', and leave
        no leftover vm-* directories."""
        vm_rt = nix_build_out(".#python-compute-vm")
        tmp = Path(tempfile.mkdtemp(prefix="nsbx-adv-e2e-", dir="/tmp"))
        try:
            vm_dir = tmp / "vm"
            vm_dir.mkdir(mode=0o700)
            os.chmod(vm_dir, 0o700)
            principals = tmp / "principals.json"
            principals.write_text(json.dumps([{"id": "agent-a", "profiles": ["python-compute-vm"]}]))
            sock_path = tmp / "s.sock"
            log_path = tmp / "sup.log"
            etc_path = (vm_rt / "etc").resolve()

            proc = start_supervisor(
                self.bin_dir,
                [
                    "--policy",
                    str(REPO_ROOT / "policy" / "profiles"),
                    "--seccomp",
                    str(REPO_ROOT / "policy" / "seccomp"),
                    "--principals",
                    str(principals),
                    "--etc",
                    str(etc_path),
                    "--runtime",
                    f"python-compute-vm={vm_rt}",
                    "--microvm",
                    "--vm-dir",
                    str(vm_dir),
                    "--vcpus-max",
                    "2",
                ],
                sock_path,
                log_path,
            )
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.connect(str(sock_path))
                    s.sendall(encode_json_frame(FT_HELLO, {"proto": [1], "client": "adv"}))
                    ftype, payload = recv_frame(s)
                    self.assertEqual(ftype, FT_HELLO_ACK)
                    self.assertIs(json.loads(payload)["features"]["microvm"], True)

                    req = {"profile": "python-compute-vm", "argv": ["python3", "-c", "print(1)"]}
                    req_hash = hashlib.sha256(json.dumps(req, sort_keys=True).encode()).hexdigest()
                    s.sendall(
                        encode_json_frame(
                            FT_SUBMIT,
                            {
                                "job_id": str(uuid.uuid4()),
                                "request_hash": req_hash,
                                "principal": "agent-a",
                                "request": req,
                            },
                        )
                    )

                    got_accepted = False
                    got_started = False
                    stdout = bytearray()
                    exited: dict[str, object] | None = None
                    while exited is None:
                        try:
                            ftype, payload = recv_frame(s, timeout=15.0)
                        except (EOFError, TimeoutError) as exc:
                            leftovers = list(vm_dir.iterdir())
                            self.fail(
                                f"microVM job failed before Exited ({exc}); "
                                f"leftover vm-dir entries: {leftovers}\n"
                                f"supervisor log:\n{log_path.read_text(errors='replace')}"
                            )
                        if ftype == FT_ACCEPTED:
                            got_accepted = True
                        elif ftype == FT_STARTED:
                            got_started = True
                        elif ftype == FT_OUTPUT:
                            # job_id[16] | stream u8 | seq u64 BE | data
                            if payload[16] == 1:
                                stdout.extend(payload[25:])
                        elif ftype == FT_EXITED:
                            exited = json.loads(payload)
                        else:
                            self.fail(f"unexpected frame type={ftype:#x} payload={payload!r}")

                    self.assertTrue(got_accepted, "missing Accepted frame")
                    self.assertTrue(got_started, "missing Started frame")
                    self.assertEqual(exited["reason"], "exited", f"exited={exited}")
                    self.assertEqual(exited["exit_code"], 0, f"exited={exited}")
                    self.assertEqual(exited["backend"], "microvm", f"exited={exited}")
                    self.assertEqual(stdout.decode(), "1\n")
                    self.assertEqual(list(vm_dir.iterdir()), [], "vm-dir had leftover job dirs")
            finally:
                stop_supervisor(proc, sock_path)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_microvm_low_workload_pids_does_not_starve_host_vmm(self) -> None:
        """Design §3.3 step 2: host VMM cgroup must use pids.max = 64, NOT the
        workload's narrowed effective limits.pids (which belongs only to the guest
        workload cgroup). Narrowing limits.pids to 2 must still boot Firecracker."""
        vm_rt = nix_build_out(".#python-compute-vm")
        tmp = Path(tempfile.mkdtemp(prefix="nsbx-adv-pids-", dir="/tmp"))
        try:
            vm_dir = tmp / "vm"
            vm_dir.mkdir(mode=0o700)
            os.chmod(vm_dir, 0o700)
            principals = tmp / "principals.json"
            principals.write_text(json.dumps([{"id": "agent-a", "profiles": ["python-compute-vm"]}]))
            sock_path = tmp / "s.sock"
            log_path = tmp / "sup.log"
            etc_path = (vm_rt / "etc").resolve()

            proc = start_supervisor(
                self.bin_dir,
                [
                    "--policy",
                    str(REPO_ROOT / "policy" / "profiles"),
                    "--seccomp",
                    str(REPO_ROOT / "policy" / "seccomp"),
                    "--principals",
                    str(principals),
                    "--etc",
                    str(etc_path),
                    "--runtime",
                    f"python-compute-vm={vm_rt}",
                    "--microvm",
                    "--vm-dir",
                    str(vm_dir),
                    "--vcpus-max",
                    "2",
                ],
                sock_path,
                log_path,
            )
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.connect(str(sock_path))
                    s.sendall(encode_json_frame(FT_HELLO, {"proto": [1], "client": "adv"}))
                    recv_frame(s)

                    req = {
                        "profile": "python-compute-vm",
                        "argv": ["python3", "-c", "print(42)"],
                        "limits": {"pids": 2},
                    }
                    req_hash = hashlib.sha256(json.dumps(req, sort_keys=True).encode()).hexdigest()
                    s.sendall(
                        encode_json_frame(
                            FT_SUBMIT,
                            {
                                "job_id": str(uuid.uuid4()),
                                "request_hash": req_hash,
                                "principal": "agent-a",
                                "request": req,
                            },
                        )
                    )
                    stdout = bytearray()
                    exited = None
                    while exited is None:
                        try:
                            ftype, payload = recv_frame(s, timeout=15.0)
                        except (EOFError, TimeoutError) as exc:
                            self.fail(
                                f"microVM job with limits.pids=2 failed ({exc}); "
                                f"log:\n{log_path.read_text(errors='replace')}"
                            )
                        if ftype == FT_OUTPUT and payload[16] == 1:
                            stdout.extend(payload[25:])
                        elif ftype == FT_EXITED:
                            exited = json.loads(payload)
                    self.assertEqual(exited["reason"], "exited", f"exited={exited}")
                    self.assertEqual(exited["exit_code"], 0)
                    self.assertEqual(stdout.decode(), "42\n")
            finally:
                stop_supervisor(proc, sock_path)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_supervisor_enforces_cpu_budget_limit(self) -> None:
        """Design §3.6 & Test 29: a busy loop exceeding limits.cpu_ms must terminate
        with reason='cpu_budget' before wall_ms expires, not run until wall_timeout."""
        tmp = Path(tempfile.mkdtemp(prefix="nsbx-adv-cpu-", dir="/tmp"))
        try:
            etc = make_minimal_etc(tmp)
            principals = tmp / "principals.json"
            principals.write_text(
                json.dumps([{"id": "agent-a", "profiles": ["python-compute"]}])
            )
            sock_path = tmp / "s.sock"
            log_path = tmp / "sup.log"
            proc = start_supervisor(
                self.bin_dir,
                [
                    "--policy",
                    str(REPO_ROOT / "policy" / "profiles"),
                    "--seccomp",
                    str(REPO_ROOT / "policy" / "seccomp"),
                    "--principals",
                    str(principals),
                    "--etc",
                    str(etc),
                    "--runtime",
                    f"python-compute={python_runtime_dir()}",
                ],
                sock_path,
                log_path,
            )
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.connect(str(sock_path))
                    s.sendall(encode_json_frame(FT_HELLO, {"proto": [1], "client": "adv"}))
                    ftype, _ = recv_frame(s)
                    self.assertEqual(ftype, FT_HELLO_ACK)

                    req = {
                        "profile": "python-compute",
                        "argv": ["python3", "-c", "while True: pass"],
                        "limits": {"cpu_ms": 200, "wall_ms": 4000},
                    }
                    req_hash = hashlib.sha256(json.dumps(req, sort_keys=True).encode()).hexdigest()
                    s.sendall(
                        encode_json_frame(
                            FT_SUBMIT,
                            {
                                "job_id": str(uuid.uuid4()),
                                "request_hash": req_hash,
                                "principal": "agent-a",
                                "request": req,
                            },
                        )
                    )
                    exited = None
                    while exited is None:
                        ftype, payload = recv_frame(s, timeout=10.0)
                        if ftype == FT_EXITED:
                            exited = json.loads(payload)
                    self.assertEqual(
                        exited["reason"],
                        "cpu_budget",
                        f"expected cpu_budget for busy loop exceeding cpu_ms=200 (wall_ms=4000), got: {exited}",
                    )
            finally:
                stop_supervisor(proc, sock_path)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_microvm_boot_timeout_emits_setup_failed_boot(self) -> None:
        """Design §3.3 step 7, §3.8 & Test 35: when a microVM hangs during boot and
        exceeds boot_timeout_ms, the supervisor must tear down cleanly and emit
        Exited{reason='setup_failed', stage='boot'} instead of dropping the connection."""
        # Build a valid /nix/store microVM runtime whose erofs /init sleeps forever
        # without connecting vsock, with matching image_sha256 in policy.json.
        expr = f"""
        let
          flake = builtins.getFlake "{REPO_ROOT}";
          pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
          realRt = flake.packages.x86_64-linux.python-compute-vm;
          hangInit = pkgs.runCommand "hang-init" {{ nativeBuildInputs = [ pkgs.stdenv.cc ]; }} ''
            cat > init.c <<'EOF'
            void _start(void) {{
              for (;;) {{
                __asm__ volatile("syscall" :: "a"(34) : "rcx", "r11", "memory");
              }}
            }}
            EOF
            cc -O2 -nostdlib -static init.c -o $out
          '';
          hangImg = pkgs.runCommand "hang-guest.erofs" {{ nativeBuildInputs = [ pkgs.erofs-utils ]; }} ''
            root=$TMPDIR/root
            mkdir -p "$root/dev" "$root/proc" "$root/sys"
            cp ${{hangInit}} "$root/init"
            chmod 0755 "$root/init"
            mkfs.erofs -T 0 -U 00000000-0000-0000-0000-000000000000 --quiet "$out" "$root"
          '';
        in pkgs.runCommand "hang-vm-runtime" {{ nativeBuildInputs = [ pkgs.jq ]; }} ''
          mkdir -p $out
          ln -s $(readlink -f ${{realRt}}/env) $out/env
          ln -s $(readlink -f ${{realRt}}/etc) $out/etc
          cp ${{realRt}}/store-paths $out/store-paths
          cp ${{realRt}}/profile.toml $out/profile.toml
          img_sha=$(sha256sum ${{hangImg}} | cut -d' ' -f1)
          jq --arg rt "$out" --arg img "${{hangImg}}" --arg sha "$img_sha" \
            '.runtime = $rt | .vm.image = $img | .vm.image_sha256 = $sha' \
            ${{realRt}}/policy.json > $out/policy.json
        ''
        """
        build = subprocess.run(
            ["nix", "build", "--impure", "--no-link", "--print-out-paths", "--expr", expr],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(build.returncode, 0, f"failed to build hang-boot fixture: {build.stderr}")
        hang_rt = Path(build.stdout.strip().splitlines()[-1])

        tmp = Path(tempfile.mkdtemp(prefix="nsbx-adv-boottimeout-", dir="/tmp"))
        try:
            profiles_dir = tmp / "profiles"
            profiles_dir.mkdir()
            profile_text = (REPO_ROOT / "policy" / "profiles" / "python-compute-vm.toml").read_text()
            profile_text = profile_text.replace("boot_timeout_ms = 10_000", "boot_timeout_ms = 800")
            (profiles_dir / "python-compute-vm.toml").write_text(profile_text)

            vm_dir = tmp / "vm"
            vm_dir.mkdir(mode=0o700)
            os.chmod(vm_dir, 0o700)
            principals = tmp / "principals.json"
            principals.write_text(json.dumps([{"id": "agent-a", "profiles": ["python-compute-vm"]}]))
            sock_path = tmp / "s.sock"
            log_path = tmp / "sup.log"
            etc_path = (hang_rt / "etc").resolve()

            proc = start_supervisor(
                self.bin_dir,
                [
                    "--policy",
                    str(profiles_dir),
                    "--seccomp",
                    str(REPO_ROOT / "policy" / "seccomp"),
                    "--principals",
                    str(principals),
                    "--etc",
                    str(etc_path),
                    "--runtime",
                    f"python-compute-vm={hang_rt}",
                    "--microvm",
                    "--vm-dir",
                    str(vm_dir),
                    "--vcpus-max",
                    "2",
                ],
                sock_path,
                log_path,
                wait_timeout=20.0,
            )
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.connect(str(sock_path))
                    s.sendall(encode_json_frame(FT_HELLO, {"proto": [1], "client": "adv"}))
                    ftype, _ = recv_frame(s)
                    self.assertEqual(ftype, FT_HELLO_ACK)

                    req = {"profile": "python-compute-vm", "argv": ["python3", "-c", "print(1)"]}
                    req_hash = hashlib.sha256(json.dumps(req, sort_keys=True).encode()).hexdigest()
                    s.sendall(
                        encode_json_frame(
                            FT_SUBMIT,
                            {
                                "job_id": str(uuid.uuid4()),
                                "request_hash": req_hash,
                                "principal": "agent-a",
                                "request": req,
                            },
                        )
                    )
                    exited = None
                    while exited is None:
                        try:
                            ftype, payload = recv_frame(s, timeout=8.0)
                        except (EOFError, TimeoutError) as exc:
                            self.fail(
                                f"supervisor dropped connection instead of emitting Exited{{setup_failed, stage='boot'}} ({exc}); "
                                f"log:\n{log_path.read_text(errors='replace')}"
                            )
                        if ftype == FT_EXITED:
                            exited = json.loads(payload)
                    self.assertEqual(exited["reason"], "setup_failed", f"exited={exited}")
                    self.assertEqual(exited["stage"], "boot", f"exited={exited}")
                    self.assertEqual(list(vm_dir.iterdir()), [], "vm-dir had leftover job dirs")
                    # Design §3.3 steps 4 & 7 undo: `cgroup.kill, reap`. Verify no zombie child
                    # was left unreaped under nsbx-supervisor after boot timeout.
                    sup_pid = int(sock_path.with_suffix(".pid").read_text().strip())
                    zombies = []
                    for entry in Path("/proc").iterdir():
                        if not entry.name.isdigit():
                            continue
                        try:
                            stat = (entry / "stat").read_text()
                            rparen = stat.rfind(")")
                            comm = stat[stat.find("(") + 1 : rparen]
                            fields = stat[rparen + 2 :].split()
                            state, ppid = fields[0], int(fields[1])
                            if ppid == sup_pid and state == "Z":
                                zombies.append((int(entry.name), comm))
                        except OSError:
                            continue
                    self.assertEqual(
                        zombies,
                        [],
                        f"nsbx-supervisor (pid {sup_pid}) leaked unreaped zombie VMM child after boot timeout "
                        f"(missing wait_pidfd on running.pidfd): {zombies}",
                    )
            finally:
                stop_supervisor(proc, sock_path)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_disconnect_with_full_warden_pipe_does_not_deadlock_supervisor(self) -> None:
        """Design §3.7 & Test 19/32: if a client disconnects mid-job while the workload has
        exhausted the initial credit window and filled the warden->supervisor stdout pipe,
        `release()` must close the output pipes (or kill warden) before `wait_pidfd(warden)`,
        otherwise the single-threaded supervisor permanently deadlocks."""
        vm_rt = nix_build_out(".#python-compute-vm")
        etc_path = (vm_rt / "etc").resolve()
        tmp = Path(tempfile.mkdtemp(prefix="nsbx-adv-deadlock-", dir="/tmp"))
        try:
            vm_dir = tmp / "vm"
            vm_dir.mkdir(mode=0o700)
            os.chmod(vm_dir, 0o700)
            principals = tmp / "principals.json"
            principals.write_text(json.dumps([{"id": "agent-a", "profiles": ["python-compute-vm"]}]))
            sock_path = tmp / "s.sock"
            log_path = tmp / "sup.log"

            proc = start_supervisor(
                self.bin_dir,
                [
                    "--policy",
                    str(REPO_ROOT / "policy" / "profiles"),
                    "--seccomp",
                    str(REPO_ROOT / "policy" / "seccomp"),
                    "--principals",
                    str(principals),
                    "--etc",
                    str(etc_path),
                    "--runtime",
                    f"python-compute-vm={vm_rt}",
                    "--microvm",
                    "--vm-dir",
                    str(vm_dir),
                    "--vcpus-max",
                    "2",
                ],
                sock_path,
                log_path,
                wait_timeout=20.0,
            )
            try:
                # Client 1: submit a job that writes 512 KiB to stdout without sending any
                # Credit frames. Supervisor drains 16 KiB (INITIAL_WINDOW), stops reading
                # job.box_.stdout, and nsbx-warden blocks in write(STDOUT_OUT) once the 64 KiB
                # kernel pipe buffer fills.
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s1:
                    s1.connect(str(sock_path))
                    s1.sendall(encode_json_frame(FT_HELLO, {"proto": [1], "client": "adv-1"}))
                    ftype, _ = recv_frame(s1)
                    self.assertEqual(ftype, FT_HELLO_ACK)

                    req = {
                        "profile": "python-compute-vm",
                        "argv": [
                            "python3",
                            "-c",
                            "import sys, time; sys.stdout.write('A' * 524288); sys.stdout.flush(); time.sleep(30)",
                        ],
                    }
                    req_hash = hashlib.sha256(json.dumps(req, sort_keys=True).encode()).hexdigest()
                    s1.sendall(
                        encode_json_frame(
                            FT_SUBMIT,
                            {
                                "job_id": str(uuid.uuid4()),
                                "request_hash": req_hash,
                                "principal": "agent-a",
                                "request": req,
                            },
                        )
                    )
                    received_output = 0
                    deadline = time.monotonic() + 15.0
                    while received_output < 16384 and time.monotonic() < deadline:
                        ftype, payload = recv_frame(s1, timeout=5.0)
                        if ftype == FT_OUTPUT:
                            received_output += len(payload) - 25
                    self.assertGreaterEqual(
                        received_output,
                        16384,
                        "expected to exhaust initial 16 KiB credit window before disconnect",
                    )
                    # Give warden a beat to fill the 64 KiB pipe and block on write(STDOUT_OUT).
                    time.sleep(0.3)
                # s1 is now closed! Supervisor enters release(job).

                # Client 2: supervisor must finish teardown and accept a new connection promptly.
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s2:
                    s2.settimeout(5.0)
                    s2.connect(str(sock_path))
                    s2.sendall(encode_json_frame(FT_HELLO, {"proto": [1], "client": "adv-2"}))
                    try:
                        ftype, _ = recv_frame(s2, timeout=5.0)
                    except (TimeoutError, socket.timeout) as exc:
                        self.fail(
                            f"nsbx-supervisor permanently deadlocked in release() after client disconnect "
                            f"with full warden output pipe ({exc}); log:\n"
                            f"{log_path.read_text(errors='replace')}"
                        )
                    self.assertEqual(ftype, FT_HELLO_ACK)
            finally:
                stop_supervisor(proc, sock_path)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
