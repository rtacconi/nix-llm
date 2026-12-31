"""Adversarial tests for nsbx-warden --vm seccomp, output_limit enforcement, and TB4 validation."""

from __future__ import annotations

import os
import select
import subprocess
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import build_dev_binaries


def _spawn_warden_vm(
    bin_dir: os.PathLike[str], cap: int
) -> tuple[subprocess.Popen[bytes], dict[str, int]]:
    out_in_r, out_in_w = os.pipe()
    err_in_r, err_in_w = os.pipe()
    out_out_r, out_out_w = os.pipe()
    err_out_r, err_out_w = os.pipe()
    st_in_r, st_in_w = os.pipe()
    st_out_r, st_out_w = os.pipe()

    def install_fds() -> None:
        os.dup2(out_in_r, 4)
        os.dup2(err_in_r, 5)
        os.dup2(out_out_w, 6)
        os.dup2(err_out_w, 7)
        os.dup2(st_in_r, 8)
        os.dup2(st_out_w, 9)
        for fd in (4, 5, 6, 7, 8, 9):
            os.set_inheritable(fd, True)

    proc = subprocess.Popen(
        [os.path.join(bin_dir, "nsbx-warden"), str(cap), "--vm"],
        pass_fds=(4, 5, 6, 7, 8, 9),
        preexec_fn=install_fds,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    for fd in (out_in_r, err_in_r, out_out_w, err_out_w, st_in_r, st_out_w):
        os.close(fd)

    fds = {
        "out_in_w": out_in_w,
        "err_in_w": err_in_w,
        "out_out_r": out_out_r,
        "err_out_r": err_out_r,
        "st_in_w": st_in_w,
        "st_out_r": st_out_r,
    }
    return proc, fds


def _cleanup(proc: subprocess.Popen[bytes], fds: dict[str, int]) -> bytes:
    for fd in fds.values():
        try:
            os.close(fd)
        except OSError:
            pass
    if proc.poll() is None:
        proc.kill()
    _, err = proc.communicate(timeout=3)
    return err


class WardenVmTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bin_dir = build_dev_binaries()

    def test_warden_vm_forwards_valid_session_without_seccomp_panic(self) -> None:
        """nsbx-warden --vm calls std::thread::sleep (clock_nanosleep), which is
        missing from allow_forwarding()'s seccomp allowlist (returning ENOSYS=38),
        causing Rust's std::thread::sleep to panic (exit 101) on its first loop tick."""
        proc, fds = _spawn_warden_vm(self.bin_dir, cap=1024)
        try:
            os.write(fds["st_in_w"], b'{"setup":true}\n')
            os.write(fds["out_in_w"], b"hello\n")
            os.write(
                fds["st_in_w"],
                b'{"exit":0,"oom":false,"memory_peak_bytes":100,"artifacts":[]}\n',
            )
            os.close(fds.pop("out_in_w"))
            os.close(fds.pop("err_in_w"))
            os.close(fds.pop("st_in_w"))

            rc = proc.wait(timeout=5)
            err = _cleanup(proc, fds)
            self.assertEqual(
                rc,
                0,
                f"nsbx-warden --vm crashed on valid input (rc={rc}):\n{err.decode(errors='replace')}",
            )
        finally:
            _cleanup(proc, fds)

    def test_warden_vm_closes_output_pipes_when_cap_exceeded(self) -> None:
        """Design §3.6 & Test 30: when stdout exceeds output_bytes while the guest's
        status socket is still open, nsbx-warden --vm must stay alive (not panic!)
        and close stdout/stderr output pipes (signaling EOF to the supervisor so it
        kills the VM with output_limit) instead of hanging until wall_timeout."""
        proc, fds = _spawn_warden_vm(self.bin_dir, cap=16)
        try:
            os.write(fds["st_in_w"], b'{"setup":true}\n')
            os.write(fds["out_in_w"], b"A" * 128)

            received = bytearray()
            out_eof = False
            err_eof = False
            for _ in range(40):
                rlist = []
                if not out_eof:
                    rlist.append(fds["out_out_r"])
                if not err_eof:
                    rlist.append(fds["err_out_r"])
                if not rlist:
                    break
                ready, _, _ = select.select(rlist, [], [], 0.05)
                for fd in ready:
                    chunk = os.read(fd, 4096)
                    if not chunk:
                        if fd == fds["out_out_r"]:
                            out_eof = True
                        else:
                            err_eof = True
                    elif fd == fds["out_out_r"]:
                        received.extend(chunk)

            time.sleep(0.05)
            rc = proc.poll()
            self.assertIsNone(
                rc,
                f"nsbx-warden --vm crashed (rc={rc}) instead of staying alive and closing output pipes! "
                f"stderr={_cleanup(proc, fds).decode(errors='replace')}",
            )
            self.assertEqual(len(received), 16, f"expected 16 capped bytes, got {len(received)}")
            self.assertTrue(
                out_eof and err_eof,
                f"nsbx-warden --vm did not close stdout/stderr pipes after hitting cap=16 "
                f"(out_eof={out_eof}, err_eof={err_eof}); supervisor will never trigger output_limit!",
            )
        finally:
            _cleanup(proc, fds)

    def test_warden_vm_rejects_malformed_and_duplicate_exit_records(self) -> None:
        """Design TB4 (§2.9), §3.8 & Test 38: the warden (not the supervisor) parses
        untrusted guest bytes. Malformed non-JSON status lines, double exit records,
        and frames after exit must NOT be forwarded to the supervisor."""
        cases = [
            (
                "malformed-non-json",
                b"NOT VALID JSON AT ALL\n",
                b"NOT VALID JSON",
            ),
            (
                "double-exit-record",
                b'{"setup":true}\n'
                b'{"exit":0,"oom":false,"memory_peak_bytes":100,"artifacts":[]}\n'
                b'{"exit":1,"oom":false,"memory_peak_bytes":100,"artifacts":[]}\n',
                b'"exit":1',
            ),
            (
                "frame-after-exit",
                b'{"setup":true}\n'
                b'{"exit":0,"oom":false,"memory_peak_bytes":100,"artifacts":[]}\n'
                b'{"extra":"frame-after-exit"}\n',
                b"frame-after-exit",
            ),
        ]

        for label, status_payload, forbidden_bytes in cases:
            with self.subTest(case=label):
                proc, fds = _spawn_warden_vm(self.bin_dir, cap=1024)
                try:
                    os.close(fds.pop("out_in_w"))
                    os.close(fds.pop("err_in_w"))
                    os.write(fds["st_in_w"], status_payload)
                    os.close(fds.pop("st_in_w"))

                    rc = proc.wait(timeout=5)
                    forwarded = bytearray()
                    while True:
                        chunk = os.read(fds["st_out_r"], 4096)
                        if not chunk:
                            break
                        forwarded.extend(chunk)
                    err = _cleanup(proc, fds)

                    self.assertNotIn(
                        forbidden_bytes,
                        bytes(forwarded),
                        f"nsbx-warden --vm blindly forwarded forbidden {label} bytes to supervisor: "
                        f"{bytes(forwarded)!r}",
                    )
                    self.assertNotEqual(rc, 0, f"warden exited 0 on {label}")
                    self.assertNotEqual(
                        rc,
                        101,
                        f"warden panicked (rc=101) instead of rejecting {label}:\n{err.decode(errors='replace')}",
                    )
                finally:
                    _cleanup(proc, fds)

    def test_warden_vm_rejects_exit_before_setup_duplicate_setup_and_combined_record(self) -> None:
        """Design TB4 (§2.9), §3.8 & Test 38: the warden must enforce the status protocol
        state machine — reject an exit record before setup, reject a duplicate setup record,
        and reject a combined setup+exit record."""
        cases = [
            (
                "exit-before-setup",
                b'{"exit":0,"oom":false,"memory_peak_bytes":100,"artifacts":[]}\n',
                b'"exit":0',
            ),
            (
                "duplicate-setup",
                b'{"setup":true}\n{"setup":true}\n',
                b'{"setup":true}\n{"setup":true}',
            ),
            (
                "combined-setup-and-exit",
                b'{"setup":true,"exit":0,"oom":false,"memory_peak_bytes":100,"artifacts":[]}\n',
                b'"exit":0',
            ),
        ]

        for label, status_payload, forbidden_bytes in cases:
            with self.subTest(case=label):
                proc, fds = _spawn_warden_vm(self.bin_dir, cap=1024)
                try:
                    os.close(fds.pop("out_in_w"))
                    os.close(fds.pop("err_in_w"))
                    os.write(fds["st_in_w"], status_payload)
                    os.close(fds.pop("st_in_w"))

                    rc = proc.wait(timeout=5)
                    forwarded = bytearray()
                    while True:
                        chunk = os.read(fds["st_out_r"], 4096)
                        if not chunk:
                            break
                        forwarded.extend(chunk)
                    err = _cleanup(proc, fds)

                    self.assertNotIn(
                        forbidden_bytes,
                        bytes(forwarded),
                        f"nsbx-warden --vm forwarded invalid {label} record to supervisor: {bytes(forwarded)!r}",
                    )
                    self.assertNotEqual(rc, 0, f"warden exited 0 on {label}")
                    self.assertNotEqual(
                        rc,
                        101,
                        f"warden panicked (rc=101) on {label}:\n{err.decode(errors='replace')}",
                    )
                finally:
                    _cleanup(proc, fds)


if __name__ == "__main__":
    unittest.main()
