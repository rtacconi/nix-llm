"""Shared helpers for adversarial verification tests."""

from __future__ import annotations

import functools
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]

# nsbx/1 frame types (crates/nsbx-proto/src/frame.rs)
# Wire format: len: u32 BE (type byte + payload) | type: u8 | payload
FT_HELLO = 0x01
FT_HELLO_ACK = 0x02
FT_SUBMIT = 0x10
FT_ACCEPTED = 0x11
FT_REJECTED = 0x12
FT_STARTED = 0x13
FT_OUTPUT = 0x20
FT_CREDIT = 0x21
FT_CANCEL = 0x30
FT_EXITED = 0x31
FT_ARTIFACT = 0x32
FT_POLICY_EVENT = 0x33
FT_PING = 0x40
FT_PONG = 0x41
FT_ERROR = 0x7F


def encode_frame(ftype: int, payload: bytes) -> bytes:
    header = struct.pack(">IB", len(payload) + 1, ftype)
    return header + payload


def encode_json_frame(ftype: int, obj: dict[str, Any]) -> bytes:
    return encode_frame(ftype, json.dumps(obj).encode("utf-8"))


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"socket closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock: socket.socket, timeout: float = 15.0) -> tuple[int, bytes]:
    sock.settimeout(timeout)
    length = struct.unpack(">I", recv_exact(sock, 4))[0]
    if length < 1 or length > 65_536:
        raise ValueError(f"bad nsbx/1 frame length: {length}")
    body = recv_exact(sock, length)
    return body[0], body[1:]


@functools.lru_cache(maxsize=1)
def build_dev_binaries() -> Path:
    """Build supervisor (with insecure-dev-mode), stage2, warden, policy in one bin dir."""
    target_dir = REPO_ROOT / "target" / "adversarial-dev"
    cmd = [
        "cargo",
        "build",
        "--target-dir",
        str(target_dir),
        "-p",
        "nsbx-supervisor",
        "--features",
        "insecure-dev-mode",
        "-p",
        "nsbx-stage2",
        "-p",
        "nsbx-warden",
        "-p",
        "nsbx-policy",
    ]
    res = subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"cargo build failed:\n{res.stdout}\n{res.stderr}")
    return target_dir / "debug"


@functools.lru_cache(maxsize=8)
def nix_build_out(attr: str) -> Path:
    res = subprocess.run(
        ["nix", "build", attr, "--no-link", "--print-out-paths"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"nix build {attr} failed:\n{res.stdout}\n{res.stderr}")
    lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    if not lines:
        raise RuntimeError(f"nix build {attr} returned no path")
    return Path(lines[-1])


def python_runtime_dir() -> str:
    found = shutil.which("python3")
    if not found:
        raise RuntimeError("python3 not on PATH")
    return str(Path(found).resolve().parents[1])


def make_minimal_etc(base: Path) -> Path:
    etc = base / "etc"
    etc.mkdir(parents=True, exist_ok=True)
    (etc / "passwd").write_text(
        "root:x:0:0:root:/:/bin/false\nsandbox:x:1000:1000:sandbox:/workspace:/bin/false\n"
    )
    (etc / "group").write_text("root:x:0:\nsandbox:x:1000:\n")
    (etc / "hosts").write_text("127.0.0.1 localhost\n")
    (etc / "resolv.conf").write_text("")
    return etc


class SupervisorStartError(AssertionError):
    """Raised when nsbx-supervisor fails to start or bind its socket."""


def start_supervisor(
    bin_dir: Path,
    args: list[str],
    sock: Path,
    log_path: Path,
    wait_timeout: float = 10.0,
) -> subprocess.Popen[bytes]:
    """Start nsbx-supervisor inside a delegated systemd scope and wait for its socket."""
    log_f = log_path.open("wb")
    cmd = [
        "systemd-run",
        "--user",
        "--scope",
        "-p",
        "Delegate=yes",
        "--setenv=NSBX_DELEGATED=1",
        "--",
        str(bin_dir / "nsbx-supervisor"),
        "--socket",
        str(sock),
        *args,
    ]
    proc = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT)
    log_f.close()
    deadline = time.monotonic() + wait_timeout
    while time.monotonic() < deadline:
        if sock.exists():
            return proc
        if proc.poll() is not None:
            raise SupervisorStartError(
                f"supervisor exited early (rc={proc.returncode}):\n"
                f"{log_path.read_text(errors='replace')}"
            )
        time.sleep(0.05)
    proc.kill()
    proc.wait()
    raise SupervisorStartError(
        f"supervisor did not create socket {sock}:\n{log_path.read_text(errors='replace')}"
    )


def stop_supervisor(proc: subprocess.Popen[bytes], sock: Path) -> None:
    pid_path = sock.with_suffix(".pid")
    if pid_path.exists():
        try:
            os.kill(int(pid_path.read_text().strip()), 15)
        except (OSError, ValueError):
            pass
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def boot_direct_firecracker_guest(
    argv: list[str],
    *,
    production: bool = False,
    collect_prefixes: list[str] | None = None,
    send_term_after: float | None = None,
    timeout: float = 15.0,
    image_override: Path | None = None,
    env_override: str | None = None,
    closure_override: list[str] | None = None,
) -> dict[str, Any]:
    """Boot the real Firecracker VMM directly with the co-built kernel and erofs guest image.

    Returns dict with keys: setup_lines, exit_record, stdout, stderr, returncode, term_sent_at, exited_at.
    """
    vm_runtime = nix_build_out(".#python-compute-vm")
    policy = json.loads((vm_runtime / "policy.json").read_text())
    vm = policy["vm"]
    if closure_override is not None:
        closure = closure_override
    else:
        closure = (vm_runtime / "store-paths").read_text().splitlines()
        closure = [p for p in closure if p]
    env_path = env_override if env_override is not None else str((vm_runtime / "env").resolve())
    image_path = str(image_override.resolve()) if image_override is not None else vm["image"]
    collect = collect_prefixes or []

    # Render the exact spec format supervisor sends to guest stage 2
    lines = [
        "runtime",
        env_path,
        "etc",
        "/etc",
        "argv",
        str(len(argv)),
        *argv,
        "closure",
        str(len(closure)),
        *closure,
        "profile",
        "python",
        "policy",
        "/etc/nsbx/seccomp",
        "workspace_exec",
        "false",
        "identity",
        "production" if production else "dev",
        "collect",
        str(len(collect)),
        *collect,
        "storage",
        str(134_217_728),
        str(33_554_432),
        str(33_554_432),
        str(268_435_456),
        "pids",
        "128",
        "memory",
        str(536_870_912),
    ]
    spec_bytes = ("\n".join(lines) + "\n").encode("utf-8")
    rem = len(spec_bytes) % 512
    if rem:
        spec_bytes += b"\x00" * (512 - rem)

    tmp = Path(tempfile.mkdtemp(prefix="nsbx-fc-", dir="/tmp"))
    try:
        spec_path = tmp / "spec"
        spec_path.write_bytes(spec_bytes)

        uds_base = tmp / "v.sock"
        listeners = {}
        for port in (1024, 1025, 1026):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(f"{uds_base}_{port}")
            s.listen(1)
            s.setblocking(False)
            listeners[port] = s

        fc_cfg = {
            "boot-source": {
                "kernel_image_path": vm["kernel"],
                "boot_args": vm["cmdline"],
            },
            "drives": [
                {
                    "drive_id": "root",
                    "path_on_host": image_path,
                    "is_root_device": True,
                    "is_read_only": True,
                },
                {
                    "drive_id": "spec",
                    "path_on_host": str(spec_path),
                    "is_root_device": False,
                    "is_read_only": True,
                },
            ],
            "machine-config": {
                "vcpu_count": 1,
                "mem_size_mib": 512,
                "smt": False,
            },
            "vsock": {
                "guest_cid": 3,
                "uds_path": str(uds_base),
            },
        }
        fc_json = tmp / "fc.json"
        fc_json.write_text(json.dumps(fc_cfg))

        proc = subprocess.Popen(
            [
                vm["vmm"],
                "--no-api",
                "--config-file",
                str(fc_json),
                "--id",
                "advtest",
                "--level",
                "Error",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        conns: dict[int, socket.socket] = {}
        deadline = time.monotonic() + timeout
        try:
            while len(conns) < 3 and time.monotonic() < deadline:
                for port, lst in listeners.items():
                    if port in conns:
                        continue
                    try:
                        conn, _ = lst.accept()
                        conn.setblocking(False)
                        conns[port] = conn
                    except BlockingIOError:
                        pass
                if proc.poll() is not None and len(conns) < 3:
                    break
                time.sleep(0.01)

            for lst in listeners.values():
                lst.close()

            status_buf = bytearray()
            out_buf = bytearray()
            err_buf = bytearray()
            term_sent_at: float | None = None
            setup_seen_at: float | None = None
            eof = {p: (p not in conns) for p in (1024, 1025, 1026)}

            while time.monotonic() < deadline:
                for port, buf in ((1024, status_buf), (1025, out_buf), (1026, err_buf)):
                    if eof[port]:
                        continue
                    try:
                        chunk = conns[port].recv(4096)
                        if not chunk:
                            eof[port] = True
                        else:
                            buf.extend(chunk)
                    except BlockingIOError:
                        pass
                    except OSError:
                        eof[port] = True

                if setup_seen_at is None and b"\"setup\"" in status_buf:
                    setup_seen_at = time.monotonic()

                if (
                    send_term_after is not None
                    and term_sent_at is None
                    and setup_seen_at is not None
                    and time.monotonic() >= setup_seen_at + send_term_after
                    and 1024 in conns
                ):
                    conns[1024].sendall(b"\x01")
                    term_sent_at = time.monotonic()

                if proc.poll() is not None and all(eof.values()):
                    break
                time.sleep(0.01)

            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)
            exited_at = time.monotonic()
            for c in conns.values():
                c.close()

            vmm_stderr = ""
            if proc.stderr:
                vmm_stderr = proc.stderr.read().decode("utf-8", errors="replace")
                proc.stderr.close()
            if proc.stdout:
                proc.stdout.close()

            status_lines = [
                line for line in status_buf.decode("utf-8", errors="replace").splitlines() if line.strip()
            ]
            parsed = []
            for line in status_lines:
                try:
                    parsed.append(json.loads(line))
                except json.JSONDecodeError:
                    parsed.append({"raw": line})
            return {
                "status_lines": status_lines,
                "status_parsed": parsed,
                "stdout": out_buf.decode("utf-8", errors="replace"),
                "stderr": err_buf.decode("utf-8", errors="replace"),
                "returncode": proc.returncode,
                "term_sent_at": term_sent_at,
                "exited_at": exited_at,
                "vmm_stderr": vmm_stderr,
            }
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if proc.stdout and not proc.stdout.closed:
                proc.stdout.close()
            if proc.stderr and not proc.stderr.closed:
                proc.stderr.close()
            for lst in listeners.values():
                lst.close()
            for c in conns.values():
                c.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
