//! pidfd signal and wait.

use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use rustix::process::{WaitId, WaitIdOptions, WaitIdStatus};

use crate::Error;

/// Open a pidfd for `pid`. The fd keeps referring to that task if the numeric
/// pid is reused.
pub fn pidfd_open(pid: i32) -> Result<OwnedFd, Error> {
    // SAFETY: pidfd_open allocates a new fd for `pid` or returns -1. On
    // success the caller owns that fd.
    let rc = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
    if rc < 0 {
        Err(Error::last("pidfd_open"))
    } else {
        // SAFETY: the kernel returned a new pidfd. We take ownership.
        Ok(unsafe { OwnedFd::from_raw_fd(rc as RawFd) })
    }
}

/// `Pid:` from `/proc/self/fdinfo` for a pidfd. This is the task the fd names,
/// not whatever now occupies that numeric pid.
pub fn pidfd_pid(pidfd: BorrowedFd<'_>) -> Result<i32, Error> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
        .map_err(|e| Error::from_io("fdinfo", e))?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Pid:") {
            return rest.trim().parse::<i32>().map_err(|_| {
                Error::from_io(
                    "fdinfo",
                    std::io::Error::other(format!("bad Pid line {line}")),
                )
            });
        }
    }
    Err(Error::from_io(
        "fdinfo",
        std::io::Error::other("no Pid line"),
    ))
}

/// Kill every other process in this pid namespace and reap until `ECHILD`.
/// Pid 1 is not signalled by `kill(-1)`. Call this only from stage 2.
pub fn reap_namespace() -> Result<(), Error> {
    // SAFETY: getpid cannot fail. This guard is what keeps a stage 2 that was
    // started outside a new pid namespace from signalling the host.
    let pid = unsafe { libc::getpid() };
    if pid != 1 {
        return Err(Error::from_io(
            "reap",
            std::io::Error::other(format!("refusing to signal the host from pid {pid}")),
        ));
    }
    // SAFETY: from pid 1, kill(-1, SIGKILL) signals every other process in
    // this pid namespace and does not signal the caller.
    let rc = unsafe { libc::kill(-1, libc::SIGKILL) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(Error::from_io("kill", err));
        }
    }
    for _ in 0..100 {
        // SAFETY: waitpid(-1) reaps one child of this process. WNOHANG returns
        // immediately when no child has exited.
        let rc = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
        if rc == 0 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            continue;
        }
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ECHILD) {
                return Ok(());
            }
            return Err(Error::from_io("waitpid", err));
        }
    }
    // SAFETY: a blocking wait for whatever is still exiting.
    let rc = unsafe { libc::waitpid(-1, std::ptr::null_mut(), 0) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ECHILD) {
            Ok(())
        } else {
            Err(Error::from_io("waitpid", err))
        }
    } else {
        Ok(())
    }
}

pub fn pidfd_send_signal(pidfd: BorrowedFd<'_>, signal: i32) -> Result<(), Error> {
    let sig = rustix::process::Signal::from_named_raw(signal).ok_or_else(|| {
        Error::from_io(
            "pidfd_send_signal",
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad signal"),
        )
    })?;
    // Signal 0 is a liveness check. rustix rejects 0, so call the syscall.
    if signal == 0 {
        // SAFETY: `pidfd` is a valid pidfd borrowed from the caller. Signal 0
        // does not deliver a signal; the kernel only checks that the pid is live.
        let rc = unsafe { libc::syscall(libc::SYS_pidfd_send_signal, pidfd, 0, 0, 0) };
        return if rc < 0 {
            Err(Error::last("pidfd_send_signal"))
        } else {
            Ok(())
        };
    }
    rustix::process::pidfd_send_signal(pidfd, sig)
        .map_err(|e| Error::from_io("pidfd_send_signal", e.into()))
}

pub struct Wait {
    pub status: WaitIdStatus,
}

impl Wait {
    pub fn exited(&self) -> bool {
        self.status.exit_status().is_some()
    }

    pub fn exit_code(&self) -> Option<i32> {
        self.status.exit_status()
    }
}

/// One classic BPF instruction. Layout matches `sock_filter`.
#[derive(Clone, Copy)]
pub struct FilterInsn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Install one seccomp filter with `seccomp(SET_MODE_FILTER)`.
/// `NO_NEW_PRIVS` must already be set. This does not call `prctl`, because a
/// profile that only allows a `prctl` subset would reject that call.
pub fn apply_seccomp_filter(prog: &[FilterInsn]) -> Result<(), Error> {
    if prog.is_empty() {
        return Err(Error::from_io(
            "seccomp",
            std::io::Error::other("empty filter"),
        ));
    }
    if prog.len() > u16::MAX as usize {
        return Err(Error::from_io(
            "seccomp",
            std::io::Error::other("filter longer than u16"),
        ));
    }
    let mut raw: Vec<libc::sock_filter> = prog
        .iter()
        .map(|insn| libc::sock_filter {
            code: insn.code,
            jt: insn.jt,
            jf: insn.jf,
            k: insn.k,
        })
        .collect();
    let bpf = libc::sock_fprog {
        len: raw.len() as u16,
        filter: raw.as_mut_ptr(),
    };
    // SAFETY: `bpf` points at `raw`, which stays alive for the syscall. The
    // kernel copies the program. The operation is SET_MODE_FILTER with no flags.
    let rc = unsafe { libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &bpf) };
    if rc < 0 {
        Err(Error::last("seccomp"))
    } else {
        Ok(())
    }
}

pub fn set_no_new_privs() -> Result<(), Error> {
    // SAFETY: the arguments are the documented prctl constants. This only
    // affects the calling process.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc < 0 {
        Err(Error::last("PR_SET_NO_NEW_PRIVS"))
    } else {
        Ok(())
    }
}

/// `reboot(LINUX_REBOOT_CMD_RESTART)` from guest stage 2. With `reboot=k` on
/// the kernel command line, Firecracker exits on the guest reset.
pub fn reboot_restart() -> Result<(), Error> {
    const LINUX_REBOOT_MAGIC1: u32 = 0xfee1_dead;
    const LINUX_REBOOT_MAGIC2: u32 = 672_274_793;
    const LINUX_REBOOT_CMD_RESTART: u32 = 0x0123_4567;
    // SAFETY: the magic values are the documented reboot ABI. This only resets
    // the guest (the caller runs as PID 1 inside the microVM).
    let rc = unsafe {
        libc::syscall(
            libc::SYS_reboot,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            LINUX_REBOOT_CMD_RESTART,
            0,
        )
    };
    if rc < 0 {
        Err(Error::last("reboot"))
    } else {
        Ok(())
    }
}

pub fn wait_pidfd(pidfd: std::os::fd::RawFd) -> Result<Wait, Error> {
    // SAFETY: the raw fd is borrowed for the duration of the wait and is not closed.
    let borrowed = unsafe { BorrowedFd::borrow_raw(pidfd) };
    let status = rustix::process::waitid(WaitId::PidFd(borrowed), WaitIdOptions::EXITED)
        .map_err(|e| Error::from_io("waitid", e.into()))?
        .ok_or_else(|| {
            Error::from_io("waitid", std::io::Error::other("child has no exit status"))
        })?;
    Ok(Wait { status })
}

pub struct ChildExit {
    pub code: Option<i32>,
    pub signal: Option<i32>,
}

/// Duplicate this single-threaded process. `0` is the child.
pub fn fork_process() -> Result<i32, crate::Error> {
    // SAFETY: stage 2 is single-threaded when it calls this. `fork` only
    // duplicates the caller; it does not run another thread's locks.
    let rc = unsafe { libc::fork() };
    if rc < 0 {
        Err(crate::Error::last("fork"))
    } else {
        Ok(rc)
    }
}

/// Die with a seccomp kill. Pid 1 ignores an ordinary fatal signal, and a
/// seccomp kill is how a sandboxed workload dies, so the init process uses
/// the same mechanism after its child was killed.
pub fn die_by_seccomp() -> Result<(), crate::Error> {
    crate::set_no_new_privs()?;
    // BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS.
    apply_seccomp_filter(&[FilterInsn {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 0x8000_0000,
    }])?;
    let _ = crate::syscall0(libc::SYS_getpid);
    Ok(())
}

pub fn wait_child(pid: i32) -> Result<ChildExit, crate::Error> {
    let mut status = 0;
    // SAFETY: `pid` is a child of this process and `status` is a writable int.
    let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
    if rc < 0 {
        return Err(crate::Error::last("waitpid"));
    }
    if libc::WIFEXITED(status) {
        Ok(ChildExit {
            code: Some(libc::WEXITSTATUS(status)),
            signal: None,
        })
    } else if libc::WIFSIGNALED(status) {
        Ok(ChildExit {
            code: None,
            signal: Some(libc::WTERMSIG(status)),
        })
    } else {
        Ok(ChildExit {
            code: None,
            signal: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;

    use super::*;
    use crate::{CloneFlags, clone3};

    #[test]
    fn no_new_privs_is_set_in_the_child() {
        let child = clone3(CloneFlags::NEWUSER, None, || {
            set_no_new_privs().expect("nnp");
            let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            let ok = status.lines().any(|line| line == "NoNewPrivs:\t1");
            std::process::exit(if ok { 0 } else { 7 });
        })
        .expect("clone");
        let wait = wait_pidfd(child.pidfd.as_raw_fd()).expect("wait");
        assert_eq!(wait.exit_code(), Some(0));
    }
}
