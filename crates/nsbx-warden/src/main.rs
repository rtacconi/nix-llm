//! Forwards a job's stdout and stderr. Confined to inherited fds (design §11.1).

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("nsbx-warden requires Linux");
        return ExitCode::from(1);
    }
    #[cfg(target_os = "linux")]
    match linux::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;

    const STDOUT_IN: i32 = 4;
    const STDERR_IN: i32 = 5;
    const STDOUT_OUT: i32 = 6;
    const STDERR_OUT: i32 = 7;
    const STATUS_IN: i32 = 8;
    const STATUS_OUT: i32 = 9;

    pub fn run() -> Result<(), String> {
        let mut cap = None;
        let mut vm = false;
        for arg in std::env::args().skip(1) {
            match arg.as_str() {
                "--vm" => vm = true,
                value => {
                    cap = Some(
                        value
                            .parse()
                            .map_err(|_| format!("cap is not a number: {value}"))?,
                    );
                }
            }
        }
        let cap = cap.ok_or_else(|| "usage: nsbx-warden CAP [--vm]".to_string())?;
        confine()?;
        if vm {
            forward_vm(cap)
        } else {
            forward_pipes(cap)
        }
    }

    /// Namespace mode: forward stdout/stderr until EOF, then decode the single
    /// status record written at the end.
    fn forward_pipes(mut left: u64) -> Result<(), String> {
        let mut out_open = true;
        let mut err_open = true;
        while out_open || err_open {
            if out_open && nsbx_sys::poll_in(STDOUT_IN, 50).map_err(|e| e.to_string())? {
                out_open = copy(STDOUT_IN, STDOUT_OUT, &mut left)?;
            }
            if err_open && nsbx_sys::poll_in(STDERR_IN, 0).map_err(|e| e.to_string())? {
                err_open = copy(STDERR_IN, STDERR_OUT, &mut left)?;
            }
        }
        take_status()
    }

    /// MicroVM mode: forward stdout/stderr and, interleaved with them, every
    /// complete newline-delimited status record as it arrives (the guest's
    /// setup record first, the exit record last). Status records are validated
    /// before forwarding (TB4): malformed JSON, a second exit record, or any
    /// record after exit is rejected.
    fn forward_vm(mut left: u64) -> Result<(), String> {
        let mut out_open = true;
        let mut err_open = true;
        let mut status_open = true;
        let mut setup_seen = false;
        let mut exited = false;
        let mut buf: Vec<u8> = Vec::new();
        while out_open || err_open || status_open {
            if left > 0 {
                if out_open && nsbx_sys::poll_in(STDOUT_IN, 0).map_err(|e| e.to_string())? {
                    out_open = copy(STDOUT_IN, STDOUT_OUT, &mut left)?;
                }
                if err_open && nsbx_sys::poll_in(STDERR_IN, 0).map_err(|e| e.to_string())? {
                    err_open = copy(STDERR_IN, STDERR_OUT, &mut left)?;
                }
            }
            // On the output cap, close the output pipes so the supervisor sees
            // EOF and can trigger output_limit (design §3.6, Test 30).
            if left == 0 {
                if out_open {
                    let _ = nsbx_sys::close_fd(STDOUT_OUT);
                    out_open = false;
                }
                if err_open {
                    let _ = nsbx_sys::close_fd(STDERR_OUT);
                    err_open = false;
                }
            }
            if status_open && nsbx_sys::poll_in(STATUS_IN, 0).map_err(|e| e.to_string())? {
                status_open = forward_lines(
                    STATUS_IN,
                    STATUS_OUT,
                    &mut buf,
                    &mut setup_seen,
                    &mut exited,
                )?;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        Ok(())
    }

    fn forward_lines(
        from: i32,
        to: i32,
        buf: &mut Vec<u8>,
        setup_seen: &mut bool,
        exited: &mut bool,
    ) -> Result<bool, String> {
        let mut chunk = [0u8; 4096];
        match nsbx_sys::read_fd(from, &mut chunk) {
            Ok(0) => {
                // EOF: flush any trailing bytes as a final line.
                if !buf.is_empty() {
                    flush_line(to, buf, setup_seen, exited)?;
                }
                return Ok(false);
            }
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 1_048_576 {
                    return Err("status record is too large".into());
                }
            }
            Err(err)
                if err.raw_os_error() == Some(libc::EAGAIN)
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK) =>
            {
                return Ok(true);
            }
            Err(err) => return Err(err.to_string()),
        }
        while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            flush_line(to, &line, setup_seen, exited)?;
        }
        Ok(true)
    }

    /// Validate one newline-terminated status line and, when valid, forward it.
    /// TB4 (design §2.9): only the warden parses untrusted guest bytes. The
    /// status protocol is a strict state machine (design §3.8, Test 38): one
    /// setup record first, then exactly one exit record, nothing after it.
    fn flush_line(
        to: i32,
        line: &[u8],
        setup_seen: &mut bool,
        exited: &mut bool,
    ) -> Result<(), String> {
        let text = std::str::from_utf8(line)
            .map_err(|_| "status record is not utf-8".to_string())?
            .trim();
        let value: serde_json::Value =
            serde_json::from_str(text).map_err(|_| "malformed status record".to_string())?;
        let is_setup = value.get("setup").is_some();
        let is_exit = value.get("exit").is_some() || value.get("signal").is_some();
        if is_setup && is_exit {
            return Err("status record cannot be both setup and exit".into());
        }
        if !is_setup && !is_exit {
            return Err("status record is neither setup nor exit".into());
        }
        if *exited {
            return Err("status record after exit".into());
        }
        if is_exit {
            if !*setup_seen {
                return Err("exit record before setup".into());
            }
            *exited = true;
        } else {
            if *setup_seen {
                return Err("duplicate setup record".into());
            }
            *setup_seen = true;
        }
        write_all(to, line)
    }

    fn take_status() -> Result<(), String> {
        if !nsbx_sys::fd_is_open(STATUS_IN) {
            return Ok(());
        }
        let mut buf = Vec::new();
        loop {
            let ready = nsbx_sys::poll_in(STATUS_IN, 1000).map_err(|e| e.to_string())?;
            if !ready {
                continue;
            }
            let mut chunk = [0u8; 4096];
            match nsbx_sys::read_fd(STATUS_IN, &mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > 1_048_576 {
                        return Err("status record is too large".into());
                    }
                }
                Err(err)
                    if err.raw_os_error() == Some(libc::EAGAIN)
                        || err.raw_os_error() == Some(libc::EWOULDBLOCK) =>
                {
                    continue;
                }
                Err(err) => return Err(err.to_string()),
            }
        }
        if buf.is_empty() {
            return Ok(());
        }
        let decoded = nsbx_proto::status::decode(&buf)?;
        let line = nsbx_proto::status::json_line(decoded.exit_code, &decoded.items);
        write_all(STATUS_OUT, line.as_bytes())?;
        write_all(STATUS_OUT, b"\n")?;
        Ok(())
    }

    fn copy(from: i32, to: i32, left: &mut u64) -> Result<bool, String> {
        if *left == 0 {
            return Ok(false);
        }
        let mut buf = [0u8; 4096];
        let want = usize::try_from((*left).min(buf.len() as u64)).unwrap_or(buf.len());
        match nsbx_sys::read_fd(from, &mut buf[..want]) {
            Ok(0) => Ok(false),
            Ok(n) => {
                write_all(to, &buf[..n])?;
                *left = left.saturating_sub(n as u64);
                Ok(true)
            }
            Err(err)
                if err.raw_os_error() == Some(libc::EAGAIN)
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK) =>
            {
                Ok(true)
            }
            Err(err) => Err(err.to_string()),
        }
    }

    fn write_all(fd: i32, mut buf: &[u8]) -> Result<(), String> {
        while !buf.is_empty() {
            let n = nsbx_sys::write_fd(fd, buf).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("short write".into());
            }
            buf = &buf[n..];
        }
        Ok(())
    }

    fn confine() -> Result<(), String> {
        empty_landlock()?;
        allow_forwarding()
    }

    fn empty_landlock() -> Result<(), String> {
        use landlock::{
            ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetStatus,
        };
        let detected = nsbx_sys::landlock_abi().map_err(|e| e.to_string())?;
        if detected < 3 {
            return Err(format!("landlock ABI {detected} is below 3"));
        }
        let abi = if detected >= 6 {
            ABI::V6
        } else if detected >= 5 {
            ABI::V5
        } else if detected >= 4 {
            ABI::V4
        } else {
            ABI::V3
        };
        let ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(abi))
            .map_err(|e| e.to_string())?
            .create()
            .map_err(|e| e.to_string())?;
        let status = ruleset.restrict_self().map_err(|e| e.to_string())?;
        if status.ruleset != RulesetStatus::FullyEnforced {
            return Err("warden landlock was not fully enforced".into());
        }
        Ok(())
    }

    fn allow_forwarding() -> Result<(), String> {
        let arch =
            seccompiler::TargetArch::try_from(std::env::consts::ARCH).map_err(|e| e.to_string())?;
        let mut rules = BTreeMap::new();
        for nr in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_close,
            libc::SYS_poll,
            libc::SYS_ppoll,
            libc::SYS_exit,
            libc::SYS_exit_group,
            libc::SYS_futex,
            libc::SYS_mmap,
            libc::SYS_munmap,
            libc::SYS_mprotect,
            libc::SYS_brk,
            libc::SYS_madvise,
            libc::SYS_rt_sigreturn,
            libc::SYS_rt_sigprocmask,
            libc::SYS_clock_gettime,
            libc::SYS_getrandom,
            libc::SYS_restart_syscall,
            libc::SYS_nanosleep,
            libc::SYS_clock_nanosleep,
            libc::SYS_getpid,
            libc::SYS_fcntl,
            libc::SYS_lseek,
        ] {
            rules.insert(nr, Vec::new());
        }
        let filter = seccompiler::SeccompFilter::new(
            rules,
            seccompiler::SeccompAction::Errno(libc::ENOSYS as u32),
            seccompiler::SeccompAction::Allow,
            arch,
        )
        .map_err(|e| e.to_string())?;
        let prog: seccompiler::BpfProgram = filter
            .try_into()
            .map_err(|e: seccompiler::BackendError| e.to_string())?;
        let insns: Vec<nsbx_sys::FilterInsn> = prog
            .iter()
            .map(|insn| nsbx_sys::FilterInsn {
                code: insn.code,
                jt: insn.jt,
                jf: insn.jf,
                k: insn.k,
            })
            .collect();
        // NNP is already set by Landlock. Install with seccomp(2), not prctl.
        nsbx_sys::apply_seccomp_filter(&insns).map_err(|e| e.to_string())
    }
}
