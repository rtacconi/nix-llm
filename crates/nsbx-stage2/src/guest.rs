//! Stage 2 in guest mode: PID 1 inside the microVM (design §3.5). There is no
//! user namespace here (the guest kernel has `USER_NS=n`); stage 2 is real root
//! in the guest and drops to uid 1000 for the workload.

use std::ffi::CString;
use std::os::fd::{AsRawFd, IntoRawFd};

use crate::setup::Spec;
use nsbx_sys::Error;

const SPEC_CAP: usize = 1024 * 1024;
const VSOCK_CID: u32 = 2;
const STATUS_PORT: u32 = 1024;
const STDOUT_PORT: u32 = 1025;
const STDERR_PORT: u32 = 1026;

pub fn run() {
    let spec = match read_spec() {
        Ok(spec) => spec,
        Err(err) => fail_setup(&err),
    };
    if let Err(err) = main_(spec) {
        fail_setup(&err.to_string());
    }
}

fn main_(spec: Spec) -> Result<(), Error> {
    mount_guest(&spec)?;
    if nsbx_sys::landlock_abi()? < 3 {
        return Err(Error::from_io(
            "features",
            std::io::Error::other("Landlock ABI is below 3"),
        ));
    }
    // The workload cgroup needs the memory and pids controllers in this guest
    // kernel. A missing controller is a setup failure (design §3.5 step 1).
    check_cgroup_controllers()?;
    // Create the collect prefixes and hand the writable mounts to uid 1000
    // while stage 2 is still root, so a production workload can write them
    // (design §3.5 step 1 & Test 18).
    for prefix in &spec.collect {
        std::fs::create_dir_all(format!("/workspace/{prefix}"))
            .map_err(|e| Error::from_io("collect", e))?;
    }
    if spec.production {
        for path in owned_paths(&spec) {
            nsbx_sys::chown_path(&c(&path)?, 1000, 1000)?;
        }
    }
    // Connect the three vsock ports. The status connection carries the setup
    // record first and the exit record last; stdout/stderr are the workload's.
    let status = nsbx_sys::vsock_connect(VSOCK_CID, STATUS_PORT)?;
    let stdout = nsbx_sys::vsock_connect(VSOCK_CID, STDOUT_PORT)?;
    let stderr = nsbx_sys::vsock_connect(VSOCK_CID, STDERR_PORT)?;
    // Compile the workload seccomp from the baked sources before any drop.
    let programs = compile_profile(&spec)?;
    // The workload cgroup: guest RAM minus headroom, with no swap and
    // oom.group so a guest OOM kills the workload, not the guest (design §3.5).
    let guest_mem = spec
        .memory_bytes
        .saturating_sub(spec.storage.headroom_bytes);
    setup_workload_cgroup(guest_mem, spec.pids)?;
    write_all(status.as_raw_fd(), b"{\"setup\":true}\n")?;

    let pid = nsbx_sys::fork_process()?;
    if pid == 0 {
        // The child consumes these fds via dup2 (which closes them); hand over
        // ownership so the parent's OwnedFd wrappers do not double-close.
        let stdout = stdout.into_raw_fd();
        let stderr = stderr.into_raw_fd();
        return child(spec, programs, stdout, stderr);
    }

    // Init no longer reads the workload's output; closing these lets the host
    // see EOF the moment the workload exits (design §3.5).
    drop(stdout);
    drop(stderr);

    // Reap the workload, forwarding SIGTERM when the host writes control byte
    // 0x01 on the status connection (design §2.9, §3.5 step 7).
    let waited = wait_with_term(status.as_raw_fd(), pid);
    let _ = nsbx_sys::reap_namespace();
    let items = crate::collect::gather(&spec.collect);
    let oom = guest_oom_kill();
    let peak = guest_memory_peak();
    let mut line = String::from("{");
    match (waited.code, waited.signal) {
        (_, Some(sig)) => line.push_str(&format!("\"signal\":{sig},")),
        (Some(code), None) => line.push_str(&format!("\"exit\":{code},")),
        (None, None) => line.push_str("\"exit\":99,"),
    }
    line.push_str(&format!("\"oom\":{oom},\"memory_peak_bytes\":{peak},"));
    line.push_str("\"artifacts\":[");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            line.push(',');
        }
        let hex: String = item.sha256.iter().map(|b| format!("{b:02x}")).collect();
        let risk = if item.risk { "true" } else { "false" };
        line.push_str(&format!(
            "{{\"path\":\"{}\",\"size\":{},\"sha256\":\"{hex}\",\"host_executable_risk\":{risk}}}",
            item.path, item.size
        ));
    }
    line.push_str("]}\n");
    write_all(status.as_raw_fd(), line.as_bytes())?;
    let _ = nsbx_sys::sync_all();
    // The exit record is written into the virtio-vsock ring, which Firecracker
    // drains asynchronously into the host Unix socket. Rebooting immediately
    // races that drain: the guest reset tears the VM down before the record is
    // forwarded, so the host sees EOF and reports `sandbox_died` instead of the
    // exit. Give Firecracker a beat to flush before resetting. The host kills
    // the VM as soon as it reads the record, so this sleep is only a fallback
    // grace period in the normal case (design §3.5 step 9).
    std::thread::sleep(std::time::Duration::from_millis(100));
    // `reboot=k` on the command line makes Firecracker exit on the reset.
    let _ = reboot();
    Ok(())
}

/// The workload child: drop to uid 1000, clear caps, set NNP, Landlock, then
/// the profile seccomp, then exec with stdout/stderr on the vsock sockets.
fn child(
    spec: Spec,
    programs: Vec<seccompiler::BpfProgram>,
    stdout: i32,
    stderr: i32,
) -> Result<(), Error> {
    // The workload becomes a session and process-group leader so init can
    // forward TERM to the whole group via `kill_pgid` (design §3.5 step 7).
    let _ = nsbx_sys::setsid();
    let _ = nsbx_sys::dup2(stdout, 1);
    let _ = nsbx_sys::dup2(stderr, 2);
    // Move this process into the workload cgroup before it runs the job.
    let _ = std::fs::write("/.nsbx/cg/workload/cgroup.procs", "0\n");
    if spec.production {
        nsbx_sys::assume_workload_uid()?;
    } else {
        nsbx_sys::drop_dev_privileges()?;
    }
    nsbx_sys::set_no_new_privs()?;
    apply_landlock(&spec)?;
    for prog in &programs {
        let insns: Vec<nsbx_sys::FilterInsn> = prog
            .iter()
            .map(|insn| nsbx_sys::FilterInsn {
                code: insn.code,
                jt: insn.jt,
                jf: insn.jf,
                k: insn.k,
            })
            .collect();
        nsbx_sys::apply_seccomp_filter(&insns)?;
    }
    let env = [
        CString::new("PATH=/bin").expect("env"),
        CString::new("HOME=/tmp").expect("env"),
        CString::new("LANG=C").expect("env"),
    ];
    let _ = nsbx_sys::close_range(3, u32::MAX);
    if spec.argv.is_empty() {
        return Err(Error::from_io("exec", std::io::Error::other("empty argv")));
    }
    // The profile names executables as bare file names; the guest exposes them
    // under /bin. Resolve argv[0] so execve does not have to search PATH.
    let mut resolved = Vec::with_capacity(spec.argv.len());
    for (i, arg) in spec.argv.iter().enumerate() {
        if i == 0 {
            let s = arg.to_str().map_err(|_| {
                Error::from_io("exec", std::io::Error::other("argv[0] is not utf-8"))
            })?;
            if s.contains('/') {
                resolved.push(arg.clone());
            } else {
                resolved.push(
                    CString::new(format!("/bin/{s}")).map_err(|_| {
                        Error::from_io("exec", std::io::Error::other("nul in argv"))
                    })?,
                );
            }
        } else {
            resolved.push(arg.clone());
        }
    }
    let path = &resolved[0];
    Err(nsbx_sys::execve(path, &resolved, &env))
}

fn mount_guest(spec: &Spec) -> Result<(), Error> {
    let mkdir = |p: &str| -> Result<(), Error> {
        std::fs::create_dir_all(p).map_err(|e| Error::from_io("mkdir", e))
    };
    mkdir("/proc")?;
    // The guest init is PID 1 in the guest's *initial* pid namespace, so the
    // `subset=pid` option is rejected; `hidepid=invisible` hides the other
    // (uid 0) process from the uid 1000 workload instead.
    nsbx_sys::mount_proc_full(&c("/proc")?)?;
    mkdir("/sys")?;
    nsbx_sys::mount_sysfs(&c("/sys")?)?;
    mkdir("/workspace")?;
    nsbx_sys::mount_tmpfs(
        &c("/workspace")?,
        &c(&format!("size={},mode=755", spec.storage.workspace_bytes))?,
    )?;
    // Tmpfs mounts are hardened with nosuid+nodev always, and noexec unless the
    // profile explicitly allows executing from the workspace (design V4).
    flag("/workspace", !spec.workspace_exec)?;
    mkdir("/tmp")?;
    nsbx_sys::mount_tmpfs(
        &c("/tmp")?,
        &c(&format!("size={},mode=1777", spec.storage.tmp_bytes))?,
    )?;
    flag("/tmp", true)?;
    mkdir("/dev/shm")?;
    nsbx_sys::mount_tmpfs(
        &c("/dev/shm")?,
        &c(&format!("size={},mode=1777", spec.storage.shm_bytes))?,
    )?;
    flag("/dev/shm", true)?;
    // cgroup v2 for the guest workload cgroup. The guest kernel has the
    // memory/pids/cpu controllers built in (design §2.4).
    mkdir("/.nsbx/cg")?;
    nsbx_sys::mount_cgroup2(&c("/.nsbx/cg")?)?;
    Ok(())
}

/// Set `nosuid` + `nodev` (+ `noexec`) on an already-mounted tmpfs via
/// `mount_setattr`. `mount_flags` always sets `nosuid`.
fn flag(path: &str, noexec: bool) -> Result<(), Error> {
    let fd = nsbx_sys::open_opath(&c(path)?)?;
    nsbx_sys::mount_flags(fd.as_raw_fd(), false, true, noexec, false)
}

/// The memory and pids controllers must be available in the guest, otherwise
/// the workload cgroup cannot bound memory or processes (design §3.5 step 1).
fn check_cgroup_controllers() -> Result<(), Error> {
    let controllers = std::fs::read_to_string("/.nsbx/cg/cgroup.controllers").unwrap_or_default();
    let mut missing = Vec::new();
    for name in ["memory", "pids"] {
        if !controllers.split_whitespace().any(|c| c == name) {
            missing.push(name);
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(Error::from_io(
            "features",
            std::io::Error::other(format!("missing cgroup controllers: {}", missing.join(","))),
        ))
    }
}

/// The paths a production workload must own, in mount order. `/workspace` and
/// each collect prefix are chowned before the workload uid takes over.
fn owned_paths(spec: &Spec) -> Vec<String> {
    let mut paths = vec![
        "/workspace".to_string(),
        "/tmp".to_string(),
        "/dev/shm".to_string(),
    ];
    for prefix in &spec.collect {
        paths.push(format!("/workspace/{prefix}"));
    }
    paths
}

/// Reap the workload, forwarding SIGTERM to its process group whenever the
/// host writes control byte 0x01 on the status connection (design §2.9).
fn wait_with_term(status_fd: i32, pid: i32) -> nsbx_sys::ChildExit {
    loop {
        match nsbx_sys::wait_child_nohang(pid) {
            Ok(Some(exited)) => return exited,
            Ok(None) => {}
            Err(_) => {
                return nsbx_sys::ChildExit {
                    code: None,
                    signal: None,
                };
            }
        }
        if nsbx_sys::poll_in(status_fd, 0).unwrap_or(false) {
            let mut byte = [0u8; 1];
            if let Ok(1) = nsbx_sys::read_fd(status_fd, &mut byte) {
                if byte[0] == 0x01 {
                    let _ = nsbx_sys::kill_pgid(pid, libc::SIGTERM);
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

fn setup_workload_cgroup(mem: u64, pids: u32) -> Result<(), Error> {
    let write = |path: &str, body: &str| -> Result<(), Error> {
        std::fs::write(path, body).map_err(|e| Error::from_io("cgroup", e))
    };
    // Enable the controllers this kernel provides before creating the child,
    // otherwise the child's control files do not exist.
    let controllers = std::fs::read_to_string("/.nsbx/cg/cgroup.controllers").unwrap_or_default();
    let mut enable = String::new();
    for name in ["memory", "pids", "cpu"] {
        if controllers.split_whitespace().any(|c| c == name) {
            enable.push('+');
            enable.push_str(name);
            enable.push(' ');
        }
    }
    if !enable.is_empty() {
        let _ = write("/.nsbx/cg/cgroup.subtree_control", enable.trim());
    }
    std::fs::create_dir_all("/.nsbx/cg/workload").map_err(|e| Error::from_io("cgroup", e))?;
    write("/.nsbx/cg/workload/memory.max", &mem.to_string())?;
    write("/.nsbx/cg/workload/memory.swap.max", "0")?;
    write("/.nsbx/cg/workload/memory.oom.group", "1")?;
    write("/.nsbx/cg/workload/pids.max", &pids.to_string())?;
    Ok(())
}

fn guest_oom_kill() -> bool {
    std::fs::read_to_string("/.nsbx/cg/workload/memory.events")
        .map(|t| {
            t.lines().any(|l| {
                l.strip_prefix("oom_kill ")
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .is_some_and(|v| v > 0)
            })
        })
        .unwrap_or(false)
}

fn guest_memory_peak() -> u64 {
    std::fs::read_to_string("/.nsbx/cg/workload/memory.peak")
        .ok()
        .and_then(|t| t.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn compile_profile(spec: &Spec) -> Result<Vec<seccompiler::BpfProgram>, Error> {
    let Some(profile) = &spec.profile else {
        return Err(Error::from_io(
            "seccomp",
            std::io::Error::other("guest spec has no profile"),
        ));
    };
    let dir = spec.policy_dir.as_deref().unwrap_or("/etc/nsbx/seccomp");
    let sources = nsbx_policy::bpf::load_sources(std::path::Path::new(dir))
        .map_err(|e| Error::from_io("seccomp", std::io::Error::other(e.to_string())))?;
    let resolved = nsbx_policy::seccomp::resolve(profile, &sources)
        .map_err(|e| Error::from_io("seccomp", std::io::Error::other(e.to_string())))?;
    nsbx_policy::bpf::compile(&resolved)
        .map_err(|e| Error::from_io("seccomp", std::io::Error::other(e.to_string())))
}

fn apply_landlock(spec: &Spec) -> Result<(), Error> {
    use landlock::{
        ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetStatus,
    };
    let detected = nsbx_sys::landlock_abi()?;
    if detected < 3 {
        return Err(Error::from_io(
            "landlock",
            std::io::Error::other(format!("ABI {detected} is below 3")),
        ));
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
    let fail = |e: &dyn std::fmt::Display| {
        Error::from_io("landlock", std::io::Error::other(e.to_string()))
    };
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| fail(&e))?
        .create()
        .map_err(|e| fail(&e))?;
    let read_exec = AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute;
    let read_only = AccessFs::ReadFile | AccessFs::ReadDir;
    let write = AccessFs::ReadFile
        | AccessFs::ReadDir
        | AccessFs::WriteFile
        | AccessFs::RemoveFile
        | AccessFs::RemoveDir
        | AccessFs::MakeDir
        | AccessFs::MakeReg
        | AccessFs::Refer
        | AccessFs::Truncate;
    let mut workspace = write;
    if spec.workspace_exec {
        workspace |= AccessFs::Execute;
    }
    let scratch = write | AccessFs::MakeSock;
    let device = AccessFs::ReadFile | AccessFs::WriteFile;
    for path in &spec.closure {
        ruleset = add_rule(ruleset, path, read_exec)?;
    }
    ruleset = add_rule(ruleset, "/etc", read_only)?;
    ruleset = add_rule(ruleset, "/proc", read_only)?;
    ruleset = add_rule(ruleset, "/workspace", workspace)?;
    ruleset = add_rule(ruleset, "/tmp", scratch)?;
    ruleset = add_rule(ruleset, "/dev/shm", scratch)?;
    for dev in ["null", "zero", "full", "random", "urandom"] {
        ruleset = add_rule(ruleset, &format!("/dev/{dev}"), device)?;
    }
    let status = ruleset.restrict_self().map_err(|e| fail(&e))?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(Error::from_io(
            "landlock",
            std::io::Error::other("ruleset was not fully enforced"),
        ));
    }
    Ok(())
}

fn add_rule(
    ruleset: landlock::RulesetCreated,
    path: &str,
    access: impl Into<landlock::BitFlags<landlock::AccessFs>>,
) -> Result<landlock::RulesetCreated, Error> {
    use landlock::RulesetCreatedAttr;
    let fd = landlock::PathFd::new(path)
        .map_err(|e| Error::from_io("landlock", std::io::Error::other(format!("{path}: {e}"))))?;
    let rule = landlock::PathBeneath::new(fd, access);
    ruleset
        .add_rule(rule)
        .map_err(|e| Error::from_io("landlock", std::io::Error::other(format!("{path}: {e}"))))
}

fn read_spec() -> Result<Spec, String> {
    let data = std::fs::read("/dev/vdb").map_err(|e| e.to_string())?;
    // The spec drive is a regular file presented as a block device, so
    // Firecracker zero-pads it to the block size. Strip the padding.
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let data = &data[..end];
    if data.len() > SPEC_CAP {
        return Err("spec exceeds the size cap".into());
    }
    let text = String::from_utf8(data.to_vec()).map_err(|_| "spec is not utf-8".to_string())?;
    crate::parse_spec(&text)
}

fn write_all(fd: i32, mut buf: &[u8]) -> Result<(), Error> {
    while !buf.is_empty() {
        let n = nsbx_sys::write_fd(fd, buf)?;
        if n == 0 {
            return Err(Error::from_io(
                "write",
                std::io::Error::other("short write"),
            ));
        }
        buf = &buf[n..];
    }
    Ok(())
}

fn reboot() -> Result<(), Error> {
    nsbx_sys::reboot_restart()
}

fn fail_setup(msg: &str) -> ! {
    // Report a setup failure over vsock if possible, then reset the guest.
    if let Ok(status) = nsbx_sys::vsock_connect(VSOCK_CID, STATUS_PORT) {
        let line = format!("{{\"setup\":\"{msg}\"}}\n");
        let _ = nsbx_sys::write_fd(status.as_raw_fd(), line.as_bytes());
    }
    let _ = reboot();
    std::process::exit(99);
}

fn c(s: &str) -> Result<CString, Error> {
    CString::new(s).map_err(|_| Error::from_io("cstr", std::io::Error::other("interior nul")))
}
