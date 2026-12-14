//! The optional Firecracker microVM backend (design `docs/design/microvm-sandbox.md`).
//!
//! Everything here is behind `--microvm`; without it the supervisor never opens
//! `/dev/kvm`, never builds a guest, and rejects `backend = "microvm"` with
//! `unsupported_feature` (V1). When it is on, one job runs in one jail:
//! user/mount/pid/net/ipc/uts namespaces, the job cgroup, the slot UID, no
//! capabilities, `NO_NEW_PRIVS`, Landlock and seccomp (V3).

use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use nsbx_policy::document::VmPolicy;
use serde::Serialize;

use crate::spawn::{self, IdMap};

/// `_IO(KVMIO=0xAE, nr) = 0xAE << 8 | nr`.
const KVM_GET_API_VERSION: u64 = 0xAE00;
const KVM_CREATE_VM: u64 = 0xAE01;
const KVM_API_12: i64 = 12;

/// Per-host microVM settings from the CLI (design §2.5).
#[derive(Debug, Clone)]
pub struct Host {
    pub vm_dir: PathBuf,
    pub vcpus_max: u32,
    /// The encoded outer VMM seccomp filter, compiled once at startup.
    pub vmm_seccomp: Vec<u8>,
}

/// The Firecracker config written to `fc.json` (design §3.4). It is serialised
/// from this fixed struct, never from request strings, and has no network,
/// balloon, MMDS, entropy, logger or metrics section.
#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct FcBootSource {
    kernel_image_path: &'static str,
    boot_args: String,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct FcDrive {
    drive_id: &'static str,
    path_on_host: &'static str,
    is_root_device: bool,
    is_read_only: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct FcMachine {
    vcpu_count: u32,
    mem_size_mib: u64,
    smt: bool,
}

#[derive(Serialize)]
struct FcVsock {
    guest_cid: u32,
    uds_path: &'static str,
}

#[derive(Serialize)]
struct FcConfig {
    #[serde(rename = "boot-source")]
    boot_source: FcBootSource,
    drives: Vec<FcDrive>,
    #[serde(rename = "machine-config")]
    machine_config: FcMachine,
    vsock: FcVsock,
}

impl FcConfig {
    fn new(vm: &VmPolicy, vcpus: u32, mem_mib: u64) -> Self {
        Self {
            boot_source: FcBootSource {
                kernel_image_path: "/vmlinux",
                boot_args: vm.cmdline.clone(),
            },
            drives: vec![
                FcDrive {
                    drive_id: "root",
                    path_on_host: "/image.erofs",
                    is_root_device: true,
                    is_read_only: true,
                },
                FcDrive {
                    drive_id: "spec",
                    path_on_host: "/spec",
                    is_root_device: false,
                    is_read_only: true,
                },
            ],
            machine_config: FcMachine {
                vcpu_count: vcpus,
                mem_size_mib: mem_mib,
                smt: false,
            },
            vsock: FcVsock {
                guest_cid: 3,
                uds_path: "/vm/v.sock",
            },
        }
    }
}

/// A running microVM job. Mirrors `spawn::Sandbox` so the supervisor can reuse
/// the warden and the pump/finish loop.
pub struct RunningVm {
    pub report: OwnedFd,
    pub pidfd: OwnedFd,
    pub job: nsbx_cgroup::Job,
}

/// The text spec stage 2 reads in VMM-jail mode (fd 5). One value per line,
/// mirroring the namespace spec parser.
pub fn render_vm_spec(
    firecracker: &str,
    kernel: &str,
    image: &str,
    vm_dir: &str,
    closure: &[String],
    production: bool,
) -> String {
    let mut s = String::new();
    s.push_str("vmm\n");
    s.push_str(firecracker);
    s.push('\n');
    s.push_str(kernel);
    s.push('\n');
    s.push_str(image);
    s.push('\n');
    s.push_str(vm_dir);
    s.push('\n');
    s.push_str("closure\n");
    s.push_str(&closure.len().to_string());
    s.push('\n');
    for path in closure {
        s.push_str(path);
        s.push('\n');
    }
    s.push_str("identity\n");
    s.push_str(if production { "production\n" } else { "dev\n" });
    s
}

/// Startup checks (design §3.2). Any failure names the check and refuses the
/// whole start, not just the microVM profiles (V6).
pub fn check_host(host: &Host) -> Result<(), String> {
    check_vm_dir(host)?;
    check_kvm()?;
    Ok(())
}

fn check_vm_dir(host: &Host) -> Result<(), String> {
    let dir = &host.vm_dir;
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) => return Err(format!("--vm-dir {}: {e}", dir.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("--vm-dir {} must not be a symlink", dir.display()));
    }
    if !meta.is_dir() {
        return Err(format!("--vm-dir {} is not a directory", dir.display()));
    }
    let euid = nsbx_sys::euid();
    use std::os::unix::fs::MetadataExt;
    if meta.uid() != euid {
        return Err(format!(
            "--vm-dir {} is owned by {}, not the supervisor uid {euid}",
            dir.display(),
            meta.uid()
        ));
    }
    let mode = meta.mode() & 0o777;
    if mode != 0o700 {
        return Err(format!(
            "--vm-dir {} has mode {mode:o}, want 700",
            dir.display()
        ));
    }
    // Sweep leftovers from a killed supervisor (design §3.7). Never follows
    // symlinks: a leftover entry could be one.
    let entries = fs::read_dir(dir).map_err(|e| format!("--vm-dir {}: {e}", dir.display()))?;
    for ent in entries {
        let ent = ent.map_err(|e| e.to_string())?;
        let name = ent.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("vm-") || name.starts_with("stale-") {
            let ty = ent.file_type().map_err(|e| e.to_string())?;
            if ty.is_dir() && !ty.is_symlink() {
                fs::remove_dir_all(ent.path()).map_err(|e| e.to_string())?;
            } else {
                // A symlink or regular file leftover: unlink it without
                // following the link.
                fs::remove_file(ent.path()).map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}

fn check_kvm() -> Result<(), String> {
    let c = CString::new("/dev/kvm").map_err(|_| "nul".to_string())?;
    let kvm = nsbx_sys::open_rw(&c).map_err(|e| format!("cannot open /dev/kvm read/write: {e}"))?;
    let version = nsbx_sys::ioctl(kvm.as_raw_fd(), KVM_GET_API_VERSION, 0)
        .map_err(|e| format!("KVM_GET_API_VERSION: {e}"))?;
    if version != KVM_API_12 {
        return Err(format!("KVM_GET_API_VERSION returned {version}, want 12"));
    }
    // The supervisor must be able to create a VM (design §3.2 check 2).
    let vm_fd = nsbx_sys::ioctl(kvm.as_raw_fd(), KVM_CREATE_VM, 0)
        .map_err(|e| format!("KVM_CREATE_VM: {e}"))?;
    if vm_fd < 0 {
        return Err(format!("KVM_CREATE_VM returned {vm_fd}"));
    }
    nsbx_sys::close_fd(vm_fd as i32).map_err(|e| e.to_string())?;
    // Check 3: the jailed VMM opens /dev/kvm and creates a VM from inside a
    // throwaway user namespace, so a /dev/kvm that is only usable by the
    // supervisor's own uid fails the whole start (design §3.2 step 3, E7/E14).
    check_kvm_in_userns()
}

/// Prove `KVM_CREATE_VM` works inside a slot-mapped user namespace. A
/// non-root supervisor maps only its own uid (`map_caller`); root maps a
/// two-range slot (`map_slot`), matching how a job is actually launched.
fn check_kvm_in_userns() -> Result<(), String> {
    let (out_r, out_w) = nsbx_sys::pipe().map_err(|e| e.to_string())?;
    let (sync_r, sync_w) = nsbx_sys::pipe().map_err(|e| e.to_string())?;
    let out_w_fd = out_w.as_raw_fd();
    let sync_r_fd = sync_r.as_raw_fd();
    let child = nsbx_sys::clone3(
        nsbx_sys::CloneFlags::NEWUSER | nsbx_sys::CloneFlags::PIDFD,
        None,
        move || {
            let mut byte = [0u8; 1];
            let _ = nsbx_sys::read_fd(sync_r_fd, &mut byte);
            let c = CString::new("/dev/kvm").expect("nul");
            let result: i64 = match nsbx_sys::open_rw(&c) {
                Ok(fd) => nsbx_sys::ioctl(fd.as_raw_fd(), KVM_CREATE_VM, 0).unwrap_or(-1),
                Err(_) => -1,
            };
            let _ = nsbx_sys::write_fd(out_w_fd, result.to_string().as_bytes());
        },
    )
    .map_err(|e| e.to_string())?;
    drop(out_w);
    if nsbx_sys::euid() == 0 {
        nsbx_sys::map_slot(child.pid, 2_000_000).map_err(|e| e.to_string())?;
    } else {
        nsbx_sys::map_caller(child.pid).map_err(|e| e.to_string())?;
    }
    nsbx_sys::write_fd(sync_w.as_raw_fd(), b"x").map_err(|e| e.to_string())?;
    drop(sync_w);
    nsbx_sys::wait_pidfd(child.pidfd.as_raw_fd()).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 32];
    let n = nsbx_sys::read_fd(out_r.as_raw_fd(), &mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf[..n]);
    let vm_fd: i64 = text.trim().parse().map_err(|_| "bad KVM probe result".to_string())?;
    if vm_fd < 0 {
        return Err("KVM_CREATE_VM failed inside a slot-mapped user namespace".into());
    }
    Ok(())
}

/// The `vm-dir/vm-<id>/` directory and the three vsock listeners for one job.
/// Bound before the VMM starts so Firecracker can connect to them (design §2.9).
pub struct VsockDir {
    job_dir: PathBuf,
    status: UnixListener,
    stdout: UnixListener,
    stderr: UnixListener,
}

impl VsockDir {
    fn create(vm_dir: &Path, id: &str) -> Result<Self, String> {
        let job_dir = vm_dir.join(format!("vm-{id}"));
        fs::create_dir(&job_dir).map_err(|e| format!("vm dir: {e}"))?;
        fs::set_permissions(&job_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        let status = bind_sock(&job_dir, "v.sock_1024")?;
        let stdout = bind_sock(&job_dir, "v.sock_1025")?;
        let stderr = bind_sock(&job_dir, "v.sock_1026")?;
        Ok(Self {
            job_dir,
            status,
            stdout,
            stderr,
        })
    }
}

fn bind_sock(dir: &Path, name: &str) -> Result<UnixListener, String> {
    let path = dir.join(name);
    UnixListener::bind(&path).map_err(|e| format!("bind {}: {e}", path.display()))
}

/// Allocate the cgroup, write the sealed job spec and `fc.json`, bind the three
/// vsock listeners, then `clone3` stage 2 in VMM-jail mode. Returns the running
/// VM once the jail init is up; the caller accepts the vsock connections and
/// hands them to the warden.
#[allow(clippy::too_many_arguments)]
pub fn spawn(
    host: &Host,
    layout: &nsbx_cgroup::Layout,
    id: &str,
    spec: &str,
    vm_policy: &VmPolicy,
    vcpus: u32,
    guest_mem: u64,
    overhead: u64,
    pids_max: u32,
    cpu: Option<(u64, u64)>,
    idmap: IdMap,
    idmap_sock: Option<&Path>,
    vmm_seccomp: &[u8],
    production: bool,
) -> Result<(RunningVm, VsockDir), String> {
    // The cgroup covers the guest RAM plus the VMM's own overhead, with no swap
    // and oom.group so a host OOM kills the whole job (design §3.3 step 2).
    let mem_mib = guest_mem / (1024 * 1024);
    let fc = FcConfig::new(vm_policy, vcpus, mem_mib);
    let fc_json = serde_json::to_string(&fc).map_err(|e| e.to_string())?;
    let vsock = VsockDir::create(&host.vm_dir, id)?;
    let write = |name: &str, body: &str| -> Result<(), String> {
        fs::write(vsock.job_dir.join(name), body).map_err(|e| format!("{name}: {e}"))
    };
    // The job spec is the same sealed bytes stage 2 reads in the guest; it must
    // be written before the VMM starts and before the cgroup limits are in
    // force, so a size cap is enforced here.
    if spec.len() > 1024 * 1024 {
        let _ = fs::remove_dir_all(&vsock.job_dir);
        return Err("job spec exceeds 1 MiB".into());
    }
    // Firecracker reports the block-device size of a drive in whole 512-byte
    // sectors, so a spec that is not a multiple of 512 would be truncated.
    // Pad with NULs; stage 2 strips them when it reads /dev/vdb.
    let mut spec_padded = spec.as_bytes().to_vec();
    let rem = spec_padded.len() % 512;
    if rem != 0 {
        spec_padded.resize(spec_padded.len() + (512 - rem), 0);
    }
    if let Err(e) = fs::write(vsock.job_dir.join("spec"), &spec_padded)
        .map_err(|e| format!("spec: {e}"))
        .and_then(|_| write("fc.json", &fc_json))
        .and_then(|_| {
            fs::write(vsock.job_dir.join("vmm-seccomp.bin"), vmm_seccomp)
                .map_err(|e| format!("vmm-seccomp.bin: {e}"))
        })
    {
        let _ = fs::remove_dir_all(&vsock.job_dir);
        return Err(e);
    }

    let total_mem = guest_mem.checked_add(overhead).ok_or("memory overflows")?;
    let job = match layout.create_job(
        id,
        nsbx_cgroup::Limits {
            memory_max: total_mem,
            pids_max,
            cpu_quota_us: cpu.map(|p| p.0),
            cpu_period_us: cpu.map(|p| p.1),
        },
    ) {
        Ok(job) => job,
        Err(e) => {
            let _ = fs::remove_dir_all(&vsock.job_dir);
            return Err(e.to_string());
        }
    };
    // Memory accounting on the host must include swap=0 and oom.group=1, which
    // `create_job` writes; the VMM runs inside this cgroup. Everything after
    // `create_job` runs through a closure so that any failure kills the VMM,
    // removes the cgroup and deletes the per-job directory (design §3.7).
    let firecracker = &vm_policy.vmm;
    let kernel = &vm_policy.kernel;
    let image = &vm_policy.image;
    let job_dir = vsock.job_dir.clone();
    let mut job = Some(job);
    let result = (|| -> Result<RunningVm, String> {
        let closure = spawn::closure_of(Path::new(firecracker)).map_err(|e| e.to_string())?;
        let vm_spec = render_vm_spec(
            firecracker,
            kernel,
            image,
            &job_dir.display().to_string(),
            &closure,
            production,
        );

        let program = open_stage2()?;
        let (report_r, report_w) = nsbx_sys::pipe().map_err(|e| e.to_string())?;
        let (sync_r, sync_w) = nsbx_sys::pipe().map_err(|e| e.to_string())?;
        let (spec_r, spec_w) = nsbx_sys::pipe().map_err(|e| e.to_string())?;
        write_all(spec_w.as_raw_fd(), vm_spec.as_bytes())?;
        drop(spec_w);
        let argv0 = CString::new("nsbx-stage2").map_err(|_| "nul".to_string())?;
        let argv1 = CString::new("vmm").map_err(|_| "nul".to_string())?;
        let argv_id = CString::new(id.to_string()).map_err(|_| "nul".to_string())?;
        let program_fd = program.as_raw_fd();
        let report = report_w.as_raw_fd();
        let sync = sync_r.as_raw_fd();
        let spec_fd = spec_r.as_raw_fd();
        let job_fd = job.as_ref().expect("job").as_fd().as_raw_fd();
        let child = nsbx_sys::clone3(
            nsbx_sys::CloneFlags::SANDBOX,
            Some(job_fd),
            move || {
                // Linux 6.6 clears the capability sets if this image is replaced
                // before the uid map exists. The parent writes the map, then the
                // sync byte; exec only after that keeps namespace-root capabilities
                // (same as spawn.rs). No pre-dup2 here: stage2_exec installs the
                // keep-list itself.
                let mut mapped = [0u8; 1];
                let _ = nsbx_sys::read_fd(sync, &mut mapped);
                // No stdout/stderr: Firecracker logs go to /dev/null in the jail.
                let err = nsbx_sys::stage2_exec(
                    program_fd,
                    &[argv0.as_c_str(), argv1.as_c_str(), argv_id.as_c_str()],
                    report,
                    sync,
                    Some(spec_fd),
                    None,
                );
                let _ = nsbx_sys::write_fd(2, err.to_string().as_bytes());
            },
        )
        .map_err(|e| e.to_string())?;
        drop(report_w);
        drop(sync_r);
        drop(spec_r);
        drop(program);
        if let Err(err) = spawn::apply_idmap(&idmap, child.pid, idmap_sock) {
            return Err(err);
        }
        write_all(sync_w.as_raw_fd(), b"x")?;
        drop(sync_w);
        nonblock(&report_r)?;
        Ok(RunningVm {
            report: report_r,
            pidfd: child.pidfd,
            job: job.take().expect("job"),
        })
    })();
    match result {
        Ok(running) => Ok((running, vsock)),
        Err(err) => {
            if let Some(j) = job.take() {
                let _ = j.kill();
                let _ = j.wait_empty(Duration::from_secs(2));
                let _ = j.remove();
            }
            let _ = fs::remove_dir_all(&job_dir);
            Err(err)
        }
    }
}

fn open_stage2() -> Result<OwnedFd, String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let path = me
        .parent()
        .ok_or_else(|| "supervisor path has no parent".to_string())?
        .join("nsbx-stage2");
    if !path.exists() {
        return Err(format!(
            "stage2 is not next to the supervisor ({})",
            path.display()
        ));
    }
    let text = path
        .to_str()
        .ok_or_else(|| "stage2 path is not utf-8".to_string())?;
    let c = CString::new(text).map_err(|_| "nul in stage2 path".to_string())?;
    nsbx_sys::open_opath(&c).map_err(|e| e.to_string())
}

fn nonblock(fd: &OwnedFd) -> Result<(), String> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    let flags = fcntl_getfl(fd).map_err(|e| e.to_string())?;
    fcntl_setfl(fd, flags | OFlags::NONBLOCK).map_err(|e| e.to_string())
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

/// Accept exactly one connection on each vsock listener, bounded by
/// `boot_timeout_ms` from the VMM exec (design §3.3 step 7). Returns the three
/// accepted streams (status, stdout, stderr) plus a write-dup of the status
/// stream that the supervisor keeps for the host→guest TERM control byte
/// (design §2.9), all as non-blocking fds.
pub fn accept_vsock(
    mut vsock: VsockDir,
    boot_timeout: Duration,
) -> Result<(OwnedFd, OwnedFd, OwnedFd, OwnedFd), String> {
    let deadline = std::time::Instant::now() + boot_timeout;
    let accept = |listener: &mut UnixListener, label: &str| -> Result<UnixStream, String> {
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(true).map_err(|e| e.to_string())?;
                    return Ok(stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return Err(format!(
                            "timed out waiting for the guest's {label} connection"
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(format!("accept {label}: {e}")),
            }
        }
    };
    // The order the guest connects does not matter: each port accepts once.
    let status = accept(&mut vsock.status, "status")?;
    let term = status.try_clone().map_err(|e| e.to_string())?;
    let stdout = accept(&mut vsock.stdout, "stdout")?;
    let stderr = accept(&mut vsock.stderr, "stderr")?;
    drop(vsock);
    Ok((
        OwnedFd::from(status),
        OwnedFd::from(stdout),
        OwnedFd::from(stderr),
        OwnedFd::from(term),
    ))
}

/// Tear down the VM directory. `remove_dir_all` does not follow symlinks (it
/// unlinks a symlink entry itself, never its target), so a VMM that created a
/// symlink cannot make the supervisor delete anything outside the directory.
pub fn remove_job_dir(vm_dir: &Path, id: &str) {
    let dir = vm_dir.join(format!("vm-{id}"));
    let _ = fs::remove_dir_all(&dir);
}
