//! Linux server. One connection, one job, `read(2)` only.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nsbx_core::epoch::{Epoch, Ticket};
use nsbx_policy::bundle::PolicyBundle;
use nsbx_policy::narrow::Principal;
use nsbx_policy::profile::{Backend, ProcMode};
use nsbx_proto::frame::{self, FrameType, HEADER_LEN, MAX_FRAME_LEN};
use nsbx_proto::msg::{
    self, Accepted, ArtifactInfo, Cleanup, ErrorCategory, ErrorV1, Hello, HelloAck, Rejected,
    ResultV1, Started, Stream, Submit, TerminationReason,
};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde::Serialize;

use crate::spawn::{self, Sandbox};

const INITIAL_WINDOW: u64 = 16 * 1024;

#[derive(Debug)]
struct Config {
    socket: Option<PathBuf>,
    policy: Option<PathBuf>,
    seccomp: Option<PathBuf>,
    principals: Option<PathBuf>,
    etc: Option<PathBuf>,
    idmap: Option<PathBuf>,
    runtimes: BTreeMap<String, String>,
    check: bool,
    strict: bool,
    microvm: bool,
    vm_dir: Option<PathBuf>,
    vcpus_max: Option<u32>,
}

pub fn run() -> Result<(), String> {
    let cfg = parse(std::env::args().skip(1))?;
    let gaps = sysctl_gaps();
    if cfg.check {
        // `--check --microvm` also runs the §3.2 host checks (vm-dir and KVM)
        // and refuses to succeed when either fails, even in dev mode.
        if cfg.microvm {
            let vm_dir = cfg.vm_dir.clone().ok_or("--microvm needs --vm-dir")?;
            let vcpus_max = cfg.vcpus_max.ok_or("--microvm needs --vcpus-max")?;
            let host = crate::vm::Host {
                vm_dir,
                vcpus_max,
                vmm_seccomp: Vec::new(),
            };
            crate::vm::check_host(&host)?;
            // §3.2 steps 4-5 need the policy and runtime inputs. When the
            // operator supplied them all, tie each microVM profile and check
            // its vcpus too (design §2.5, Test 16).
            if let (Some(policy_dir), Some(seccomp), Some(etc)) = (
                cfg.policy.as_deref(),
                cfg.seccomp.as_deref(),
                cfg.etc.as_deref(),
            ) && !cfg.runtimes.is_empty()
            {
                let policy = PolicyBundle::load_dir(policy_dir).map_err(|e| e.to_string())?;
                let vmm_seccomp =
                    nsbx_policy::bpf::compile_vmm(seccomp).map_err(|e| e.to_string())?;
                let vmm_sha = nsbx_policy::bpf::vmm_sha256(&vmm_seccomp);
                check_microvm_profiles(&policy, &cfg.runtimes, seccomp, etc, &vmm_sha, vcpus_max)?;
            }
        }
        return finish_check(&gaps, cfg.strict);
    }
    if cfg.strict && !gaps.is_empty() {
        return Err(gaps.join("; "));
    }
    if !dev_mode() && !gaps.is_empty() {
        return Err(gaps.join("; "));
    }
    ensure_delegated()?;
    let socket = cfg.socket.ok_or("missing --socket")?;
    let policy = PolicyBundle::load_dir(cfg.policy.as_deref().ok_or("missing --policy")?)
        .map_err(|e| e.to_string())?;
    let seccomp = cfg.seccomp.ok_or("missing --seccomp")?;
    let principals = load_principals(cfg.principals.as_deref().ok_or("missing --principals")?)?;
    let etc = cfg.etc.ok_or("missing --etc")?;
    if cfg.runtimes.is_empty() {
        return Err("missing --runtime NAME=/nix/store/...".into());
    }
    for path in cfg.runtimes.values() {
        if !spawn::is_store_path(path) {
            return Err(format!("{path} is not a store path"));
        }
    }
    let layout = nsbx_cgroup::Layout::establish().map_err(|e| e.to_string())?;
    layout.reap_abandoned().map_err(|e| e.to_string())?;
    // With `--microvm`, every prerequisite must be present before the socket
    // opens (V6, design §3.2). A failed check refuses the whole start.
    let vm_host = if cfg.microvm {
        let vm_dir = cfg.vm_dir.clone().ok_or("--microvm needs --vm-dir")?;
        let vcpus_max = cfg.vcpus_max.ok_or("--microvm needs --vcpus-max")?;
        let vmm_seccomp = nsbx_policy::bpf::compile_vmm(&seccomp).map_err(|e| e.to_string())?;
        let vmm_sha = nsbx_policy::bpf::vmm_sha256(&vmm_seccomp);
        let host = crate::vm::Host {
            vm_dir,
            vcpus_max,
            vmm_seccomp,
        };
        crate::vm::check_host(&host)?;
        // Each microVM profile's co-built `policy.json.vm` must tie, and its
        // vcpus must fit within --vcpus-max (design §3.2 steps 4 and 5).
        check_microvm_profiles(
            &policy,
            &cfg.runtimes,
            &seccomp,
            &etc,
            &vmm_sha,
            host.vcpus_max,
        )?;
        Some(host)
    } else {
        None
    };
    if socket.exists() {
        std::fs::remove_file(&socket).map_err(|e| e.to_string())?;
    }
    let listener =
        UnixListener::bind(&socket).map_err(|e| format!("bind {}: {e}", socket.display()))?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| e.to_string())?;
    let pid_path = socket.with_extension("pid");
    std::fs::write(&pid_path, std::process::id().to_string()).map_err(|e| e.to_string())?;
    eprintln!("nsbx-supervisor listening {}", socket.display());
    for conn in listener.incoming() {
        let stream = match conn {
            Ok(stream) => stream,
            Err(err) => return Err(err.to_string()),
        };
        let fd = stream.as_raw_fd();
        let (_pid, uid, _gid) = nsbx_sys::peer_cred(fd).map_err(|e| e.to_string())?;
        let me = nsbx_sys::euid();
        if uid != me {
            eprintln!("rejected uid {uid}");
            drop(stream);
            continue;
        }
        stream.set_nonblocking(true).map_err(|e| e.to_string())?;
        let host = Host {
            policy: &policy,
            seccomp: &seccomp,
            principals: &principals,
            etc: &etc,
            runtimes: &cfg.runtimes,
            idmap: cfg.idmap.as_deref(),
            layout: &layout,
            vm: vm_host.clone(),
        };
        if let Err(err) = serve(&stream, &host) {
            eprintln!("connection: {err}");
        }
    }
    Ok(())
}

fn finish_check(gaps: &[String], strict: bool) -> Result<(), String> {
    if gaps.is_empty() {
        return Ok(());
    }
    if strict || !dev_mode() {
        return Err(gaps.join("; "));
    }
    println!("insecure_dev_mode");
    Ok(())
}

/// §3.2 steps 4-5: every microVM profile's co-built `policy.json.vm` must tie
/// (store paths exist, hashes match, the VMM seccomp hash matches) and its
/// `vcpus` must fit within `--vcpus-max`. A failed check refuses the whole
/// start, not just the microVM profiles (design §2.5, §3.2, Test 16).
fn check_microvm_profiles(
    policy: &PolicyBundle,
    runtimes: &BTreeMap<String, String>,
    seccomp: &Path,
    etc: &Path,
    vmm_sha: &str,
    vcpus_max: u32,
) -> Result<(), String> {
    for (name, path) in runtimes {
        let Some(profile) = policy.get(name) else {
            continue;
        };
        if profile.backend != Backend::Microvm {
            continue;
        }
        let tied = tie_runtime(path, name, profile, seccomp, etc)?;
        let Some(vm) = tied.vm.as_ref() else {
            return Err(format!(
                "microvm profile {name} has no policy.json vm object"
            ));
        };
        if vm.vmm_seccomp_sha256 != vmm_sha {
            return Err(format!(
                "microvm profile {name}: vmm seccomp hash {} does not match compiled {vmm_sha}",
                vm.vmm_seccomp_sha256
            ));
        }
        let vcpus = profile
            .vm
            .ok_or_else(|| format!("microvm profile {name} has no [vm] table"))?
            .vcpus;
        if vcpus > vcpus_max {
            return Err(format!(
                "microvm profile {name} asks for {vcpus} vcpus, above --vcpus-max {vcpus_max}",
            ));
        }
    }
    Ok(())
}

fn dev_mode() -> bool {
    cfg!(feature = "insecure-dev-mode")
}

fn ensure_delegated() -> Result<(), String> {
    if std::env::var_os("NSBX_DELEGATED").is_some() || std::env::var_os("NIX_BUILD_TOP").is_some() {
        return Ok(());
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let status = std::process::Command::new("systemd-run")
        .args([
            "--user",
            "--scope",
            "-p",
            "Delegate=yes",
            "--setenv=NSBX_DELEGATED=1",
            "--",
        ])
        .arg(me)
        .args(std::env::args().skip(1))
        .status()
        .map_err(|e| format!("systemd-run: {e}"))?;
    std::process::exit(status.code().unwrap_or(1));
}

fn serve(stream: &UnixStream, host: &Host<'_>) -> Result<(), String> {
    let mut live = None;
    let result = serve_loop(stream, host, &mut live);
    if let Some(job) = live.take() {
        release(job);
    }
    result
}

fn release(job: Live) {
    let _ = job.box_.job.kill();
    let _ = job.box_.job.wait_empty(Duration::from_secs(2));
    // `finish`/`finish_vm` already reaped both children once the job reached a
    // terminal state. On any other teardown path (client disconnect, cancel
    // mid-run, supervisor stop) the stage-2/VMM and warden children are still
    // unreaped, so reap them here to avoid leaking zombies (design §3.7 step 2).
    if !job.finished {
        // `nsbx-warden` does not run inside `job.box_.job`, so the cgroup kill
        // above does not reach it. It may be blocked in a blocking
        // `write(STDOUT_OUT/STDERR_OUT/STATUS_OUT)` to a pipe whose read ends we
        // still hold open. SIGKILL always terminates it (a blocked pipe write is
        // interruptible), and closing the read ends is defence in depth, so
        // teardown can never deadlock on a full pipe or a wedged warden
        // (design §3.7, Tests 19 & 32).
        let _ = nsbx_sys::pidfd_send_signal(job.warden.as_fd(), libc::SIGKILL);
        drop(job.box_.stdout);
        drop(job.box_.stderr);
        drop(job.box_.status);
        let _ = nsbx_sys::wait_pidfd(job.box_.pidfd.as_raw_fd());
        let _ = nsbx_sys::wait_pidfd(job.warden.as_raw_fd());
    }
    let _ = job.box_.job.remove();
    if let Some((dir, id)) = &job.vm_cleanup {
        crate::vm::remove_job_dir(dir, id);
    }
}

/// Send the host→guest TERM control byte 0x01 on the status connection. Guest
/// PID 1 forwards SIGTERM to the workload's process group (design §2.9).
fn send_term_byte(job: &Live) {
    if let Some(term) = &job.vm_term {
        let _ = nsbx_sys::write_fd(term.as_raw_fd(), &[0x01]);
    }
}

fn serve_loop(stream: &UnixStream, host: &Host<'_>, live: &mut Option<Live>) -> Result<(), String> {
    let fd = stream.as_raw_fd();
    let mut buf = Vec::new();
    let mut hello = false;
    let mut partial_at: Option<Instant> = None;
    let mut done: BTreeMap<String, (String, Vec<u8>)> = BTreeMap::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(job) = live.as_mut() {
            pump(fd, job)?;
        }
        // Tear down before sending the terminal frame: the client observes the
        // result only after the job directory and cgroup are gone (design §3.7,
        // Test 32's "no leftover" check), so the cleanup must not race the send.
        if live.as_ref().is_some_and(|job| job.finished) {
            let job = live.take().expect("checked");
            let payload = job.result.clone();
            let id = job.id.clone();
            let hash = job.hash.clone();
            release(job);
            done.insert(id, (hash, payload.clone()));
            send_raw(fd, &payload)?;
        }
        if buf.is_empty() {
            partial_at = None;
        } else if partial_at.is_none() {
            partial_at = Some(Instant::now());
        }
        if partial_at.is_some_and(|t| t.elapsed() >= Duration::from_secs(5)) {
            send_error(fd, "frame body exceeded 5s")?;
            return Ok(());
        }
        let mut polls = vec![PollFd::new(stream, PollFlags::IN)];
        // A running job also has to notice cancel grace and pipe readability.
        if live.is_some() {
            let timeout = Timespec {
                tv_sec: 0,
                tv_nsec: 50_000_000,
            };
            let _ = poll(&mut polls, Some(&timeout)).map_err(|e| e.to_string())?;
        }
        let n = match nsbx_sys::read_fd(fd, &mut tmp) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(err) if would_block(&err) => {
                if live.is_none() {
                    let wait = if buf.is_empty() {
                        None
                    } else {
                        Some(Timespec {
                            tv_sec: 5,
                            tv_nsec: 0,
                        })
                    };
                    let _ = poll(&mut polls, wait.as_ref()).map_err(|e| e.to_string())?;
                }
                continue;
            }
            Err(err) => return Err(err.to_string()),
        };
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > HEADER_LEN + MAX_FRAME_LEN as usize {
            send_error(fd, "frame exceeds 65536 bytes")?;
            return Ok(());
        }
        loop {
            let decoded = frame::decode(&buf).map_err(|e| e.to_string())?;
            let Some((frame, used)) = decoded else { break };
            let ty = frame.ty;
            let payload = frame.payload.to_vec();
            buf.drain(..used);
            if !hello && ty != FrameType::Hello {
                send_error(fd, "Hello must be the first frame")?;
                return Ok(());
            }
            match ty {
                FrameType::Hello => {
                    let hello_msg: Hello =
                        serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                    if !hello_msg.proto.contains(&msg::PROTOCOL_VERSION) {
                        send_error(fd, "unsupported protocol")?;
                        return Ok(());
                    }
                    let ack = HelloAck {
                        proto: msg::PROTOCOL_VERSION,
                        supervisor: "nsbx-supervisor/0.1".into(),
                        features: serde_json::Map::from_iter([
                            ("namespace".into(), serde_json::Value::Bool(true)),
                            ("microvm".into(), serde_json::Value::Bool(host.vm.is_some())),
                            ("egress_proxy".into(), serde_json::Value::Bool(false)),
                        ]),
                        profiles: host.policy.names().map(str::to_string).collect(),
                    };
                    send_json(fd, FrameType::HelloAck, &ack)?;
                    hello = true;
                }
                FrameType::Submit => {
                    if live.is_some() {
                        send_error(fd, "a job is already running")?;
                        return Ok(());
                    }
                    let submit: Submit =
                        serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                    if let Some((hash, exited)) = done.get(&submit.job_id.to_string()) {
                        if hash == &submit.request_hash {
                            send_raw(fd, exited)?;
                            continue;
                        }
                        send_error(fd, "job_id was already used with a different request")?;
                        return Ok(());
                    }
                    match start_job(fd, &submit, host)? {
                        JobStart::Live(job) => *live = Some(job),
                        JobStart::Exited { id, hash, payload } => {
                            done.insert(id, (hash, payload.clone()));
                            send_raw(fd, &payload)?;
                        }
                    }
                }
                FrameType::Credit => {
                    let credit = msg::Credit::parse(&payload).map_err(|e| e.to_string())?;
                    if let Some(job) = live.as_mut()
                        && job.id == credit.job_id.to_string()
                    {
                        job.credit = job.credit.saturating_add(u64::from(credit.bytes));
                    }
                }
                FrameType::Cancel => {
                    let cancel: msg::Cancel =
                        serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
                    if let Some(job) = live.as_mut()
                        && job.id == cancel.job_id.to_string()
                    {
                        job.epoch.bump();
                        // Clamp the client's grace request to the profile's
                        // io.grace_max_ms (design §3.6 Cancel row: min(grace, profile)).
                        let grace = cancel.grace_ms.min(job.grace_max_ms);
                        job.cancel = Some(Instant::now() + Duration::from_millis(u64::from(grace)));
                        if job.vm {
                            // The guest forwards SIGTERM to the workload's process
                            // group on control byte 0x01 (design §2.9).
                            send_term_byte(job);
                        } else {
                            let _ = nsbx_sys::pidfd_send_signal(job.box_.pidfd.as_fd(), 15);
                        }
                    }
                }
                FrameType::Ping => send_raw_type(fd, FrameType::Pong, &payload)?,
                _ => {
                    send_error(fd, "unsupported frame")?;
                    return Ok(());
                }
            }
        }
    }
}

/// The outcome of accepting a `Submit`. A microVM boot timeout produces a
/// terminal frame synchronously (there is no live job to pump), which must still
/// be cached in `done` so a resubmission replays it instead of re-running the
/// job (design §3.8).
// The enum is returned once per submission, so the large `Live` payload is not
// worth boxing.
#[allow(clippy::large_enum_variant)]
enum JobStart {
    Live(Live),
    Exited {
        id: String,
        hash: String,
        payload: Vec<u8>,
    },
}

struct Live {
    id: String,
    hash: String,
    policy_hash: String,
    output_cap: u64,
    box_: Sandbox,
    credit: u64,
    seq: u64,
    stdout_bytes: u64,
    stderr_bytes: u64,
    started: Instant,
    wall_at: Instant,
    wall_hit: bool,
    cpu_budget_ms: u64,
    cpu_hit: bool,
    grace_max_ms: u32,
    epoch: Epoch,
    ticket: Ticket,
    cancel: Option<Instant>,
    sandbox_done: bool,
    out_open: bool,
    err_open: bool,
    report: Vec<u8>,
    finished: bool,
    result: Vec<u8>,
    runtime: String,
    truncated: bool,
    warden: std::os::fd::OwnedFd,
    backend: msg::Backend,
    vm: bool,
    started_sent: bool,
    boot_at: Option<Instant>,
    status_buf: Vec<u8>,
    vm_setup_failed: Option<String>,
    vm_exit: Option<String>,
    vm_cleanup: Option<(PathBuf, String)>,
    vm_term: Option<std::os::fd::OwnedFd>,
}

struct Host<'a> {
    policy: &'a PolicyBundle,
    seccomp: &'a Path,
    principals: &'a BTreeMap<String, Principal>,
    etc: &'a Path,
    runtimes: &'a BTreeMap<String, String>,
    idmap: Option<&'a Path>,
    layout: &'a nsbx_cgroup::Layout,
    vm: Option<crate::vm::Host>,
}

fn start_job(fd: i32, submit: &Submit, host: &Host<'_>) -> Result<JobStart, String> {
    let Host {
        policy,
        seccomp,
        principals,
        etc,
        runtimes,
        idmap: idmap_sock,
        layout,
        vm,
    } = host;
    let Some(principal) = principals.get(&submit.principal) else {
        reject(
            fd,
            submit,
            "unknown_principal",
            "principal",
            &submit.principal,
        )?;
        return Err("unknown principal".into());
    };
    if !submit.files.is_empty() || submit.stdin_b64.is_some() {
        reject(fd, submit, "input_unsupported", "files", "inline input")?;
        return Err("inline input is not implemented".into());
    }
    let principal_json = serde_json::to_string(principal).map_err(|e| e.to_string())?;
    let request_json = serde_json::to_string(&submit.request).map_err(|e| e.to_string())?;
    let effective = match policy.narrow_json(&principal_json, &request_json) {
        Ok(value) => value,
        Err(nsbx_policy::bundle::BundleError::Denied(denial)) => {
            let rejected = Rejected {
                job_id: submit.job_id,
                error: ErrorV1 {
                    category: ErrorCategory::Policy,
                    code: denial.code.into(),
                    message: denial.hint.clone(),
                    retryable: false,
                    field: Some(denial.field),
                    requested: denial.requested,
                    allowed: denial.allowed,
                    hint: Some(denial.hint),
                },
            };
            send_json(fd, FrameType::Rejected, &rejected)?;
            return Err(format!("denied {}", denial.code));
        }
        Err(err) => {
            send_error(fd, &err.to_string())?;
            return Err(err.to_string());
        }
    };
    let profile_name = effective["profile"].as_str().unwrap_or("");
    let profile = policy
        .get(profile_name)
        .ok_or_else(|| format!("unknown profile {profile_name}"))?;
    if effective["network"].as_str() == Some("egress-proxy") {
        reject(fd, submit, "unsupported_feature", "network", "egress-proxy")?;
        return Err("egress proxy is not implemented".into());
    }
    // Default-off (V1 / Test 3): a microVM profile is refused before any
    // --runtime lookup or tie_runtime, so the submission gets
    // Rejected{unsupported_feature, field: backend}, not a "no --runtime" drop.
    if profile.backend == Backend::Microvm {
        let Some(vm_host) = vm else {
            reject(fd, submit, "unsupported_feature", "backend", "microvm")?;
            return Err("microvm backend is not enabled".into());
        };
        let given = runtimes
            .get(profile_name)
            .ok_or_else(|| format!("no --runtime for {profile_name}"))?;
        let tied = tie_runtime(given, profile_name, profile, seccomp, etc)?;
        // Re-verify the VMM seccomp hash at claim time, not just at startup
        // (design §2.3: each hash is recomputed when the job is claimed).
        if let Some(vm_policy) = &tied.vm {
            let vmm_sha = nsbx_policy::bpf::vmm_sha256(&vm_host.vmm_seccomp);
            if vm_policy.vmm_seccomp_sha256 != vmm_sha {
                return Err(format!(
                    "microvm profile {profile_name}: vmm seccomp hash changed since startup"
                ));
            }
        }
        return start_microvm_job(
            fd,
            submit,
            vm_host,
            layout,
            *idmap_sock,
            profile,
            &effective,
            &tied,
        );
    }
    let given = runtimes
        .get(profile_name)
        .ok_or_else(|| format!("no --runtime for {profile_name}"))?;
    let tied = tie_runtime(given, profile_name, profile, seccomp, etc)?;
    let runtime = tied.env.to_str().ok_or("runtime path is not utf-8")?;
    let argv0 = effective["argv"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .ok_or_else(|| "effective argv is empty".to_string())?;
    let bin = Path::new(runtime).join("bin").join(argv0);
    let real = std::fs::canonicalize(&bin).map_err(|e| format!("{}: {e}", bin.display()))?;
    let real_s = real
        .to_str()
        .ok_or_else(|| "executable path is not utf-8".to_string())?;
    let root = spawn::store_root(real_s)?;
    let closure = spawn::closure_of(&real)?;
    let mut argv = Vec::new();
    let Some(items) = effective["argv"].as_array() else {
        return Err("effective argv is not a list".into());
    };
    for (i, item) in items.iter().enumerate() {
        let text = item
            .as_str()
            .ok_or_else(|| format!("argv[{i}] is not a string"))?;
        if text.contains('\n') {
            return Err("argv contains a newline".into());
        }
        if i == 0 {
            argv.push(real_s.to_string());
        } else {
            argv.push(text.to_string());
        }
    }
    let memory = effective["limits"]["memory_bytes"]
        .as_u64()
        .unwrap_or(512 * 1024 * 1024);
    let wall_ms = effective["limits"]["wall_ms"].as_u64().unwrap_or(60_000);
    let cpu_ms = effective["limits"]["cpu_ms"].as_u64().unwrap_or(0);
    let output_cap = effective["limits"]["output_bytes"]
        .as_u64()
        .unwrap_or(1024 * 1024);
    let pids = effective["limits"]["pids"].as_u64().unwrap_or(64);
    let pids = u32::try_from(pids).unwrap_or(64);
    let mut spec = render_spec(
        &root,
        &etc.display().to_string(),
        &argv,
        &closure,
        &profile.seccomp,
        seccomp,
        profile.workspace_exec,
    );
    append_identity(&mut spec, &profile.collect_prefixes)?;
    if profile.proc == ProcMode::Full {
        spec.push_str("proc\nfull\nmemory_bytes\n");
        spec.push_str(&memory.to_string());
        spec.push('\n');
    }
    send_json(
        fd,
        FrameType::Accepted,
        &Accepted {
            job_id: submit.job_id,
            slot: 0,
        },
    )?;
    let started = Instant::now();
    let map = if dev_mode() {
        spawn::IdMap::Caller
    } else {
        spawn::IdMap::Slot { base: 2_000_000 }
    };
    let cpu = if layout.controllers().contains("cpu") {
        Some((profile.cpu.quota_us, profile.cpu.period_us))
    } else {
        None
    };
    let started_box = spawn::spawn(
        layout,
        "job",
        &spec,
        memory,
        pids.max(1),
        cpu,
        map,
        *idmap_sock,
    )?;
    let warden = match crate::warden::spawn(
        started_box.stdout,
        started_box.stderr,
        started_box.status,
        output_cap,
        false,
    ) {
        Ok(warden) => warden,
        Err(err) => {
            let _ = started_box.job.kill();
            let _ = started_box.job.wait_empty(Duration::from_secs(2));
            let _ = started_box.job.remove();
            return Err(err);
        }
    };
    let sandbox = Sandbox {
        stdout: warden.stdout,
        stderr: warden.stderr,
        report: started_box.report,
        status: warden.status,
        pidfd: started_box.pidfd,
        job: started_box.job,
    };
    let setup_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    send_json(
        fd,
        FrameType::Started,
        &Started {
            job_id: submit.job_id,
            setup_us,
        },
    )?;
    let epoch = Epoch::new();
    let ticket = epoch.ticket();
    Ok(JobStart::Live(Live {
        id: submit.job_id.to_string(),
        hash: submit.request_hash.clone(),
        policy_hash: tied.policy_hash,
        output_cap,
        box_: sandbox,
        credit: INITIAL_WINDOW,
        seq: 0,
        stdout_bytes: 0,
        stderr_bytes: 0,
        started,
        wall_at: started + Duration::from_millis(wall_ms),
        wall_hit: false,
        cpu_budget_ms: cpu_ms,
        cpu_hit: false,
        grace_max_ms: profile.io.grace_max_ms,
        epoch,
        ticket,
        cancel: None,
        sandbox_done: false,
        out_open: true,
        err_open: true,
        report: Vec::new(),
        finished: false,
        result: Vec::new(),
        runtime: root,
        truncated: false,
        warden: warden.pidfd,
        backend: msg::Backend::Namespace,
        vm: false,
        started_sent: true,
        boot_at: None,
        status_buf: Vec::new(),
        vm_setup_failed: None,
        vm_exit: None,
        vm_cleanup: None,
        vm_term: None,
    }))
}

#[allow(clippy::too_many_arguments)]
fn start_microvm_job(
    fd: i32,
    submit: &Submit,
    vm_host: &crate::vm::Host,
    layout: &nsbx_cgroup::Layout,
    idmap_sock: Option<&Path>,
    profile: &nsbx_policy::Profile,
    effective: &serde_json::Value,
    tied: &TiedRuntime,
) -> Result<JobStart, String> {
    let vm_policy = tied
        .vm
        .as_ref()
        .ok_or_else(|| "microvm profile has no policy.json vm object".to_string())?;
    let vm_cfg = profile
        .vm
        .ok_or_else(|| "microvm profile has no [vm] table".to_string())?;
    // The guest root already contains the closure, so argv0 stays the bare
    // executable name; the guest resolves it under its own /bin.
    let Some(items) = effective["argv"].as_array() else {
        return Err("effective argv is not a list".into());
    };
    let mut argv = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let text = item
            .as_str()
            .ok_or_else(|| format!("argv[{i}] is not a string"))?;
        if text.contains('\n') {
            return Err("argv contains a newline".into());
        }
        argv.push(text.to_string());
    }
    let memory = effective["limits"]["memory_bytes"]
        .as_u64()
        .unwrap_or(512 * 1024 * 1024);
    let wall_ms = effective["limits"]["wall_ms"].as_u64().unwrap_or(60_000);
    let cpu_ms = effective["limits"]["cpu_ms"].as_u64().unwrap_or(0);
    let output_cap = effective["limits"]["output_bytes"]
        .as_u64()
        .unwrap_or(1024 * 1024);
    let pids = effective["limits"]["pids"].as_u64().unwrap_or(64);
    let pids = u32::try_from(pids).unwrap_or(64);
    // The guest image holds the same closure at the same store paths; Landlock
    // rules in the guest are computed from this list.
    let closure = spawn::closure_of(&tied.env).map_err(|e| e.to_string())?;
    let runtime = tied.env.to_str().ok_or("runtime path is not utf-8")?;
    let mut spec = render_spec(
        runtime,
        "/etc",
        &argv,
        &closure,
        &profile.seccomp,
        Path::new("/etc/nsbx/seccomp"),
        profile.workspace_exec,
    );
    append_identity(&mut spec, &profile.collect_prefixes)?;
    if profile.proc == ProcMode::Full {
        spec.push_str("proc\nfull\nmemory_bytes\n");
        spec.push_str(&memory.to_string());
        spec.push('\n');
    }
    // Guest tmpfs sizes and the workload pids limit come from the profile; the
    // guest mounts tmpfs with these sizes and bounds its workload cgroup.
    spec.push_str("storage\n");
    spec.push_str(&profile.storage.workspace_bytes.to_string());
    spec.push('\n');
    spec.push_str(&profile.storage.tmp_bytes.to_string());
    spec.push('\n');
    spec.push_str(&profile.storage.shm_bytes.to_string());
    spec.push('\n');
    spec.push_str(&profile.storage.headroom_bytes.to_string());
    spec.push('\n');
    spec.push_str("pids\n");
    spec.push_str(&pids.to_string());
    spec.push('\n');
    // The guest bounds its workload cgroup with this; the VM's mem_size_mib is
    // the outer bound, and this is the guest-internal limit.
    spec.push_str("memory\n");
    spec.push_str(&memory.to_string());
    spec.push('\n');
    send_json(
        fd,
        FrameType::Accepted,
        &Accepted {
            job_id: submit.job_id,
            slot: 0,
        },
    )?;
    let started = Instant::now();
    let map = if dev_mode() {
        spawn::IdMap::Caller
    } else {
        spawn::IdMap::Slot { base: 2_000_000 }
    };
    let cpu = if layout.controllers().contains("cpu") {
        Some((profile.cpu.quota_us, profile.cpu.period_us))
    } else {
        None
    };
    let id = submit.job_id.simple().to_string();
    // crate::vm::spawn names the cgroup `jobs/<id>` and the directory `vm-dir/vm-<id>`
    // from the same id.
    let (running, vsock) = crate::vm::spawn(
        vm_host,
        layout,
        &id,
        &spec,
        vm_policy,
        vm_cfg.vcpus,
        memory,
        vm_cfg.vmm_overhead_bytes,
        // Host VMM cgroup pids.max is fixed at 64 (design §3.3 step 2); the
        // workload's narrowed pids bound only the guest workload cgroup.
        64,
        cpu,
        map,
        idmap_sock,
        &vm_host.vmm_seccomp,
        !dev_mode(),
    )?;
    let (status, stdout, stderr, status_term) =
        match crate::vm::accept_vsock(vsock, Duration::from_millis(vm_cfg.boot_timeout_ms)) {
            Ok(streams) => streams,
            Err(_) => {
                // The guest never connected before `boot_timeout_ms` (design
                // §3.3 step 7). Tear the job down, then emit
                // `Exited{reason: "setup_failed", stage: "boot"}` so the client
                // gets a `ResultV1` instead of a dropped connection, and keep
                // the socket open for the next job.
                let _ = running.job.kill();
                let _ = running.job.wait_empty(Duration::from_secs(2));
                // Reap the jail init (now firecracker) through its pidfd so a
                // boot timeout does not leak a <defunct> child (design §3.3
                // step 4 undo: `cgroup.kill, reap`).
                let _ = nsbx_sys::wait_pidfd(running.pidfd.as_raw_fd());
                let _ = running.job.remove();
                crate::vm::remove_job_dir(&vm_host.vm_dir, &id);
                let payload =
                    encode_vm_setup_failed(&id, runtime, &tied.policy_hash, "boot", started)?;
                return Ok(JobStart::Exited {
                    id: submit.job_id.to_string(),
                    hash: submit.request_hash.clone(),
                    payload,
                });
            }
        };
    let warden = match crate::warden::spawn(stdout, stderr, status, output_cap, true) {
        Ok(warden) => warden,
        Err(err) => {
            let _ = running.job.kill();
            let _ = running.job.wait_empty(Duration::from_secs(2));
            let _ = nsbx_sys::wait_pidfd(running.pidfd.as_raw_fd());
            let _ = running.job.remove();
            crate::vm::remove_job_dir(&vm_host.vm_dir, &id);
            return Err(err);
        }
    };
    let sandbox = Sandbox {
        stdout: warden.stdout,
        stderr: warden.stderr,
        report: running.report,
        status: warden.status,
        pidfd: running.pidfd,
        job: running.job,
    };
    let epoch = Epoch::new();
    let ticket = epoch.ticket();
    Ok(JobStart::Live(Live {
        id: submit.job_id.to_string(),
        hash: submit.request_hash.clone(),
        policy_hash: tied.policy_hash.clone(),
        output_cap,
        box_: sandbox,
        credit: INITIAL_WINDOW,
        seq: 0,
        stdout_bytes: 0,
        stderr_bytes: 0,
        started,
        wall_at: started + Duration::from_millis(wall_ms),
        wall_hit: false,
        cpu_budget_ms: cpu_ms,
        cpu_hit: false,
        grace_max_ms: profile.io.grace_max_ms,
        epoch,
        ticket,
        cancel: None,
        sandbox_done: false,
        out_open: true,
        err_open: true,
        report: Vec::new(),
        finished: false,
        result: Vec::new(),
        runtime: runtime.to_string(),
        truncated: false,
        warden: warden.pidfd,
        backend: msg::Backend::Microvm,
        vm: true,
        started_sent: false,
        boot_at: Some(started + Duration::from_millis(vm_cfg.boot_timeout_ms)),
        status_buf: Vec::new(),
        vm_setup_failed: None,
        vm_exit: None,
        vm_cleanup: Some((vm_host.vm_dir.clone(), id)),
        vm_term: Some(status_term),
    }))
}

fn pump(sock: i32, job: &mut Live) -> Result<(), String> {
    // The microVM boot deadline spans VMM exec to the guest's setup record, not
    // just the vsock connect (design §2.1, §3.8). A guest that connects vsock
    // and then hangs before writing {"setup":true} is killed here as a boot
    // failure instead of waiting for wall_timeout_ms.
    if job.vm
        && !job.started_sent
        && job.vm_setup_failed.is_none()
        && job.boot_at.is_some_and(|at| Instant::now() >= at)
    {
        job.vm_setup_failed = Some("boot".into());
        job.started_sent = true;
        let _ = job.box_.job.kill();
    }
    if Instant::now() >= job.wall_at && !job.wall_hit {
        job.wall_hit = true;
        if job.vm {
            // Send the TERM byte, then give the guest a grace period before the
            // hard cgroup kill (design §3.6 wall row).
            send_term_byte(job);
            job.cancel = Some(Instant::now() + Duration::from_secs(2));
        } else {
            let _ = job.box_.job.kill();
        }
    }
    if let Some(deadline) = job.cancel
        && Instant::now() >= deadline
    {
        let _ = job.box_.job.kill();
    }
    // CPU budget (design §3.6): poll the cgroup's `cpu.stat` (which includes
    // VMM overhead for a microVM job) and kill when the summed user+system time
    // reaches `limits.cpu_ms`.
    if job.cpu_budget_ms > 0 && !job.cpu_hit {
        if let Ok((user_us, sys_us)) = job.box_.job.cpu_usage() {
            let total_us = user_us.saturating_add(sys_us);
            if total_us >= job.cpu_budget_ms.saturating_mul(1000) {
                job.cpu_hit = true;
                let _ = job.box_.job.kill();
            }
        }
    }
    let mut polls = Vec::new();
    if job.credit > 0 && job.out_open {
        polls.push(PollFd::new(&job.box_.stdout, PollFlags::IN));
    }
    if job.credit > 0 && job.err_open {
        polls.push(PollFd::new(&job.box_.stderr, PollFlags::IN));
    }
    polls.push(PollFd::new(&job.box_.report, PollFlags::IN));
    polls.push(PollFd::new(&job.box_.pidfd, PollFlags::IN));
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let _ = poll(&mut polls, Some(&timeout)).map_err(|e| e.to_string())?;
    let ready_flags: Vec<bool> = polls.iter().map(ready).collect();
    drop(polls);
    let mut index = 0;
    if job.credit > 0 && job.out_open {
        if ready_flags[index] {
            job.out_open = drain(sock, job, true)?;
        }
        index += 1;
    }
    if job.credit > 0 && job.err_open {
        if ready_flags[index] {
            job.err_open = drain(sock, job, false)?;
        }
        index += 1;
    }
    if ready_flags[index] {
        let _ = read_some(job.box_.report.as_raw_fd(), &mut job.report)?;
    }
    index += 1;
    if ready_flags[index] {
        job.sandbox_done = true;
    }
    let produced = job.stdout_bytes.saturating_add(job.stderr_bytes);
    if !job.out_open
        && !job.err_open
        && job.output_cap > 0
        && produced >= job.output_cap
        && !job.sandbox_done
    {
        job.truncated = true;
        let _ = job.box_.job.kill();
    }
    if job.vm {
        process_vm_status(sock, job)?;
    }
    if job.sandbox_done && !job.out_open && !job.err_open && !job.finished {
        finish(sock, job)?;
    }
    Ok(())
}

/// Read and process the guest's status records (setup first, then exit) from
/// the warden's status pipe. This is the moment the host emits `Started`
/// (design §3.3 step 8).
fn process_vm_status(sock: i32, job: &mut Live) -> Result<(), String> {
    loop {
        let mut tmp = [0u8; 4096];
        match nsbx_sys::read_fd(job.box_.status.as_raw_fd(), &mut tmp) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                job.status_buf.extend_from_slice(&tmp[..n]);
                if job.status_buf.len() > 1_048_576 {
                    return Err("status record is too large".into());
                }
            }
            Err(err) if would_block(&err) => break,
            Err(_) => break,
        }
    }
    // Drain whole lines. `job.status_buf` holds only unprocessed bytes after
    // each record is removed below, so `take_until_newline` is cheap.
    while let Some(pos) = job.status_buf.iter().position(|&b| b == b'\n') {
        let line: Vec<u8> = job.status_buf.drain(..=pos).collect();
        let line = String::from_utf8_lossy(&line);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: serde_json::Value =
            serde_json::from_str(line).unwrap_or(serde_json::Value::Null);
        if let Some(setup) = value.get("setup") {
            if !job.started_sent {
                if setup == &serde_json::Value::Bool(true) {
                    let setup_us =
                        u64::try_from(job.started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    send_json(
                        sock,
                        FrameType::Started,
                        &Started {
                            job_id: job.id.parse().map_err(|_| "job id".to_string())?,
                            setup_us,
                        },
                    )?;
                    job.started_sent = true;
                } else if let Some(stage) = setup.as_str() {
                    job.vm_setup_failed = Some(format!("guest:{stage}"));
                    job.started_sent = true;
                    let _ = job.box_.job.kill();
                }
            }
            continue;
        }
        if value.get("exit").is_some() || value.get("signal").is_some() {
            job.vm_exit = Some(line.to_string());
        }
    }
    Ok(())
}

fn ready(fd: &PollFd<'_>) -> bool {
    let flags = fd.revents();
    flags.contains(PollFlags::IN)
        || flags.contains(PollFlags::HUP)
        || flags.contains(PollFlags::ERR)
}

fn drain(sock: i32, job: &mut Live, stdout: bool) -> Result<bool, String> {
    let fd = if stdout {
        job.box_.stdout.as_raw_fd()
    } else {
        job.box_.stderr.as_raw_fd()
    };
    let mut buf = [0u8; 4096];
    loop {
        if job.credit == 0 {
            job.truncated = true;
            return Ok(true);
        }
        let want = usize::try_from(job.credit.min(buf.len() as u64)).unwrap_or(buf.len());
        match nsbx_sys::read_fd(fd, &mut buf[..want]) {
            Ok(0) => return Ok(false),
            Ok(n) => {
                if job.epoch.check(job.ticket).is_err() {
                    continue;
                }
                let stream = if stdout {
                    Stream::Stdout
                } else {
                    Stream::Stderr
                };
                send_output(sock, &job.id, stream, job.seq, &buf[..n])?;
                job.seq += 1;
                job.credit -= n as u64;
                if stdout {
                    job.stdout_bytes += n as u64;
                } else {
                    job.stderr_bytes += n as u64;
                }
            }
            Err(err) if would_block(&err) => return Ok(true),
            Err(err) => return Err(err.to_string()),
        }
    }
}

fn finish(sock: i32, job: &mut Live) -> Result<(), String> {
    let waited = nsbx_sys::wait_pidfd(job.box_.pidfd.as_raw_fd()).map_err(|e| e.to_string())?;
    // The warden must exit 0: a non-zero exit (or a signal) means it rejected a
    // malformed record or crashed, which is a security event, not a clean exit
    // (design §3.6 F12, §3.8, Test 38).
    let warden_wait = nsbx_sys::wait_pidfd(job.warden.as_raw_fd());
    let warden_failed = !matches!(&warden_wait, Ok(w) if w.exited() && w.exit_code() == Some(0));
    if job.vm {
        return finish_vm(
            sock,
            job,
            waited.exit_code(),
            waited.signal(),
            warden_failed,
        );
    }
    let mut status_buf = Vec::new();
    loop {
        let mut tmp = [0u8; 4096];
        match nsbx_sys::read_fd(job.box_.status.as_raw_fd(), &mut tmp) {
            Ok(0) => break,
            Ok(n) => status_buf.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
        if status_buf.len() > 1_048_576 {
            break;
        }
    }
    let artifacts = parse_artifacts(&status_buf);
    let _ = read_some(job.box_.report.as_raw_fd(), &mut job.report);
    let report = String::from_utf8_lossy(&job.report);
    let failure = setup_failure(&report);
    let oom_kills = job.box_.job.oom_kills().unwrap_or(0);
    let memory_peak = job.box_.job.memory_peak().unwrap_or(0);
    let (cpu_user_us, cpu_sys_us) = job.box_.job.cpu_usage().unwrap_or((0, 0));
    let produced = job.stdout_bytes.saturating_add(job.stderr_bytes);
    let capped = job.output_cap > 0 && produced >= job.output_cap;
    let (reason, exit_code) = termination(TerminationCauses {
        setup_failed: failure.is_some(),
        wall: job.wall_hit,
        cpu: job.cpu_hit,
        cancel: job.cancel.is_some(),
        oom: oom_kills > 0,
        output_capped: capped,
        warden_failed,
        exit: waited.exit_code(),
    });
    let result = ResultV1 {
        job_id: job.id.parse().map_err(|_| "job id".to_string())?,
        reason,
        stage: failure,
        exit_code,
        signal: None,
        wall_ms: u64::try_from(job.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        cpu_user_us,
        cpu_sys_us,
        memory_peak_bytes: memory_peak,
        oom_kills,
        pids_limit_hits: 0,
        stdout_bytes: job.stdout_bytes,
        stderr_bytes: job.stderr_bytes,
        output_truncated: job.truncated,
        artifacts,
        cleanup: Cleanup::Ok,
        runtime: job.runtime.clone(),
        policy_hash: job.policy_hash.clone(),
        insecure_dev_mode: dev_mode(),
        backend: job.backend,
        memory_peak_source: msg::PeakSource::Host,
    };
    let _ = sock;
    job.result = encode(
        FrameType::Exited,
        &serde_json::to_vec(&result).map_err(|e| e.to_string())?,
    )?;
    job.finished = true;
    let _ = job.box_.job.kill();
    Ok(())
}

fn finish_vm(
    sock: i32,
    job: &mut Live,
    _vmm_exit: Option<i32>,
    vmm_signal: Option<i32>,
    warden_failed: bool,
) -> Result<(), String> {
    // Drain any status record that raced the VMM exit.
    let _ = process_vm_status(sock, job);
    let mut exit_code = None;
    let mut signal = None;
    let mut guest_oom = false;
    let mut guest_peak = 0u64;
    let mut artifacts = Vec::new();
    if let Some(line) = &job.vm_exit
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(line)
    {
        exit_code = value.get("exit").and_then(|v| v.as_i64()).map(|v| v as i32);
        signal = value
            .get("signal")
            .and_then(|v| v.as_i64())
            .map(|v| v as i32);
        guest_oom = value.get("oom").and_then(|v| v.as_bool()).unwrap_or(false);
        guest_peak = value
            .get("memory_peak_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        artifacts = parse_artifacts(line.as_bytes());
    }
    let failure = job.vm_setup_failed.clone();
    let oom_kills = job.box_.job.oom_kills().unwrap_or(0);
    let host_oom = oom_kills > 0;
    let host_peak = job.box_.job.memory_peak().unwrap_or(0);
    let produced = job.stdout_bytes.saturating_add(job.stderr_bytes);
    let capped = job.output_cap > 0 && produced >= job.output_cap;
    const SIGSYS: i32 = 31;
    let (reason, stage, code) = if failure.is_some() {
        (TerminationReason::SetupFailed, failure, exit_code)
    } else if job.wall_hit {
        (TerminationReason::WallTimeout, None, None)
    } else if job.cpu_hit {
        (TerminationReason::CpuBudget, None, None)
    } else if job.cancel.is_some() {
        (TerminationReason::Cancelled, None, None)
    } else if host_oom {
        (TerminationReason::SandboxDied, Some("vmm_oom".into()), None)
    } else if vmm_signal == Some(SIGSYS) {
        // The VMM itself was killed by its own seccomp filter (design §3.6).
        (
            TerminationReason::SandboxDied,
            Some("vmm_seccomp".into()),
            None,
        )
    } else if warden_failed {
        // A dead warden makes every guest-reported cause (oom, signal, exit
        // code) untrustworthy, so it outranks them (design §3.6 F12).
        (TerminationReason::SandboxDied, None, None)
    } else if guest_oom {
        (TerminationReason::Oom, None, None)
    } else if capped {
        (TerminationReason::OutputLimit, None, None)
    } else if signal == Some(SIGSYS) {
        (TerminationReason::SeccompKill, None, None)
    } else if signal.is_some() {
        (TerminationReason::Signaled, None, None)
    } else if let Some(code) = exit_code {
        (TerminationReason::Exited, None, Some(code))
    } else {
        (TerminationReason::SandboxDied, None, None)
    };
    // Guest peak wins when the guest reported one; host cgroup peak otherwise.
    let memory_peak = if guest_peak > 0 {
        guest_peak
    } else {
        host_peak
    };
    let (cpu_user_us, cpu_sys_us) = job.box_.job.cpu_usage().unwrap_or((0, 0));
    let result = ResultV1 {
        job_id: job.id.parse().map_err(|_| "job id".to_string())?,
        reason,
        stage,
        exit_code: code,
        signal,
        wall_ms: u64::try_from(job.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        cpu_user_us,
        cpu_sys_us,
        memory_peak_bytes: memory_peak,
        oom_kills,
        pids_limit_hits: 0,
        stdout_bytes: job.stdout_bytes,
        stderr_bytes: job.stderr_bytes,
        output_truncated: job.truncated,
        artifacts,
        cleanup: Cleanup::Ok,
        runtime: job.runtime.clone(),
        policy_hash: job.policy_hash.clone(),
        insecure_dev_mode: dev_mode(),
        backend: job.backend,
        memory_peak_source: if guest_peak > 0 {
            msg::PeakSource::Guest
        } else {
            msg::PeakSource::Host
        },
    };
    job.result = encode(
        FrameType::Exited,
        &serde_json::to_vec(&result).map_err(|e| e.to_string())?,
    )?;
    job.finished = true;
    let _ = job.box_.job.kill();
    Ok(())
}

/// The mount census is written before a later step can fail, so the error
/// line is not always the first line of the report.
fn setup_failure(report: &str) -> Option<String> {
    report
        .lines()
        .find(|line| line.starts_with("ERR "))
        .map(str::to_string)
}

/// The cause flags for a namespace-backend job, resolved into a single
/// termination reason in priority order (design §3.6).
struct TerminationCauses {
    setup_failed: bool,
    wall: bool,
    cpu: bool,
    cancel: bool,
    oom: bool,
    output_capped: bool,
    warden_failed: bool,
    exit: Option<i32>,
}

fn termination(causes: TerminationCauses) -> (TerminationReason, Option<i32>) {
    if causes.setup_failed {
        (TerminationReason::SetupFailed, causes.exit)
    } else if causes.wall {
        (TerminationReason::WallTimeout, None)
    } else if causes.cpu {
        (TerminationReason::CpuBudget, None)
    } else if causes.cancel && causes.exit.is_none() {
        (TerminationReason::Cancelled, None)
    } else if causes.warden_failed {
        (TerminationReason::SandboxDied, None)
    } else if causes.oom {
        (TerminationReason::Oom, None)
    } else if causes.output_capped {
        (TerminationReason::OutputLimit, None)
    } else if let Some(code) = causes.exit {
        (TerminationReason::Exited, Some(code))
    } else {
        // The supervisor did not ask for this signal. Init or the workload died.
        (TerminationReason::SandboxDied, None)
    }
}

struct TiedRuntime {
    env: PathBuf,
    policy_hash: String,
    vm: Option<nsbx_policy::document::VmPolicy>,
}

/// Production runtimes are the `mkRuntime` output: `policy.json` names that
/// store path, and the BPF hash and Landlock digest must match what this
/// supervisor would compile and mount. Dev mode may pass a bare env path.
fn tie_runtime(
    given: &str,
    profile_name: &str,
    profile: &nsbx_policy::Profile,
    seccomp_dir: &Path,
    etc: &Path,
) -> Result<TiedRuntime, String> {
    let root = Path::new(given);
    let policy_path = root.join("policy.json");
    if !policy_path.is_file() {
        if !dev_mode() {
            return Err(format!("{given} has no policy.json"));
        }
        return Ok(TiedRuntime {
            env: root.to_path_buf(),
            policy_hash: "insecure-dev".into(),
            vm: None,
        });
    }
    let text = std::fs::read_to_string(&policy_path).map_err(|e| e.to_string())?;
    let doc: nsbx_policy::document::PolicyDocument =
        serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let runtime = std::fs::canonicalize(root).map_err(|e| e.to_string())?;
    let runtime_s = runtime
        .to_str()
        .ok_or("runtime path is not utf-8")?
        .to_string();
    nsbx_policy::document::binds(&doc, &runtime_s)?;
    if doc.profile != profile_name {
        return Err(format!(
            "policy profile {} does not match {profile_name}",
            doc.profile
        ));
    }
    if doc.profile_version != profile.version {
        return Err(format!(
            "policy version {} does not match {}",
            doc.profile_version, profile.version
        ));
    }
    // A microVM profile's policy.json must carry the co-built `vm` object, and
    // a namespace profile's must not (design §2.3).
    let vm = match (profile.backend, doc.vm.as_ref()) {
        (nsbx_policy::profile::Backend::Microvm, Some(vm)) => {
            nsbx_policy::document::check_vm(vm)?;
            nsbx_policy::document::check_vm_files(vm)?;
            Some(vm.clone())
        }
        (nsbx_policy::profile::Backend::Microvm, None) => {
            return Err(format!(
                "microvm profile {profile_name} has no policy.json vm object"
            ));
        }
        (nsbx_policy::profile::Backend::Namespace, Some(_)) => {
            return Err(format!(
                "namespace profile {profile_name} must not carry a vm object"
            ));
        }
        (nsbx_policy::profile::Backend::Namespace, None) => None,
    };
    let env = std::fs::canonicalize(root.join("env")).map_err(|e| format!("runtime env: {e}"))?;
    let etc_tied =
        std::fs::canonicalize(root.join("etc")).map_err(|e| format!("runtime etc: {e}"))?;
    let etc_given = std::fs::canonicalize(etc).map_err(|e| format!("etc: {e}"))?;
    if etc_tied != etc_given {
        return Err("etc does not match the runtime that policy.json names".into());
    }
    let paths_text = std::fs::read_to_string(root.join("store-paths"))
        .map_err(|e| format!("store-paths: {e}"))?;
    let paths: Vec<String> = paths_text
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    if !paths.iter().all(|path| spawn::is_store_path(path)) {
        return Err("store-paths contains a path outside /nix/store".into());
    }
    let env_s = env.to_str().ok_or("env path is not utf-8")?;
    if !paths.iter().any(|path| path == env_s) {
        return Err("runtime env is not in the co-built closure".into());
    }
    let digest = format!("{:016x}", nsbx_policy::document::landlock_digest(&paths));
    if digest != doc.landlock_digest {
        return Err("landlock digest does not match store-paths".into());
    }
    let sources = nsbx_policy::bpf::load_sources(seccomp_dir).map_err(|e| e.to_string())?;
    let resolved =
        nsbx_policy::seccomp::resolve(&profile.seccomp, &sources).map_err(|e| e.to_string())?;
    let programs = nsbx_policy::bpf::compile(&resolved).map_err(|e| e.to_string())?;
    let fingerprint = format!("{:016x}", nsbx_policy::bpf::fingerprint(&programs));
    if fingerprint != doc.bpf_hash {
        return Err(format!(
            "bpf hash {fingerprint} does not match policy {}",
            doc.bpf_hash
        ));
    }
    Ok(TiedRuntime {
        env,
        policy_hash: doc.bpf_hash,
        vm,
    })
}

fn render_spec(
    runtime: &str,
    etc: &str,
    argv: &[String],
    closure: &[String],
    seccomp_name: &str,
    policy: &Path,
    workspace_exec: bool,
) -> String {
    let mut spec = String::new();
    spec.push_str("runtime\n");
    spec.push_str(runtime);
    spec.push_str("\netc\n");
    spec.push_str(etc);
    spec.push_str("\nargv\n");
    spec.push_str(&argv.len().to_string());
    spec.push('\n');
    for arg in argv {
        spec.push_str(arg);
        spec.push('\n');
    }
    spec.push_str("closure\n");
    spec.push_str(&closure.len().to_string());
    spec.push('\n');
    for path in closure {
        spec.push_str(path);
        spec.push('\n');
    }
    spec.push_str("profile\n");
    spec.push_str(seccomp_name);
    spec.push_str("\npolicy\n");
    spec.push_str(&policy.display().to_string());
    spec.push_str("\nworkspace_exec\n");
    spec.push_str(if workspace_exec { "true\n" } else { "false\n" });
    spec
}

fn append_identity(
    spec: &mut String,
    prefixes: &[nsbx_policy::path::RelPath],
) -> Result<(), String> {
    spec.push_str("identity\n");
    spec.push_str(if dev_mode() { "dev\n" } else { "production\n" });
    spec.push_str("collect\n");
    spec.push_str(&prefixes.len().to_string());
    spec.push('\n');
    for prefix in prefixes {
        let text = prefix.to_string();
        if text.contains('\n') {
            return Err("collect prefix contains a newline".into());
        }
        spec.push_str(&text);
        spec.push('\n');
    }
    Ok(())
}

fn parse_artifacts(buf: &[u8]) -> Vec<ArtifactInfo> {
    let text = String::from_utf8_lossy(buf);
    let Some(line) = text.lines().next() else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
        return Vec::new();
    };
    let Some(list) = value.get("artifacts").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in list {
        let Some(path) = item.get("path").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(size) = item.get("size").and_then(|v| v.as_u64()) else {
            continue;
        };
        let Some(sha) = item.get("sha256").and_then(|v| v.as_str()) else {
            continue;
        };
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let risk = item
            .get("host_executable_risk")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        out.push(ArtifactInfo {
            path: path.to_string(),
            size,
            sha256: sha.to_string(),
            host_executable_risk: risk,
        });
    }
    out
}

fn reject(
    fd: i32,
    submit: &Submit,
    code: &str,
    field: &str,
    requested: &str,
) -> Result<(), String> {
    let rejected = Rejected {
        job_id: submit.job_id,
        error: ErrorV1 {
            category: ErrorCategory::Policy,
            code: code.into(),
            message: code.into(),
            retryable: false,
            field: Some(field.into()),
            requested: Some(requested.into()),
            allowed: None,
            hint: None,
        },
    };
    send_json(fd, FrameType::Rejected, &rejected)
}

fn send_output(fd: i32, id: &str, stream: Stream, seq: u64, data: &[u8]) -> Result<(), String> {
    let job_id = id.parse().map_err(|_| "job id".to_string())?;
    let mut payload = Vec::new();
    msg::Output {
        job_id,
        stream,
        seq,
        data,
    }
    .write(&mut payload);
    send_raw_type(fd, FrameType::Output, &payload)
}

fn send_json(fd: i32, ty: FrameType, value: &impl Serialize) -> Result<(), String> {
    let payload = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    send_raw_type(fd, ty, &payload)
}

fn send_error(fd: i32, message: &str) -> Result<(), String> {
    let payload =
        serde_json::to_vec(&serde_json::json!({"message": message})).map_err(|e| e.to_string())?;
    send_raw_type(fd, FrameType::Error, &payload)
}

fn send_raw(fd: i32, bytes: &[u8]) -> Result<(), String> {
    write_all(fd, bytes)
}

fn send_raw_type(fd: i32, ty: FrameType, payload: &[u8]) -> Result<(), String> {
    send_raw(fd, &encode(ty, payload)?)
}

fn encode(ty: FrameType, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    frame::encode(ty, payload, &mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

/// Encode the terminal `Exited` frame for a microVM setup failure that happens
/// before a warden exists (e.g. the §3.3 step 7 boot timeout). The caller has
/// already torn the job down; this only reports the `ResultV1` so the client
/// sees `setup_failed` at `stage` instead of a dropped connection.
fn encode_vm_setup_failed(
    id: &str,
    runtime: &str,
    policy_hash: &str,
    stage: &str,
    started: Instant,
) -> Result<Vec<u8>, String> {
    let result = ResultV1 {
        job_id: id.parse().map_err(|_| "job id".to_string())?,
        reason: TerminationReason::SetupFailed,
        stage: Some(stage.to_string()),
        exit_code: None,
        signal: None,
        wall_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        cpu_user_us: 0,
        cpu_sys_us: 0,
        memory_peak_bytes: 0,
        oom_kills: 0,
        pids_limit_hits: 0,
        stdout_bytes: 0,
        stderr_bytes: 0,
        output_truncated: false,
        artifacts: Vec::new(),
        cleanup: Cleanup::Ok,
        runtime: runtime.to_string(),
        policy_hash: policy_hash.to_string(),
        insecure_dev_mode: dev_mode(),
        backend: msg::Backend::Microvm,
        memory_peak_source: msg::PeakSource::Host,
    };
    encode(
        FrameType::Exited,
        &serde_json::to_vec(&result).map_err(|e| e.to_string())?,
    )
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

fn read_some(fd: i32, out: &mut Vec<u8>) -> Result<bool, String> {
    let mut tmp = [0u8; 4096];
    match nsbx_sys::read_fd(fd, &mut tmp) {
        Ok(0) => Ok(false),
        Ok(n) => {
            out.extend_from_slice(&tmp[..n]);
            Ok(true)
        }
        Err(err) if would_block(&err) => Ok(true),
        Err(err) => Err(err.to_string()),
    }
}

fn would_block(err: &nsbx_sys::Error) -> bool {
    match err {
        nsbx_sys::Error::Errno { source, .. } => source.kind() == ErrorKind::WouldBlock,
        nsbx_sys::Error::Unsupported(_) => false,
    }
}

fn load_principals(path: &Path) -> Result<BTreeMap<String, Principal>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let list: Vec<Principal> = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let mut out = BTreeMap::new();
    for principal in list {
        if out.insert(principal.id.clone(), principal).is_some() {
            return Err("duplicate principal id".into());
        }
    }
    Ok(out)
}

fn parse(args: impl Iterator<Item = String>) -> Result<Config, String> {
    let args: Vec<String> = args.collect();
    let mut cfg = Config {
        socket: None,
        policy: None,
        seccomp: None,
        principals: None,
        etc: None,
        idmap: None,
        runtimes: BTreeMap::new(),
        check: false,
        strict: false,
        microvm: false,
        vm_dir: None,
        vcpus_max: None,
    };
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let next = |i: &mut usize| -> Result<String, String> {
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg {
            "--check" => cfg.check = true,
            "--strict" => cfg.strict = true,
            "--microvm" => cfg.microvm = true,
            "--vm-dir" => cfg.vm_dir = Some(PathBuf::from(next(&mut i)?)),
            "--vcpus-max" => {
                let value = next(&mut i)?;
                let n: u32 = value
                    .parse()
                    .map_err(|_| format!("--vcpus-max needs an integer, got {value}"))?;
                if n == 0 {
                    return Err("--vcpus-max must be at least 1".into());
                }
                cfg.vcpus_max = Some(n);
            }
            "--socket" => cfg.socket = Some(PathBuf::from(next(&mut i)?)),
            "--policy" => cfg.policy = Some(PathBuf::from(next(&mut i)?)),
            "--seccomp" => cfg.seccomp = Some(PathBuf::from(next(&mut i)?)),
            "--principals" => cfg.principals = Some(PathBuf::from(next(&mut i)?)),
            "--etc" => cfg.etc = Some(PathBuf::from(next(&mut i)?)),
            "--idmap" => cfg.idmap = Some(PathBuf::from(next(&mut i)?)),
            "--runtime" => {
                let value = next(&mut i)?;
                let (name, path) = value
                    .split_once('=')
                    .ok_or("runtime must be NAME=/nix/store/...")?;
                cfg.runtimes.insert(name.to_string(), path.to_string());
            }
            "--help" => {
                println!(
                    "nsbx-supervisor --socket PATH --policy DIR --seccomp DIR --principals FILE --etc DIR --runtime NAME=STORE [--idmap SOCK] [--microvm --vm-dir DIR --vcpus-max N] [--check] [--strict]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other}")),
        }
        i += 1;
    }
    if !cfg.microvm && (cfg.vm_dir.is_some() || cfg.vcpus_max.is_some()) {
        return Err("--vm-dir and --vcpus-max require --microvm".into());
    }
    Ok(cfg)
}

/// Host sysctls from design §4. Empty means strict mode may start.
fn sysctl_gaps() -> Vec<String> {
    let mut gaps = Vec::new();
    let eq = |path, want: i64, gaps: &mut Vec<String>| match read_sysctl(path) {
        Ok(got) if got == want => {}
        Ok(got) => gaps.push(format!("{path} is {got}, want {want}")),
        Err(err) => gaps.push(format!("{path}: {err}")),
    };
    let ge = |path, min: i64, gaps: &mut Vec<String>| match read_sysctl(path) {
        Ok(got) if got >= min => {}
        Ok(got) => gaps.push(format!("{path} is {got}, want >= {min}")),
        Err(err) => gaps.push(format!("{path}: {err}")),
    };
    ge("/proc/sys/kernel/unprivileged_bpf_disabled", 1, &mut gaps);
    ge("/proc/sys/kernel/perf_event_paranoid", 2, &mut gaps);
    eq("/proc/sys/kernel/io_uring_disabled", 2, &mut gaps);
    eq("/proc/sys/vm/unprivileged_userfaultfd", 0, &mut gaps);
    eq("/proc/sys/fs/protected_symlinks", 1, &mut gaps);
    eq("/proc/sys/fs/protected_hardlinks", 1, &mut gaps);
    gaps
}

fn read_sysctl(path: &str) -> Result<i64, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    text.trim()
        .parse()
        .map_err(|_| format!("not an integer: {text}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wall_timeout_outranks_a_signal() {
        let (reason, code) = termination(TerminationCauses {
            setup_failed: false,
            wall: true,
            cpu: false,
            cancel: true,
            oom: false,
            output_capped: false,
            warden_failed: false,
            exit: None,
        });
        assert_eq!(reason, TerminationReason::WallTimeout);
        assert_eq!(code, None);
    }

    #[test]
    fn a_signal_without_a_supervisor_kill_is_sandbox_died() {
        let (reason, code) = termination(TerminationCauses {
            setup_failed: false,
            wall: false,
            cpu: false,
            cancel: false,
            oom: false,
            output_capped: false,
            warden_failed: false,
            exit: None,
        });
        assert_eq!(reason, TerminationReason::SandboxDied);
        assert_eq!(code, None);
    }

    #[test]
    fn cpu_budget_outranks_a_signal() {
        let (reason, code) = termination(TerminationCauses {
            setup_failed: false,
            wall: false,
            cpu: true,
            cancel: false,
            oom: false,
            output_capped: false,
            warden_failed: false,
            exit: None,
        });
        assert_eq!(reason, TerminationReason::CpuBudget);
        assert_eq!(code, None);
    }

    #[test]
    fn a_warden_failure_is_sandbox_died() {
        let (reason, code) = termination(TerminationCauses {
            setup_failed: false,
            wall: false,
            cpu: false,
            cancel: false,
            oom: false,
            output_capped: false,
            warden_failed: true,
            exit: Some(0),
        });
        assert_eq!(reason, TerminationReason::SandboxDied);
        assert_eq!(code, None);
    }

    #[test]
    fn oom_outranks_a_normal_exit_code() {
        let (reason, _) = termination(TerminationCauses {
            setup_failed: false,
            wall: false,
            cpu: false,
            cancel: false,
            oom: true,
            output_capped: false,
            warden_failed: false,
            exit: Some(0),
        });
        assert_eq!(reason, TerminationReason::Oom);
    }

    #[test]
    fn an_error_after_the_mount_census_is_setup_failure() {
        let report = "/\n/tmp\nERR chown: Operation not permitted (os error 1)\n";
        let failure = setup_failure(report);
        assert!(failure.is_some());
        let (reason, code) = termination(TerminationCauses {
            setup_failed: failure.is_some(),
            wall: false,
            cpu: false,
            cancel: false,
            oom: false,
            output_capped: false,
            warden_failed: false,
            exit: Some(99),
        });
        assert_eq!(reason, TerminationReason::SetupFailed);
        assert_eq!(code, Some(99));
    }

    #[test]
    fn idmap_socket_is_optional() {
        let cfg = parse(["--idmap".into(), "/run/nsbx-idmap.sock".into()].into_iter()).unwrap();
        assert_eq!(
            cfg.idmap.as_deref().and_then(|p| p.to_str()),
            Some("/run/nsbx-idmap.sock")
        );
    }

    #[test]
    fn microvm_flags_require_microvm() {
        // --vm-dir or --vcpus-max without --microvm is an error (design §2.5).
        let err = parse(["--vm-dir".into(), "/run/nsbx/vm".into()].into_iter()).unwrap_err();
        assert!(err.contains("--microvm"), "{err}");
        let err = parse(["--vcpus-max".into(), "2".into()].into_iter()).unwrap_err();
        assert!(err.contains("--microvm"), "{err}");
        // With --microvm both are accepted, and vcpus-max must be positive.
        let cfg = parse(
            [
                "--microvm".into(),
                "--vm-dir".into(),
                "/run/nsbx/vm".into(),
                "--vcpus-max".into(),
                "2".into(),
            ]
            .into_iter(),
        )
        .unwrap();
        assert!(cfg.microvm);
        assert_eq!(cfg.vcpus_max, Some(2));
        let err = parse(
            [
                "--microvm".into(),
                "--vm-dir".into(),
                "/run/nsbx/vm".into(),
                "--vcpus-max".into(),
                "0".into(),
            ]
            .into_iter(),
        )
        .unwrap_err();
        assert!(err.contains("vcpus-max"), "{err}");
    }

    #[test]
    fn a_clean_exit_stays_exited() {
        let (reason, code) = termination(TerminationCauses {
            setup_failed: false,
            wall: false,
            cpu: false,
            cancel: false,
            oom: false,
            output_capped: false,
            warden_failed: false,
            exit: Some(0),
        });
        assert_eq!(reason, TerminationReason::Exited);
        assert_eq!(code, Some(0));
    }
}
