//! Stage 2 in VMM-jail mode: build a minimal host root for Firecracker, pivot,
//! drop to the slot uid, confine with Landlock and the outer VMM seccomp, then
//! exec the VMM (design §3.3 steps 4-6). The supervisor holds this process's
//! pidfd and cgroup.

use std::ffi::CString;
use std::os::fd::{AsFd, AsRawFd, IntoRawFd};
use std::os::unix::fs::PermissionsExt;

use nsbx_sys::Error;

const ROOT: &str = "/tmp/nsbx-root";

struct VmSpec {
    firecracker: String,
    kernel: String,
    image: String,
    vm_dir: String,
    closure: Vec<String>,
    production: bool,
}

pub fn run() {
    // argv: nsbx-stage2 vmm <id>
    let id = std::env::args().nth(2).unwrap_or_else(|| "vm".to_string());
    let mut byte = [0u8; 1];
    let _ = nsbx_sys::read_fd(4, &mut byte);
    let spec = match read_spec() {
        Ok(spec) => spec,
        Err(err) => fail(&err),
    };
    if let Err(err) = main_(spec, &id) {
        fail(&err.to_string());
    }
}

fn main_(spec: VmSpec, id: &str) -> Result<(), Error> {
    nsbx_sys::unshare_mount_ns()?;
    nsbx_sys::make_rprivate()?;
    let _ = std::fs::remove_dir_all(ROOT);
    std::fs::create_dir_all(ROOT).map_err(|e| Error::from_io("root", e))?;
    nsbx_sys::mount_tmpfs(&c(ROOT)?, c"size=1m,mode=755")?;
    // Read-only binds of the Firecracker closure and the guest artefacts.
    for path in &spec.closure {
        if !store_path(path) {
            return Err(Error::from_io(
                "closure",
                std::io::Error::other("closure entry is not a store path"),
            ));
        }
        bind(path, &format!("{ROOT}{path}"), true, true, false)?;
    }
    bind(&spec.kernel, &format!("{ROOT}/vmlinux"), true, true, true)?;
    bind(
        &spec.image,
        &format!("{ROOT}/image.erofs"),
        true,
        true,
        true,
    )?;
    // The VMM needs /vm writable only to create/connect its vsock sockets; the
    // sealed inputs must not be writable through it, so shadow-bind them
    // read-only over the same inodes inside /vm.
    bind(&spec.vm_dir, &format!("{ROOT}/vm"), false, true, true)?;
    for name in ["spec", "fc.json", "vmm-seccomp.bin"] {
        bind(
            &format!("{}/{}", spec.vm_dir, name),
            &format!("{ROOT}/{}", name),
            true,
            true,
            true,
        )?;
        bind_existing(
            &format!("{}/{}", spec.vm_dir, name),
            &format!("{ROOT}/vm/{}", name),
        )?;
    }
    // /dev: only kvm (rw) and null.
    std::fs::create_dir_all(format!("{ROOT}/dev")).map_err(|e| Error::from_io("dev", e))?;
    bind("/dev/kvm", &format!("{ROOT}/dev/kvm"), false, false, false)?;
    bind(
        "/dev/null",
        &format!("{ROOT}/dev/null"),
        false,
        false,
        false,
    )?;
    nsbx_sys::chdir(&c(ROOT)?)?;
    nsbx_sys::pivot_root_detach()?;
    nsbx_sys::chdir(c"/")?;
    // Remount the new root read-only so the VMM cannot write '/'. Scoped so the
    // O_PATH fd is dropped (and its number released) before close_range below.
    {
        let root = nsbx_sys::open_opath(c"/")?;
        nsbx_sys::mount_flags(root.as_raw_fd(), true, true, false, false)?;
    }
    // stdin, stdout and stderr go to /dev/null; the warden reads only the
    // vsock sockets. fd 0 must be redirected too, or Firecracker inherits the
    // host stdin / controlling TTY, detects `isatty(0)`, tries ioctl(TCSETS2)
    // and aborts when the seccomp filter returns ENOSYS (design §3.3, Test 24).
    // `dup2` closes its `from` fd, so hand it ownership via `into_raw_fd`.
    let null0 = nsbx_sys::open_rw(c"/dev/null")?;
    nsbx_sys::dup2(null0.into_raw_fd(), 0)?;
    let null1 = nsbx_sys::open_rw(c"/dev/null")?;
    nsbx_sys::dup2(null1.into_raw_fd(), 1)?;
    let null2 = nsbx_sys::open_rw(c"/dev/null")?;
    nsbx_sys::dup2(null2.into_raw_fd(), 2)?;

    // Confine, then exec the VMM. In production the process becomes namespace
    // uid 1000; in dev mode it stays uid 0 with every capability cleared.
    let vmm_seccomp =
        std::fs::read("/vmm-seccomp.bin").map_err(|e| Error::from_io("vmm-seccomp", e))?;
    if spec.production {
        // The supervisor creates vm-<id> 0700 owned by namespace root and binds
        // the vsock listeners without group write. The VMM runs as namespace
        // uid/gid 1000, so it could neither create /vm/v.sock nor connect to
        // the listeners (design §3.3 step 5). Keep the supervisor as owner and
        // give gid 1000 (the slot's mapped workload gid) rwx on /vm and rw on
        // the listener sockets.
        let vm = c("/vm")?;
        nsbx_sys::chown_path(&vm, 0, 1000)?;
        std::fs::set_permissions("/vm", std::fs::Permissions::from_mode(0o770))
            .map_err(|e| Error::from_io("vm-dir", e))?;
        for name in ["v.sock_1024", "v.sock_1025", "v.sock_1026"] {
            let path = format!("/vm/{name}");
            let cpath = c(&path)?;
            nsbx_sys::chown_path(&cpath, 0, 1000)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))
                .map_err(|e| Error::from_io("vm-sock", e))?;
        }
        nsbx_sys::assume_workload_uid()?;
    } else {
        nsbx_sys::drop_dev_privileges()?;
    }
    nsbx_sys::set_no_new_privs()?;
    apply_landlock(&spec)?;
    // Do not leak the supervisor's report pipe (fd 3) or the spec/sync fds (4, 5)
    // into the VMM (design §3.3 & Test 24). Close them before installing the
    // seccomp filter, which does not allow `close_range` itself.
    nsbx_sys::close_range(3, u32::MAX)?;
    let programs = nsbx_policy::bpf::decode(&vmm_seccomp)
        .map_err(|e| Error::from_io("vmm-seccomp", std::io::Error::other(e)))?;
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

    let firecracker = CString::new(spec.firecracker.as_bytes())
        .map_err(|_| Error::from_io("exec", std::io::Error::other("nul in firecracker path")))?;
    let argv = [
        c("firecracker")?,
        c("--no-api")?,
        c("--config-file")?,
        c("/fc.json")?,
        c("--id")?,
        CString::new(id.as_bytes())
            .map_err(|_| Error::from_io("id", std::io::Error::other("nul")))?,
        c("--level")?,
        c("Error")?,
    ];
    let env: [&std::ffi::CStr; 0] = [];
    Err(nsbx_sys::execve(&firecracker, &argv, &env))
}

fn apply_landlock(spec: &VmSpec) -> Result<(), Error> {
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
    let read_only = AccessFs::ReadFile;
    let device = AccessFs::ReadFile | AccessFs::WriteFile;
    // Firecracker drives the guest with ioctl(KVM_*) on /dev/kvm. Landlock ABI
    // v5+ (Linux 6.10+) adds `AccessFs::IoctlDev`; without it every ioctl on a
    // device file is denied with EACCES, which aborts the boot at
    // `KVM_GET_API_VERSION` (design §3.3 step 5).
    let mut kvm = device;
    if abi >= ABI::V5 {
        kvm |= AccessFs::IoctlDev;
    }
    let vm = AccessFs::ReadFile
        | AccessFs::ReadDir
        | AccessFs::WriteFile
        | AccessFs::RemoveFile
        | AccessFs::RemoveDir
        | AccessFs::MakeDir
        | AccessFs::MakeReg
        | AccessFs::MakeSock
        | AccessFs::Refer
        | AccessFs::Truncate;
    for path in &spec.closure {
        // A closure entry may be a regular file (e.g. a `writeScript` VMM
        // probe) or a directory. `ReadDir` is directory-only, so grant it only
        // for directories; files get read + execute.
        let access = match std::fs::metadata(path) {
            Ok(meta) if meta.is_dir() => AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute,
            _ => AccessFs::ReadFile | AccessFs::Execute,
        };
        ruleset = add_rule(ruleset, path, access)?;
    }
    for path in [
        "/vmlinux",
        "/image.erofs",
        "/spec",
        "/fc.json",
        "/vmm-seccomp.bin",
    ] {
        ruleset = add_rule(ruleset, path, read_only)?;
    }
    ruleset = add_rule(ruleset, "/dev/kvm", kvm)?;
    ruleset = add_rule(ruleset, "/dev/null", device)?;
    ruleset = add_rule(ruleset, "/vm", vm)?;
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

fn bind(src: &str, dest: &str, readonly: bool, nodev: bool, noexec: bool) -> Result<(), Error> {
    let meta = std::fs::metadata(src).map_err(|e| Error::from_io("stat", e))?;
    if meta.is_dir() {
        std::fs::create_dir_all(dest).map_err(|e| Error::from_io("mkdir", e))?;
    } else {
        if let Some(parent) = std::path::Path::new(dest).parent() {
            std::fs::create_dir_all(parent).map_err(|e| Error::from_io("mkdir", e))?;
        }
        std::fs::File::create(dest).map_err(|e| Error::from_io("create", e))?;
    }
    let dest_fd = nsbx_sys::open_opath(&c(dest)?)?;
    nsbx_sys::bind_with(&c(src)?, dest_fd.as_fd(), readonly, nodev, noexec)
}

/// Bind an existing file read-only without creating or truncating the
/// destination (it already exists through a parent bind).
fn bind_existing(src: &str, dest: &str) -> Result<(), Error> {
    let dest_fd = nsbx_sys::open_opath(&c(dest)?)?;
    nsbx_sys::bind_with(&c(src)?, dest_fd.as_fd(), true, true, true)
}

fn read_spec() -> Result<VmSpec, String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = nsbx_sys::read_fd(5, &mut tmp).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let text = String::from_utf8(buf).map_err(|_| "spec is not utf-8".to_string())?;
    let mut lines = text.lines();
    if lines.next() != Some("vmm") {
        return Err("vmm spec must start with `vmm`".into());
    }
    let firecracker = next(&mut lines)?;
    let kernel = next(&mut lines)?;
    let image = next(&mut lines)?;
    let vm_dir = next(&mut lines)?;
    if lines.next() != Some("closure") {
        return Err("expected `closure`".into());
    }
    let n: usize = next(&mut lines)?
        .parse()
        .map_err(|_| "closure count".to_string())?;
    let mut closure = Vec::with_capacity(n);
    for _ in 0..n {
        closure.push(next(&mut lines)?);
    }
    let mut production = false;
    if lines.next() == Some("identity") {
        let value = next(&mut lines)?;
        if value == "production" {
            production = true;
        } else if value != "dev" {
            return Err("identity".into());
        }
    }
    Ok(VmSpec {
        firecracker,
        kernel,
        image,
        vm_dir,
        closure,
        production,
    })
}

fn next(lines: &mut std::str::Lines<'_>) -> Result<String, String> {
    lines
        .next()
        .map(str::to_string)
        .ok_or_else(|| "truncated spec".to_string())
}

fn store_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/nix/store/") else {
        return false;
    };
    let Some((hash, name)) = rest.split_once('-') else {
        return false;
    };
    hash.len() == 32
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
        && !name.is_empty()
        && !name.contains('/')
}

fn fail(msg: &str) -> ! {
    let line = format!("ERR {msg}\n");
    let _ = nsbx_sys::write_fd(3, line.as_bytes());
    std::process::exit(99);
}

fn c(s: &str) -> Result<CString, Error> {
    CString::new(s).map_err(|_| Error::from_io("cstr", std::io::Error::other("interior nul")))
}
