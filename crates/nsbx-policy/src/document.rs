//! Co-built `policy.json` (design §9.1).

use serde::{Deserialize, Serialize};

use crate::hash::{self, mix};

/// The guest kernel command line pinned by the supervisor. `policy.json.vm.cmdline`
/// must equal this string for this schema version (design §2.3). `lsm=landlock`
/// enables Landlock in the guest kernel (§2.4).
pub const VMM_CMDLINE: &str = "console=none 8250.nr_uarts=0 reboot=k panic=-1 ro root=/dev/vda rootfstype=erofs init=/init nsbx.spec=/dev/vdb lsm=landlock";

/// Fixed vsock port assignment (design §2.9). The supervisor accepts exactly one
/// connection on each and never opens any other CID/port.
pub const VSOCK_STATUS: u32 = 1024;
pub const VSOCK_STDOUT: u32 = 1025;
pub const VSOCK_STDERR: u32 = 1026;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VsockPorts {
    pub status: u32,
    pub stdout: u32,
    pub stderr: u32,
}

impl VsockPorts {
    pub fn expected() -> Self {
        Self {
            status: VSOCK_STATUS,
            stdout: VSOCK_STDOUT,
            stderr: VSOCK_STDERR,
        }
    }
}

/// The `vm` object of `policy.json`. Present exactly for microVM runtimes; it
/// pins the VMM binary, guest kernel, root image, command line and vsock ports
/// by store path and hash (design §2.3, V5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmPolicy {
    pub vmm: String,
    pub vmm_version: String,
    pub kernel: String,
    pub kernel_sha256: String,
    pub image: String,
    pub image_sha256: String,
    pub cmdline: String,
    pub vmm_seccomp_sha256: String,
    pub vsock_ports: VsockPorts,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDocument {
    pub schema: u32,
    pub runtime: String,
    pub profile: String,
    #[serde(rename = "profileVersion")]
    pub profile_version: String,
    #[serde(rename = "bpfHash")]
    pub bpf_hash: String,
    #[serde(rename = "landlockDigest")]
    pub landlock_digest: String,
    /// Co-built VM policy; present exactly for `backend = "microvm"` runtimes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm: Option<VmPolicy>,
}

/// The supervisor accepts the pair only when `policy.json` names this runtime.
pub fn binds(doc: &PolicyDocument, runtime: &str) -> Result<(), String> {
    if doc.schema != 1 {
        return Err(format!("policy schema {} is not 1", doc.schema));
    }
    if doc.runtime != runtime {
        return Err(format!(
            "policy runtime {} does not match {runtime}",
            doc.runtime
        ));
    }
    if doc.bpf_hash.len() != 16 || doc.landlock_digest.len() != 16 {
        return Err("policy hashes must be 16 hex digits".into());
    }
    if let Some(vm) = &doc.vm {
        check_vm(vm)?;
    }
    Ok(())
}

/// Every field of the co-built VM policy must be a store path, a 64-hex hash,
/// the compiled command line, or the fixed vsock ports. A mismatch means the
/// store was mutated or the runtimes were not co-built together.
pub fn check_vm(vm: &VmPolicy) -> Result<(), String> {
    let hex64 = |what: &str, v: &str| {
        (v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
            .then_some(())
            .ok_or_else(|| format!("{what} must be 64 hex digits"))
    };
    for (what, path) in [
        ("vmm", &vm.vmm),
        ("kernel", &vm.kernel),
        ("image", &vm.image),
    ] {
        if !crate::profile::valid_store_under(path) {
            return Err(format!("vm.{what} is not under /nix/store"));
        }
    }
    hex64("kernel_sha256", &vm.kernel_sha256)?;
    hex64("image_sha256", &vm.image_sha256)?;
    hex64("vmm_seccomp_sha256", &vm.vmm_seccomp_sha256)?;
    if vm.cmdline != VMM_CMDLINE {
        return Err("vm.cmdline does not match the supervisor's compiled value".into());
    }
    if vm.vsock_ports != VsockPorts::expected() {
        return Err("vm.vsock_ports does not match the fixed assignment".into());
    }
    Ok(())
}

/// Hash the co-built artefacts on disk and check the VMM binary is executable.
/// `policy.json`'s hashes pin the store contents; a mutated kernel or image must
/// be caught before any job runs (V5, Tests 9 & 15).
pub fn check_vm_files(vm: &VmPolicy) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use sha2::{Digest, Sha256};

    // The VMM binary must exist and be executable.
    let vmm = Path::new(&vm.vmm);
    let meta = std::fs::metadata(vmm).map_err(|e| format!("vm.vmm {}: {e}", vm.vmm))?;
    if !meta.is_file() {
        return Err(format!("vm.vmm {} is not a regular file", vm.vmm));
    }
    if meta.permissions().mode() & 0o111 == 0 {
        return Err(format!("vm.vmm {} is not executable", vm.vmm));
    }
    for (what, path, want) in [
        ("kernel_sha256", &vm.kernel, &vm.kernel_sha256),
        ("image_sha256", &vm.image, &vm.image_sha256),
    ] {
        let data = std::fs::read(path).map_err(|e| format!("{what}: cannot read {path}: {e}"))?;
        let digest = Sha256::digest(&data);
        let got: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if got != *want {
            return Err(format!(
                "{what} does not match {path} (computed {got})"
            ));
        }
    }
    Ok(())
}

/// Digest of the closure paths plus the rights generation. Sorting makes the
/// order of `closureInfo` irrelevant.
pub fn landlock_digest(paths: &[String]) -> u64 {
    let mut sorted: Vec<&str> = paths.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    let mut state = hash::new();
    mix(&mut state, b"landlock-rights-v1\n");
    for path in sorted {
        mix(&mut state, path.as_bytes());
        mix(&mut state, b"\n");
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(runtime: &str) -> PolicyDocument {
        PolicyDocument {
            schema: 1,
            runtime: runtime.into(),
            profile: "python-compute".into(),
            profile_version: "1.0.0".into(),
            bpf_hash: "0123456789abcdef".into(),
            landlock_digest: "fedcba9876543210".into(),
            vm: None,
        }
    }

    #[test]
    fn binds_requires_the_same_runtime_path() {
        let runtime = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-python-compute-runtime";
        assert!(binds(&doc(runtime), runtime).is_ok());
        let err = binds(&doc("/nix/store/other"), runtime).expect_err("mismatch");
        assert!(err.contains("does not match"), "{err}");
    }

    #[test]
    fn landlock_digest_ignores_order_and_sees_a_new_path() {
        let a = landlock_digest(&["/nix/store/b".into(), "/nix/store/a".into()]);
        let b = landlock_digest(&["/nix/store/a".into(), "/nix/store/b".into()]);
        assert_eq!(a, b);
        let c = landlock_digest(&["/nix/store/a".into(), "/nix/store/c".into()]);
        assert_ne!(a, c);
    }
}
