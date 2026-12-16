//! `nsbx-policy`: closure audit and co-built policy.json.

use std::env;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprintln!("usage: nsbx-policy closure-audit|policy-json ...");
        return ExitCode::from(2);
    };
    let result = match cmd.as_str() {
        "closure-audit" => closure_audit(&mut args),
        "policy-json" => policy_json(&mut args),
        "vmm-seccomp" => vmm_seccomp(&mut args),
        _ => Err(format!("unknown command {cmd}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
}

fn arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    let got = args.next().ok_or_else(|| format!("missing {flag}"))?;
    if got != flag {
        return Err(format!("expected {flag}, got {got}"));
    }
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn closure_audit(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    let allow_path = arg(args, "--allowlist")?;
    let bin = arg(args, "--bin")?;
    let allow = nsbx_policy::audit::load_allowlist(Path::new(&allow_path))?;
    let found = nsbx_policy::audit::names_in(Path::new(&bin))?;
    nsbx_policy::audit::diff(&allow, &found)
}

/// Print or write the compiled outer VMM seccomp filter (design §2.3).
fn vmm_seccomp(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        return Err("vmm-seccomp requires Linux".into());
    }
    #[cfg(target_os = "linux")]
    {
        let mut sha = false;
        let mut out = None;
        let mut dir = None;
        while let Some(a) = args.next() {
            match a.as_str() {
                "--sha256" => sha = true,
                "--seccomp-dir" => dir = Some(args.next().ok_or("missing --seccomp-dir value")?),
                "--out" => out = Some(args.next().ok_or("missing --out value")?),
                other => return Err(format!("unknown vmm-seccomp argument {other}")),
            }
        }
        let dir = dir.ok_or("--seccomp-dir is required")?;
        let bytes = nsbx_policy::bpf::compile_vmm(Path::new(&dir)).map_err(|e| e.to_string())?;
        if let Some(path) = out {
            std::fs::write(&path, &bytes).map_err(|e| e.to_string())?;
        }
        if sha {
            println!("{}", nsbx_policy::bpf::vmm_sha256(&bytes));
        }
        Ok(())
    }
}

fn policy_json(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        return Err("policy-json requires Linux".into());
    }
    #[cfg(target_os = "linux")]
    {
        let profile_toml = arg(args, "--profile-toml")?;
        let seccomp_dir = arg(args, "--seccomp-dir")?;
        let store_paths = arg(args, "--store-paths")?;
        let runtime = arg(args, "--runtime")?;
        let out = arg(args, "--out")?;
        let vm_json = args
            .next()
            .filter(|v| v == "--vm-json")
            .map(|_| {
                args.next()
                    .ok_or_else(|| "missing value for --vm-json".to_string())
            })
            .transpose()?;
        write_policy(
            &profile_toml,
            &seccomp_dir,
            &store_paths,
            &runtime,
            &out,
            vm_json.as_deref(),
        )
    }
}

#[cfg(target_os = "linux")]
fn write_policy(
    profile_toml: &str,
    seccomp_dir: &str,
    store_paths: &str,
    runtime: &str,
    out: &str,
    vm_json: Option<&str>,
) -> Result<(), String> {
    let text = std::fs::read_to_string(profile_toml).map_err(|e| e.to_string())?;
    let profile = nsbx_policy::Profile::from_toml(&text)?;
    let sources =
        nsbx_policy::bpf::load_sources(Path::new(seccomp_dir)).map_err(|e| e.to_string())?;
    let resolved =
        nsbx_policy::seccomp::resolve(&profile.seccomp, &sources).map_err(|e| e.to_string())?;
    let programs = nsbx_policy::bpf::compile(&resolved).map_err(|e| e.to_string())?;
    let paths_text = std::fs::read_to_string(store_paths).map_err(|e| e.to_string())?;
    let paths: Vec<String> = paths_text
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    // The `[vm]` object is present exactly for microVM profiles, and must be
    // supplied by mkRuntime when it builds the guest artefacts (design §2.3).
    let vm = match vm_json {
        Some(path) => {
            if profile.backend != nsbx_policy::profile::Backend::Microvm {
                return Err(
                    "a namespace profile must not have --vm-json (the vm object is microVM-only)"
                        .into(),
                );
            }
            let body = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
            let parsed: nsbx_policy::document::VmPolicy =
                serde_json::from_str(&body).map_err(|e| e.to_string())?;
            nsbx_policy::document::check_vm(&parsed)?;
            Some(parsed)
        }
        None => {
            if profile.backend == nsbx_policy::profile::Backend::Microvm {
                return Err("a microvm profile needs --vm-json with the co-built VM policy".into());
            }
            None
        }
    };
    let doc = nsbx_policy::document::PolicyDocument {
        schema: 1,
        runtime: runtime.to_string(),
        profile: profile.name,
        profile_version: profile.version,
        bpf_hash: format!("{:016x}", nsbx_policy::bpf::fingerprint(&programs)),
        landlock_digest: format!("{:016x}", nsbx_policy::document::landlock_digest(&paths)),
        vm,
    };
    nsbx_policy::document::binds(&doc, runtime)?;
    let json = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    std::fs::write(out, json + "\n").map_err(|e| e.to_string())
}
