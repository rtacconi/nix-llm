//! Copy regular files from the workspace prefixes into a status record.
//!
//! Each file is opened with `openat2(RESOLVE_BENEATH | NO_SYMLINKS |
//! NO_MAGICLINKS)` relative to `/workspace`. A symlink, a `..` component, or
//! a non-regular file is left out. Files larger than 64 KiB are left out.
//! Call this only after every other process in the pid namespace is dead.

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use nsbx_policy::risk::host_executable_risk;
use nsbx_proto::status::{self, Item};
use rustix::fs::{Mode, OFlags, ResolveFlags};

const MAX_BYTES: u64 = 65_536;
const MAX_FILES: usize = 32;

pub fn gather(prefixes: &[String]) -> Vec<Item> {
    let Ok(root) = nsbx_sys::open_opath(c"/workspace") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for prefix in prefixes {
        if out.len() >= MAX_FILES {
            break;
        }
        if !path_ok(prefix) {
            continue;
        }
        let dir = Path::new("/workspace").join(prefix);
        walk(root.as_fd(), &dir, prefix, &mut out, 0);
    }
    out
}

fn walk(root: impl AsFd, dir: &Path, rel: &str, out: &mut Vec<Item>, depth: u32) {
    if depth > 8 || out.len() >= MAX_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        if out.len() >= MAX_FILES {
            return;
        }
        let Some(name) = ent.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !path_ok(&name) {
            continue;
        }
        let rel_path = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        if !path_ok(&rel_path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(ent.path()) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk(root.as_fd(), &ent.path(), &rel_path, out, depth + 1);
            continue;
        }
        if !meta.is_file() || meta.len() > MAX_BYTES {
            continue;
        }
        let Some(data) = read_beneath(root.as_fd(), &rel_path) else {
            continue;
        };
        if data.len() as u64 != meta.len() || data.len() as u64 > MAX_BYTES {
            continue;
        }
        out.push(Item {
            path: rel_path.clone(),
            size: data.len() as u64,
            sha256: status::digest(&data),
            risk: host_executable_risk(&rel_path),
            data,
        });
    }
}

fn read_beneath(root: impl AsFd, rel: &str) -> Option<Vec<u8>> {
    let path = std::ffi::CString::new(rel).ok()?;
    let fd: OwnedFd = nsbx_sys::openat2(
        root.as_fd(),
        &path,
        OFlags::RDONLY,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .ok()?;
    let mut file = File::from(fd);
    let mut data = Vec::new();
    file.read_to_end(&mut data).ok()?;
    Some(data)
}

fn path_ok(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with('/')
        && !text.contains('"')
        && !text.contains('\\')
        && !text.contains('\n')
        && !text.contains('\0')
        && text
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

#[cfg(test)]
mod tests {
    use super::path_ok;

    #[test]
    fn rejects_a_quote_in_a_collected_name() {
        assert!(!path_ok("a\"b"));
        assert!(path_ok("out/note"));
        assert!(!path_ok(".."));
        assert!(!path_ok("out/../../etc/passwd"));
        assert!(!path_ok("/etc/passwd"));
        assert!(!path_ok("out//note"));
    }
}
