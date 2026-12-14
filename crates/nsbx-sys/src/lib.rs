//! Linux system calls used to build a sandbox.
//!
//! This is the only crate in the workspace that may contain `unsafe`. Other
//! crates call these wrappers. On non-Linux targets the same names exist and
//! return [`Error::Unsupported`], so the rest of the workspace still builds.

mod error;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(not(target_os = "linux"))]
mod stub;

pub use error::Error;

#[cfg(target_os = "linux")]
pub use linux::{
    AF_VSOCK, Child, ChildExit, CloneFlags, FilterInsn, SockAddrVm, Watch, apply_seccomp_filter,
    assume_workload_uid, bind_tree, bind_with, chdir, chown_path, clone3, close_fd, close_range,
    die_by_seccomp, drop_dev_privileges, dup2, euid, execve, execveat_empty, fd_is_open,
    fork_process, ioctl, kill_pgid, landlock_abi, make_rprivate, map_caller, map_ranges,
    map_ranges_at, map_slot, mount_cgroup2, mount_flags, mount_proc_full, mount_proc_subset,
    mount_setattr_fd, mount_sysfs, mount_tmpfs, open_opath, open_pid_dir, open_rw,
    open_tree_clone, openat2, peer_cred, pidfd_open, pidfd_pid, pidfd_send_signal, pipe,
    pivot_root_detach, poll_in, ppid, prove_slot_map, read_fd, read_proc_file, reap_namespace,
    reboot_restart, set_no_new_privs, setsid, stage2_exec, sync_all, syscall0,
    systemd_listen_fd, unshare_mount_ns, vsock_connect, wait_child, wait_child_nohang,
    wait_pidfd, write_fd,
};

#[cfg(not(target_os = "linux"))]
pub use stub::{
    AF_VSOCK, Child, ChildExit, CloneFlags, FilterInsn, SockAddrVm, Watch, apply_seccomp_filter,
    assume_workload_uid, bind_tree, bind_with, chdir, chown_path, clone3, close_fd, close_range,
    die_by_seccomp, drop_dev_privileges, dup2, euid, execve, execveat_empty, fd_is_open,
    fork_process, ioctl, kill_pgid, landlock_abi, make_rprivate, map_caller, map_ranges,
    map_ranges_at, map_slot, mount_cgroup2, mount_flags, mount_proc_full, mount_proc_subset,
    mount_setattr_fd, mount_sysfs, mount_tmpfs, open_opath, open_pid_dir, open_rw,
    open_tree_clone, openat2, peer_cred, pidfd_open, pidfd_pid, pidfd_send_signal, pipe,
    pivot_root_detach, poll_in, ppid, prove_slot_map, read_fd, read_proc_file, reap_namespace,
    reboot_restart, set_no_new_privs, setsid, stage2_exec, sync_all, syscall0,
    systemd_listen_fd, unshare_mount_ns, vsock_connect, wait_child, wait_child_nohang,
    wait_pidfd, write_fd,
};
