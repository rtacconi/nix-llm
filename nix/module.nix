# Host requirements for NixSandbox (design §4). The supervisor's `--check --strict`
# reads these sysctls and refuses to start when any of them differ.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.nsbx;
in
{
  options.services.nsbx = {
    enable = lib.mkEnableOption "NixSandbox host sysctls";
    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "nsbx package. When set, user nsbx and the idmap socket are installed.";
    };
    microvm = {
      enable = lib.mkEnableOption "the optional Firecracker microVM backend (default off)";
      vmDir = lib.mkOption {
        type = lib.types.path;
        default = "/run/nsbx/vm";
        description = "Per-job socket and spec directory for the microVM backend.";
      };
      vcpusMax = lib.mkOption {
        type = lib.types.ints.positive;
        default = 2;
        description = "Upper bound on guest vCPUs across every microVM profile.";
      };
    };
  };

  config = lib.mkMerge [
    (lib.mkIf cfg.enable {
      assertions = [
        {
          assertion = lib.versionAtLeast config.boot.kernelPackages.kernel.version "6.6";
          message = "NixSandbox needs Linux 6.6 or newer";
        }
      ];
      boot.kernel.sysctl = {
        "kernel.unprivileged_bpf_disabled" = 2;
        "kernel.perf_event_paranoid" = 2;
        "kernel.io_uring_disabled" = 2;
        "vm.unprivileged_userfaultfd" = 0;
        "fs.protected_symlinks" = 1;
        "fs.protected_hardlinks" = 1;
      };
      users.users.nsbx = lib.mkIf (cfg.package != null) {
        isSystemUser = true;
        uid = 2000000;
        group = "nsbx";
        home = "/var/empty";
      };
      users.groups.nsbx = lib.mkIf (cfg.package != null) { gid = 2000000; };
      systemd.sockets.nsbx-idmap = lib.mkIf (cfg.package != null) {
        wantedBy = [ "sockets.target" ];
        listenStreams = [ "/run/nsbx-idmap.sock" ];
        socketConfig = {
          SocketUser = "nsbx";
          SocketGroup = "nsbx";
          SocketMode = "0600";
          Accept = false;
        };
      };
      systemd.services.nsbx-idmap = lib.mkIf (cfg.package != null) {
        description = "NixSandbox uid and gid map helper";
        requires = [ "nsbx-idmap.socket" ];
        after = [ "nsbx-idmap.socket" ];
        serviceConfig = {
          ExecStart = "${cfg.package}/bin/nsbx-idmap --serve";
          User = "nsbx";
          Group = "nsbx";
          AmbientCapabilities = "CAP_SETUID CAP_SETGID";
          CapabilityBoundingSet = "CAP_SETUID CAP_SETGID";
          NoNewPrivileges = true;
        };
      };
    })

    # The microVM backend is an opt-in (design §2.8, V1). With
    # `microvm.enable` false this block contributes nothing, so the module
    # output is byte-identical to the namespace-only module.
    (lib.mkIf (cfg.enable && cfg.microvm.enable) {
      assertions = [
        {
          assertion = pkgs.stdenv.isx86_64;
          message = "the microVM backend is x86_64 only";
        }
      ];
      boot.kernelModules = [ "kvm-intel" "kvm-amd" ];
      # /dev/kvm stays at the systemd default (0666, group kvm) so the jailed
      # VMM, which runs as the slot's mapped uid, can open it (design Q2). The
      # rule is pinned here and nothing else may change it; NixOS concatenates
      # udev rules so the last matching rule wins, and this module owns kvm.
      services.udev.extraRules = ''
        KERNEL=="kvm", GROUP="kvm", MODE="0666"
      '';
      systemd.services.nsbx-supervisor = lib.mkIf (cfg.package != null) {
        description = "NixSandbox microVM supervisor";
        after = [ "nsbx-idmap.socket" ];
        requires = [ "nsbx-idmap.socket" ];
        # The unit already delegates its cgroup subtree via Delegate=yes, so the
        # supervisor must not re-exec itself through `systemd-run --user --scope`
        # (it runs as the system user `nsbx`, which has no user bus). ensure_delegated()
        # short-circuits when NSBX_DELEGATED is set (design §2.8).
        environment.NSBX_DELEGATED = "1";
        serviceConfig = {
          # A single command string, not a list (a list would emit one
          # ExecStart= line per element, which systemd rejects) (design §2.8).
          ExecStart = lib.escapeShellArgs [
            "${cfg.package}/bin/nsbx-supervisor"
            "--microvm"
            "--vm-dir"
            (toString cfg.microvm.vmDir)
            "--vcpus-max"
            (toString cfg.microvm.vcpusMax)
          ];
          # systemd creates and, on stop, removes the per-job vm-dir (design §2.8).
          # RuntimeDirectory= is relative to /run, so strip that prefix.
          RuntimeDirectory = lib.removePrefix "/run/" (toString cfg.microvm.vmDir);
          RuntimeDirectoryMode = "0700";
          User = "nsbx";
          Group = "nsbx";
          # Delegate the job cgroup subtree so nsbx-cgroup can create its own
          # cgroups under the unit (design §2.8).
          Delegate = "yes";
          KillMode = "control-group";
          NoNewPrivileges = true;
        };
      };
    })
  ];
}
