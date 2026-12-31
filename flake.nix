{
  description = "NixSandbox: a Linux execution sandbox for code written by LLM agents";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # Rust sources shared by the Rust workspace and the Python binding.
      rustSrc =
        pkgs:
        pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./clippy.toml
            ./crates
            ./policy
          ];
        };

      # nsbx_policy: the Rust narrow() as a Python extension (maturin).
      nsbxPolicyPy =
        pkgs: ps:
        ps.buildPythonPackage {
          pname = "nsbx-policy";
          version = "0.1.0";
          pyproject = true;
          src = rustSrc pkgs;
          buildAndTestSubdir = "crates/nsbx-pyo3";
          cargoDeps = pkgs.rustPlatform.importCargoLock { lockFile = ./Cargo.lock; };
          nativeBuildInputs = [
            pkgs.rustPlatform.cargoSetupHook
            pkgs.rustPlatform.maturinBuildHook
          ];
          pythonImportsCheck = [ "nsbx_policy" ];
        };

      pythonFor =
        pkgs:
        pkgs.python312.withPackages (
          ps: with ps; [
            (nsbxPolicyPy pkgs ps)
            pydantic
            starlette
            uvicorn
            # test and type-check only
            httpx
            pytest
            anyio
            mypy
          ]
        );

      rustWorkspace =
        pkgs:
        pkgs.rustPlatform.buildRustPackage {
          pname = "nsbx";
          version = "0.1.0";
          src = rustSrc pkgs;
          cargoLock.lockFile = ./Cargo.lock;
          # Builds the default workspace members; the Python binding is built
          # separately by maturin (nsbxPolicyPy).
          doCheck = true;
        };

      # Design §9. One derivation pins the env, the etc skeleton, the executable
      # allowlist and the seccomp BPF hash. For a microVM profile it also builds
      # the erofs guest root image and pins the VMM, kernel and image in the
      # `policy.json` `vm` object (design §2.3).
      mkRuntime =
        pkgs: nsbx:
        {
          name,
          packages,
          profile,
          allowlist,
        }:
        let
          profileTOML = builtins.fromTOML (builtins.readFile profile);
          isMicrovm = profileTOML.backend == "microvm";
          env = pkgs.buildEnv {
            name = "${name}-env";
            paths = packages;
            pathsToLink = [ "/bin" ];
          };
          etc = pkgs.runCommand "${name}-etc" { } ''
            mkdir -p $out
            cat > $out/passwd <<'EOF'
            root:x:0:0:root:/:/bin/false
            sandbox:x:1000:1000:sandbox:/workspace:/bin/false
            EOF
            cat > $out/group <<'EOF'
            root:x:0:
            sandbox:x:1000:
            EOF
            printf '127.0.0.1 localhost\n' > $out/hosts
            : > $out/resolv.conf
          '';
          info = pkgs.closureInfo { rootPaths = [ env etc ]; };
          # The guest root image holds the runtime closure AND nsbx-stage2 (the
          # init) and its closure, all at their real store paths.
          guestInfo = pkgs.closureInfo { rootPaths = [ env etc nsbx ]; };
          # The guest root image: the runtime closure plus stage 2 at their real
          # store paths, /init -> stage 2, /bin -> env, the /etc skeleton, and
          # the seccomp sources baked at /etc/nsbx/seccomp so the guest can
          # compile the workload filter without the host (design §3.5 step 6).
          guestImage =
            pkgs.runCommand "${name}-guest.erofs"
              {
                nativeBuildInputs = [ pkgs.erofs-utils ];
              }
              ''
                root=$TMPDIR/root
                mkdir -p "$root"
                for p in $(cat ${guestInfo}/store-paths); do
                  mkdir -p "$root/$(dirname "$p")"
                  cp -a "$p" "$root/$p"
                done
                ln -s ${nsbx}/bin/nsbx-stage2 "$root/init"
                ln -s ${env}/bin "$root/bin"
                cp -a ${etc}/. "$root/etc/"
                chmod -R u+w "$root/etc"
                mkdir -p "$root/etc/nsbx/seccomp"
                cp ${./policy/seccomp}/*.toml "$root/etc/nsbx/seccomp/"
                # The root is read-only, so every mountpoint must already exist.
                mkdir -p "$root/dev" "$root/proc" "$root/sys" "$root/tmp" \
                  "$root/workspace" "$root/dev/shm" "$root/.nsbx/cg" \
                  "$root/workspace/out"
                mkfs.erofs -T 0 -U 00000000-0000-0000-0000-000000000000 --quiet "$out" "$root"
              '';
          vmmCmdline = "console=none 8250.nr_uarts=0 reboot=k panic=-1 ro root=/dev/vda rootfstype=erofs init=/init nsbx.spec=/dev/vdb lsm=landlock";
          vmmSeccomp = pkgs.runCommand "vmm-seccomp.bin" { nativeBuildInputs = [ nsbx ]; } ''
            ${nsbx}/bin/nsbx-policy vmm-seccomp --seccomp-dir ${./policy/seccomp} --out "$out"
          '';
          vmJson =
            if isMicrovm then
              pkgs.runCommand "${name}-vm.json"
                {
                  nativeBuildInputs = [ nsbx ];
                }
                ''
                  hash=$(${nsbx}/bin/nsbx-policy vmm-seccomp --seccomp-dir ${./policy/seccomp} --sha256)
                  cat > "$out" <<EOF
                  {
                    "vmm": "${pkgs.firecracker}/bin/firecracker",
                    "vmm_version": "${pkgs.firecracker.version}",
                    "kernel": "${guestKernelOf pkgs}/vmlinux",
                    "kernel_sha256": "$(sha256sum ${guestKernelOf pkgs}/vmlinux | cut -d' ' -f1)",
                    "image": "${guestImage}",
                    "image_sha256": "$(sha256sum ${guestImage} | cut -d' ' -f1)",
                    "cmdline": "${vmmCmdline}",
                    "vmm_seccomp_sha256": "$hash",
                    "vsock_ports": { "status": 1024, "stdout": 1025, "stderr": 1026 }
                  }
                  EOF
                ''
            else
              null;
          policyScript =
            if pkgs.stdenv.isLinux then
              ''
                ${nsbx}/bin/nsbx-policy closure-audit --allowlist ${allowlist} --bin ${env}/bin
                ${nsbx}/bin/nsbx-policy policy-json \
                  --profile-toml ${profile} \
                  --seccomp-dir ${./policy/seccomp} \
                  --store-paths ${info}/store-paths \
                  --runtime "$out" \
                  --out $out/policy.json \
                  ${pkgs.lib.optionalString isMicrovm "--vm-json ${vmJson}"}
              ''
            else
              ''
                cat > $out/policy.json <<EOF
                {"schema":1,"runtime":"$out","profile":"${name}"}
                EOF
              '';
        in
        pkgs.runCommand "${name}-runtime"
          {
            passthru = {
              inherit env etc;
              guestImage = if isMicrovm then guestImage else null;
              vmmSeccomp = if isMicrovm then vmmSeccomp else null;
            };
          }
          ''
            mkdir -p $out
            ln -s ${env} $out/env
            ln -s ${etc} $out/etc
            cp ${info}/store-paths $out/store-paths
            cp ${profile} $out/profile.toml
            ${policyScript}
            find ${env}/bin \( -type f -o -type l \) | sort > $out/executables
          '';
      # The guest kernel (design §2.4). Shared by every microVM runtime. The
      # required drivers are built in (Firecracker has no PCI, and the erofs
      # root must mount without modules); the forbidden hardening symbols are
      # disabled.
      guestKernelOf = pkgs:
        let
          # Force the option past the nixpkgs common-config defaults.
          yes = pkgs.lib.mkForce pkgs.lib.kernel.yes;
          no = pkgs.lib.mkForce pkgs.lib.kernel.no;
          kernel = pkgs.linuxPackages_6_12.kernel.override {
            # The guest is a fully static, single-purpose kernel. Disabling the
            # forbidden attack-surface symbols (design §2.4), notably MODULES,
            # is incompatible with nixpkgs' common-config, which pins hundreds
            # of options to `=m`. Only `structuredExtraConfig` is applied; the
            # x86_64 defconfig supplies the base. `ignoreConfigErrors` tolerates
            # symbols the defconfig never asks about.
            enableCommonConfig = false;
            ignoreConfigErrors = true;
            autoModules = false;
            structuredExtraConfig = {
              # virtio (mmio) + block + vsock, built in: Firecracker exposes
              # MMIO virtio devices and the guest has no module loading.
              VIRTIO = yes;
              VIRTIO_MMIO = yes;
              VIRTIO_BLK = yes;
              VSOCKETS = yes;
              VIRTIO_VSOCKETS = yes;
              # Firecracker advertises its devices via ACPI (DSDT). The legacy
              # `virtio_mmio.device=` cmdline path double-registers the MMIO
              # region and fails with -EBUSY on kernel 6.12; drop it and rely
              # on the ACPI path only.
              VIRTIO_MMIO_CMDLINE_DEVICES = no;
              # Read-only root and tmpfs.
              EROFS_FS = yes;
              TMPFS = yes;
              # /dev/vda and /dev/vdb must exist for root= and nsbx.spec=.
              DEVTMPFS = yes;
              DEVTMPFS_MOUNT = yes;
              # Namespace and confinement machinery the guest stage 2 needs.
              CGROUPS = yes;
              MEMCG = yes;
              CGROUP_PIDS = yes;
              CGROUP_CPUACCT = yes;
              PID_NS = yes;
              SECURITY_LANDLOCK = yes;
              SECCOMP = yes;
              SECCOMP_FILTER = yes;
              # Hardening: the forbidden attack-surface symbols are off
              # (design §2.4). vsock keeps NET, but no IPv4/IPv6. IO_URING is
              # `default y` with its prompt behind `if EXPERT`, so EXPERT is
              # turned on to make it (and BLK_DEV_UBLK) configurable.
              # PERF_EVENTS is the one exception: on x86_64 `config X86` selects
              # it unconditionally, so it stays `y`. It is closed at the syscall
              # instead — no `policy/seccomp/*.toml` allows `perf_event_open`,
              # and a workload that calls it ends as `seccomp_kill` (§2.4). The
              # kernel expression deliberately does not request
              # `PERF_EVENTS = no`, because a silently ignored request would
              # hide the real value.
              EXPERT = yes;
              USER_NS = no;
              MODULES = no;
              KVM = no;
              BPF_SYSCALL = no;
              IO_URING = no;
              BLK_DEV_UBLK = no;
              USERFAULTFD = no;
              KEXEC = no;
              DEVMEM = no;
              SERIAL_8250_CONSOLE = no;
              VIRTIO_NET = no;
              INET = no;
            };
          };
          modDirVersion = kernel.modDirVersion;
          # The generic kernel wrapper hardcodes `CONFIG_MODULES = "y"` for its
          # `isModular` flag, so a MODULES=n guest still runs `make
          # modules_install` (whose `unlink build` fails). Replace the modular
          # postInstall with a static one that only stages vmlinux and .config.
          kernel' = kernel.overrideAttrs (_: {
            postInstall = ''
              mkdir -p "$modules"
              mkdir -p "$dev/lib/modules/${modDirVersion}/build"
              cp vmlinux "$dev/vmlinux"
              cp .config "$dev/lib/modules/${modDirVersion}/build/.config"
            '';
          });
        in
        pkgs.runCommand "nsbx-guest-kernel" { } ''
          mkdir -p $out
          cp ${kernel'.dev}/vmlinux $out/vmlinux
          cp ${kernel'.dev}/lib/modules/${modDirVersion}/build/.config $out/.config
        '';
    in
    {
      packages = forAll (pkgs: {
        nsbx-rust = rustWorkspace pkgs;
        nsbx = rustWorkspace pkgs;
        default = rustWorkspace pkgs;
        python-compute = mkRuntime pkgs (rustWorkspace pkgs) {
          name = "python-compute";
          packages = [ pkgs.python3Minimal ];
          profile = ./policy/profiles/python-compute.toml;
          allowlist = ./policy/allowlists/python-compute.txt;
        };
        cli-text = mkRuntime pkgs (rustWorkspace pkgs) {
          name = "cli-text";
          packages = [
            pkgs.coreutils
            pkgs.gnugrep
            pkgs.gnused
            pkgs.jq
          ];
          profile = ./policy/profiles/cli-text.toml;
          allowlist = ./policy/allowlists/cli-text.txt;
        };
      } // pkgs.lib.optionalAttrs (pkgs.stdenv.isLinux && pkgs.stdenv.isx86_64) {
        # MicroVM backend artefacts (design §2.3). Building these never happens
        # as part of `nix build .#nsbx`; they are named explicitly.
        nsbx-guest-kernel = guestKernelOf pkgs;
        python-compute-vm = mkRuntime pkgs (rustWorkspace pkgs) {
          name = "python-compute-vm";
          packages = [ pkgs.python3Minimal ];
          profile = ./policy/profiles/python-compute-vm.toml;
          allowlist = ./policy/allowlists/python-compute-vm.txt;
        };
        python-compute-vm-guest = (mkRuntime pkgs (rustWorkspace pkgs) {
          name = "python-compute-vm";
          packages = [ pkgs.python3Minimal ];
          profile = ./policy/profiles/python-compute-vm.toml;
          allowlist = ./policy/allowlists/python-compute-vm.txt;
        }).passthru.guestImage;
      });

      checks = forAll (
        pkgs:
        let
          nsbx = rustWorkspace pkgs;
          runtime = mkRuntime pkgs nsbx {
            name = "python-compute";
            packages = [ pkgs.python3Minimal ];
            profile = ./policy/profiles/python-compute.toml;
            allowlist = ./policy/allowlists/python-compute.txt;
          };
          registration = pkgs.closureInfo { rootPaths = [ runtime ]; };
          vmRuntime = mkRuntime pkgs nsbx {
            name = "python-compute-vm";
            packages = [ pkgs.python3Minimal ];
            profile = ./policy/profiles/python-compute-vm.toml;
            allowlist = ./policy/allowlists/python-compute-vm.txt;
          };
          vmRegistration = pkgs.closureInfo { rootPaths = [ vmRuntime ]; };
          jobNode = extra: {
            imports = [
              ./nix/module.nix
              extra
            ];
            services.nsbx.enable = true;
            services.nsbx.package = nsbx;
            environment.systemPackages = [
              nsbx
              runtime
            ];
            environment.etc."nsbx/profiles".source = ./policy/profiles;
            environment.etc."nsbx/seccomp".source = ./policy/seccomp;
            environment.etc."nsbx/principals.json".text = ''
              [{"id":"agent-a","profiles":["python-compute"]}]
            '';
            environment.etc."nsbx/registration".source = "${registration}/registration";
          };
        in
        {
          rust = nsbx;

          python =
            pkgs.runCommand "nsbx-orchestrator-tests"
              {
                nativeBuildInputs = [
                  (pythonFor pkgs)
                  pkgs.ruff
                ];
              }
              ''
                cp -r ${./python} python && cp -r ${./policy} policy && chmod -R u+w python policy && cd python
                ruff check .
                mypy
                pytest -q
                touch $out
              '';
        }
        // pkgs.lib.optionalAttrs pkgs.stdenv.isLinux {
          # M6: the same supervisor binary, three kernels, and one host whose
          # io_uring sysctl is left on. Strict mode must pass only on the three
          # hardened kernels.
          kernels = pkgs.testers.runNixOSTest {
            name = "nsbx-kernels";
            nodes = {
              k66 = { pkgs, ... }: jobNode {
                boot.kernelPackages = pkgs.linuxPackages_6_6;
              };
              k612 = { pkgs, ... }: jobNode {
                boot.kernelPackages = pkgs.linuxPackages_6_12;
              };
              latest = { pkgs, ... }: jobNode {
                boot.kernelPackages = pkgs.linuxPackages_latest;
              };
              missing = {
                lib,
                ...
              }:
              {
                imports = [ ./nix/module.nix ];
                services.nsbx.enable = true;
                environment.systemPackages = [ nsbx ];
                boot.kernel.sysctl."kernel.io_uring_disabled" = lib.mkForce 0;
              };
            };
            testScript = ''
              import json

              def exercise(node):
                  node.succeed("nix-store --load-db < /etc/nsbx/registration")
                  env = node.succeed("readlink -f ${runtime}").strip()
                  etc = node.succeed("readlink -f ${runtime}/etc").strip()
                  node.succeed(
                      "for i in $(seq 1 50); do test -S /run/nsbx-idmap.sock && exit 0; sleep 0.1; done; "
                      "echo 'idmap socket missing'; exit 1"
                  )
                  def start(unit, sock):
                      node.succeed(
                          "systemd-run --unit=" + unit
                          + " -p Delegate=yes -p KillMode=control-group -p User=nsbx -p Group=nsbx"
                          + " -p RuntimeDirectory=" + unit + " --collect "
                          "-- env PATH=/run/current-system/sw/bin NSBX_DELEGATED=1 nsbx-supervisor "
                          "--socket " + sock
                          + " --idmap /run/nsbx-idmap.sock"
                          + " --policy /etc/nsbx/profiles --seccomp /etc/nsbx/seccomp "
                          "--principals /etc/nsbx/principals.json "
                          "--etc " + etc + " --runtime python-compute=" + env
                      )
                  node.succeed("rm -rf /run/nsbx-live /run/nsbx-crash")
                  start("nsbx-live", "/run/nsbx-live/sock")
                  node.succeed("for i in $(seq 1 50); do test -S /run/nsbx-live/sock && exit 0; sleep 0.1; done; exit 1")
                  sup = node.succeed(
                      "awk '/^Uid:/ {print $2}' /proc/$(systemctl show -p MainPID --value nsbx-live.service)/status"
                  ).strip()
                  if sup != "2000000":
                      raise Exception("supervisor uid " + sup)
                  diag = node.succeed(
                      "set +e; runuser -u nsbx -- nsbx-run --socket /run/nsbx-live/sock --principal agent-a -- "
                      "python3 -c 'import os; open(\"/workspace/out/note\",\"w\").write(\"hi\"); open(\"/workspace/out/flake.nix\",\"w\").write(\"x\"); print(os.getuid())' "
                      "> /tmp/nsbx-job.out 2> /tmp/nsbx-job.err; "
                      "ec=$?; echo EXIT:$ec; echo STDOUT; cat /tmp/nsbx-job.out; "
                      "echo STDERR; cat /tmp/nsbx-job.err; "
                      "echo JOURNAL; journalctl -u nsbx-live.service -u nsbx-idmap.service --no-pager -n 80 -o cat; "
                      "exit 0"
                  )
                  stdout = diag.split("STDOUT\n", 1)[-1].split("\nSTDERR", 1)[0].strip()
                  stderr = diag.split("STDERR\n", 1)[-1].split("\nJOURNAL", 1)[0]
                  if stdout != "1000":
                      raise Exception(diag)
                  line = ""
                  for row in stderr.splitlines():
                      if row.startswith("["):
                          line = row
                  try:
                      parsed = json.loads(line)
                  except json.JSONDecodeError:
                      raise Exception(diag)
                  arts = {item["path"]: item for item in parsed}
                  note = "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4"
                  blob = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"
                  if arts["out/note"]["sha256"] != note or arts["out/note"]["host_executable_risk"] is not False:
                      raise Exception(diag)
                  if arts["out/flake.nix"]["sha256"] != blob or arts["out/flake.nix"]["host_executable_risk"] is not True:
                      raise Exception(diag)
                  caps = node.succeed("cat /proc/$(pgrep -x nsbx-idmap)/status")
                  for name in ("CapEff:", "CapPrm:", "CapBnd:", "CapAmb:"):
                      got = [row.split()[-1] for row in caps.splitlines() if row.startswith(name)]
                      if got != ["00000000000000c0"]:
                          raise Exception(caps)
                  node.succeed("systemctl stop nsbx-live.service")

                  start("nsbx-crash", "/run/nsbx-crash/sock")
                  node.succeed("for i in $(seq 1 50); do test -S /run/nsbx-crash/sock && exit 0; sleep 0.1; done; exit 1")
                  node.execute(
                      "runuser -u nsbx -- nsbx-run --socket /run/nsbx-crash/sock --principal agent-a -- "
                      "python3 -c 'import time; time.sleep(60)' >/tmp/nsbx-crash.out 2>&1 &"
                  )
                  node.succeed(
                      "for i in $(seq 1 50); do pgrep -x nsbx-stage2 && exit 0; sleep 0.2; done; "
                      "echo 'stage2 did not start'; cat /tmp/nsbx-crash.out; journalctl -u nsbx-crash.service --no-pager -n 40 -o cat; exit 1"
                  )
                  mapped = node.succeed("cat /proc/$(pgrep -x nsbx-stage2)/uid_map")
                  rows = [tuple(line.split()) for line in mapped.splitlines() if line.strip()]
                  if ("0", "2000000", "1") not in rows or ("1000", "2001000", "1") not in rows:
                      raise Exception(mapped)
                  pid = node.succeed("systemctl show -p MainPID --value nsbx-crash.service").strip()
                  if not pid.isdigit() or int(pid) <= 1:
                      raise Exception("main pid " + pid)
                  node.succeed("kill -KILL " + pid)
                  node.succeed("sleep 2")
                  node.fail("pgrep -x nsbx-supervisor")
                  node.fail("pgrep -x nsbx-stage2")
                  node.fail("pgrep -x nsbx-warden")
                  node.succeed("pgrep -x nsbx-idmap")

              k66.start()
              ver = k66.succeed("uname -r").strip()
              assert ver.startswith("6.6."), ver
              k66.succeed("nsbx-supervisor --check --strict")
              k66.succeed("nsbx-idmap --self-test")
              exercise(k66)
              k66.shutdown()

              k612.start()
              ver = k612.succeed("uname -r").strip()
              assert ver.startswith("6.12."), ver
              k612.succeed("nsbx-supervisor --check --strict")
              k612.succeed("nsbx-idmap --self-test")
              exercise(k612)
              k612.shutdown()

              latest.start()
              latest.succeed("nsbx-supervisor --check --strict")
              latest.succeed("nsbx-idmap --self-test")
              exercise(latest)
              latest.shutdown()

              missing.start()
              missing.fail("nsbx-supervisor --check --strict")
              missing.shutdown()
            '';
          };
        }
        // pkgs.lib.optionalAttrs (pkgs.stdenv.isLinux && pkgs.stdenv.isx86_64) {
          # The microVM backend (design §4). Needs three levels of nested KVM
          # (runner -> NixOS test VM -> Firecracker), so it requires the
          # `nested-kvm` system feature and fails, not skips, without it
          # (design §14.1, §5 CI).
          microvm = pkgs.testers.runNixOSTest {
            name = "nsbx-microvm";
            requiredFeatures = {
              kvm = true;
              "nixos-test" = true;
              "nested-kvm" = true;
            };
            nodes.microvm = {
              pkgs,
              ...
            }:
            {
              imports = [ ./nix/module.nix ];
              services.nsbx.enable = true;
              services.nsbx.package = nsbx;
              services.nsbx.microvm.enable = true;
              virtualisation.qemu.options = [ "-cpu host" ];
              environment.systemPackages = [
                nsbx
                vmRuntime
                pkgs.firecracker
              ];
              environment.etc."nsbx/profiles".source = ./policy/profiles;
              environment.etc."nsbx/seccomp".source = ./policy/seccomp;
              environment.etc."nsbx/principals.json".text = ''
                [{"id":"agent-a","profiles":["python-compute-vm"]}]
              '';
              environment.etc."nsbx/registration".source = "${vmRegistration}/registration";
            };
            testScript = ''
              microvm.start()
              microvm.succeed("test -c /dev/kvm")
              microvm.succeed("nix-store --load-db < /etc/nsbx/registration")
              microvm.succeed("mkdir -p /run/nsbx/vm && chmod 700 /run/nsbx/vm")
              vm_runtime = microvm.succeed("readlink -f ${vmRuntime}").strip()
              vm_etc = microvm.succeed("readlink -f ${vmRuntime}/etc").strip()
              microvm.succeed(
                  "systemd-run --unit=nsbx-vm -p Delegate=yes -p KillMode=control-group "
                  "-p User=nsbx -p Group=nsbx "
                  "-p RuntimeDirectory=nsbx-vm -p RuntimeDirectory=nsbx-vm/vm "
                  "-p RuntimeDirectoryMode=0700 --collect "
                  "-- env PATH=/run/current-system/sw/bin NSBX_DELEGATED=1 nsbx-supervisor "
                  "--socket /run/nsbx-vm/sock --idmap /run/nsbx-idmap.sock "
                  "--policy /etc/nsbx/profiles --seccomp /etc/nsbx/seccomp "
                  "--principals /etc/nsbx/principals.json "
                  "--etc " + vm_etc + " --runtime python-compute-vm=" + vm_runtime
                  + " --microvm --vm-dir /run/nsbx-vm/vm --vcpus-max 2"
              )
              microvm.succeed(
                  "for i in $(seq 1 100); do test -S /run/nsbx-vm/sock && exit 0; sleep 0.1; done; exit 1"
              )
              out = microvm.succeed(
                  "runuser -u nsbx -- nsbx-run --profile python-compute-vm "
                  "--socket /run/nsbx-vm/sock --principal agent-a -- "
                  "python3 -c 'print(1)'"
              )
              if out.strip() != "1":
                  raise Exception("microVM stdout was " + repr(out))
              microvm.succeed(
                  "nsbx-supervisor --check --microvm --vm-dir /run/nsbx/vm --vcpus-max 2"
              )
              # A second, long-running job proves wall/cancel teardown (test 37).
              microvm.execute(
                  "runuser -u nsbx -- nsbx-run --profile python-compute-vm "
                  "--socket /run/nsbx-vm/sock --principal agent-a -- "
                  "python3 -c 'import time; time.sleep(60)' >/tmp/nsbx-vm.out 2>&1 &"
              )
              microvm.succeed(
                  "for i in $(seq 1 100); do pgrep -x firecracker && exit 0; sleep 0.2; done; exit 1"
              )
              microvm.succeed("systemctl stop nsbx-vm.service")
              # After the supervisor is killed, the vm-dir and cgroup are gone.
              microvm.fail("pgrep -x nsbx-supervisor")
              microvm.fail("pgrep -x firecracker")
              microvm.fail("pgrep -x nsbx-warden")
              microvm.shutdown()
            '';
          };
        }
      );

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages =
            [
              pkgs.cargo
              pkgs.rustc
              pkgs.clippy
              pkgs.rustfmt
              pkgs.cargo-deny
              (pythonFor pkgs)
              pkgs.ruff
            ]
            ++ pkgs.lib.optionals pkgs.stdenv.isLinux [
              pkgs.strace
              pkgs.bpftrace
            ];
        };
      });
    };
}
