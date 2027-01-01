{
  description = "Authoritative Nix development and packaging boundary for narjar";

  nixConfig = {
    extra-substituters = [ "https://crane.cachix.org" ];
    extra-trusted-public-keys = [
      "crane.cachix.org-1:8Scfpmn9w+hGdXH/Q9tTLiYAE/2dnJYRJP7kl80GuRk="
    ];
  };

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    crane.url = "github:ipetkov/crane/v0.25.0";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
      rust-overlay,
      ...
    }:
    let
      lib = nixpkgs.lib;
      rustVersion = (builtins.fromTOML (builtins.readFile ./rust-toolchain.toml)).toolchain.channel;
      supportedSystems = [
        "aarch64-darwin"
        "x86_64-linux"
      ];
      packageVersion = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;
      staticTarget = "x86_64-unknown-linux-musl";
      staticSystem = "x86_64-linux";
      containerUser = "65532:65532";
      lockIdentity = builtins.hashFile "sha256" ./flake.lock;
      rustTargetFor = {
        aarch64-darwin = "aarch64-apple-darwin";
        x86_64-linux = "x86_64-unknown-linux-gnu";
      };
      repositorySrc = lib.cleanSourceWith {
        src = ./.;
        filter =
          path: type:
          lib.cleanSourceFilter path type
          && !(lib.hasPrefix (toString ./. + "/benchmarks/results") (toString path));
      };

      mkToolchain =
        pkgs: targets:
        pkgs.rust-bin.stable.${rustVersion}.default.override (
          {
            extensions = [
              "rust-src"
              "rust-analyzer-preview"
              "clippy-preview"
            ];
          }
          // lib.optionalAttrs (targets != [ ]) { inherit targets; }
        );

      mkCraneBuild =
        {
          pkgs,
          toolchain,
          cargoExtraArgs ? "--locked",
          extraArgs ? { },
        }:
        let
          craneLib = (crane.mkLib pkgs).overrideToolchain toolchain;
          src = lib.cleanSourceWith {
            src = repositorySrc;
            filter =
              path: type:
              craneLib.filterCargoSources path type
              || toString path == toString ./tests/fixtures/nix-2.31.5-http-v0.1.tsv
              || toString path == toString ./tests/fixtures/tls/localhost-cert.pem
              || toString path == toString ./tests/fixtures/tls/localhost-key.pem
              || toString path == toString ./docs/operations.md;
          };
          cargoVendorDir = craneLib.vendorCargoDeps { inherit src; };
          commonArgs = {
            inherit src cargoVendorDir cargoExtraArgs;
            pname = "narjar";
            version = packageVersion;
            strictDeps = true;
            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = [ pkgs.sqlite ];
          }
          // extraArgs;
          cargoArtifacts = craneLib.buildDepsOnly commonArgs;
          narjar = craneLib.buildPackage (
            commonArgs
            // {
              inherit cargoArtifacts;
              doCheck = false;
              meta.mainProgram = "narjar";
            }
          );
        in
        {
          inherit
            craneLib
            src
            cargoVendorDir
            commonArgs
            cargoArtifacts
            narjar
            ;
        };

      mkSystem =
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ (import rust-overlay) ];
          };
          toolchain = mkToolchain pkgs [ ];
          build = mkCraneBuild { inherit pkgs toolchain; };
          fuzzToolchain = pkgs.rust-bin.nightly.latest.default;
          fuzzCraneLib = (crane.mkLib pkgs).overrideToolchain fuzzToolchain;
          fuzzVendorDir = fuzzCraneLib.vendorCargoDeps {
            src = repositorySrc;
            cargoLock = ./fuzz/Cargo.lock;
          };
          provenance = pkgs.writeShellScriptBin "narjar-provenance" ''
            echo "flake_lock_identity=${lockIdentity}"
            echo "nix_version=$(${pkgs.nix}/bin/nix --version)"
            echo "rust_version=$(${toolchain}/bin/rustc --version)"
            echo "host_system=${system}"
            echo "target_triple=${rustTargetFor.${system}}"
            echo "package=${build.narjar}"
            echo "closure=$(${pkgs.nix}/bin/nix path-info -S ${build.narjar})"
          '';
          advisoryCheck = pkgs.writeShellApplication {
            name = "narjar-advisory-check";
            runtimeInputs = [ pkgs.bash pkgs.cargo pkgs.cargo-audit ];
            text = ''
              cd ${repositorySrc}
              bash ci/test-cargo-advisory-output.sh
              bash ci/check-cargo-advisories.sh
            '';
          };
          nixE2E = pkgs.writeShellApplication {
            name = "narjar-nix-e2e";
            runtimeInputs = [
              build.narjar
              pkgs.coreutils
              pkgs.curl
              pkgs.findutils
              pkgs.gnugrep
              pkgs.nix
            ];
            text = builtins.readFile ./tests/nix-e2e.sh;
          };
          nativeHttpTests = pkgs.writeShellApplication {
            name = "narjar-native-http-tests";
            runtimeInputs = [ toolchain pkgs.cargo-nextest pkgs.pkg-config pkgs.stdenv.cc ];
            text = ''
              export NARJAR_NATIVE_TEST_FILE=${pkgs.writeText "narjar-native-http-fixture" "native source fixture\n"}
              export PKG_CONFIG_PATH=${lib.getDev pkgs.sqlite}/lib/pkgconfig
              ${lib.optionalString pkgs.stdenv.isDarwin ''
                export CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER=${lib.getExe pkgs.stdenv.cc}
                export RUSTFLAGS="''${RUSTFLAGS:-} -L native=${lib.getLib pkgs.libiconv}/lib"
              ''}
              exec ${pkgs.bash}/bin/bash ci/check-rust.sh native-http
            '';
          };
          edgeE2E = pkgs.writeShellApplication {
            name = "narjar-edge-e2e";
            runtimeInputs = [
              build.narjar
              pkgs.bash
              pkgs.coreutils
              pkgs.curl
              pkgs.findutils
              pkgs.gnugrep
              pkgs.gnused
              pkgs.jq
              pkgs.nix
              pkgs.sqlite
            ] ++ lib.optionals pkgs.stdenv.isLinux [ pkgs.util-linux ];
            text = ''
              export NARJAR_E2E_BASH=${pkgs.bash}/bin/bash
              ${builtins.readFile ./tests/fail-open-edge-e2e.sh}
            '';
          };
          ociE2E = pkgs.writeShellApplication {
            name = "narjar-oci-e2e";
            runtimeInputs = [
              pkgs.coreutils
              pkgs.curl
              pkgs.gawk
              pkgs.jq
              pkgs.nix
              pkgs.skopeo
              pkgs.podman
            ];
            text = ''
              export NARJAR_OCI_ARCHIVE=${ociImage}
              export NARJAR_OCI_PODMAN_LIBRARY=${./tests/oci-e2e-podman.sh}
              ${builtins.readFile ./tests/oci-e2e.sh}
            '';
          };
          continuationBenchmark = pkgs.writeShellApplication {
            name = "narjar-continuation-benchmark";
            runtimeInputs = [
              build.narjar
              pkgs.bashInteractive
              pkgs.coreutils
              pkgs.findutils
              pkgs.curl
              pkgs.gawk
              pkgs.git
              pkgs.gnugrep
              pkgs.gnused
              pkgs.inetutils
              pkgs.jq
              pkgs.nix
              pkgs.vmtouch
            ] ++ lib.optionals pkgs.stdenv.isLinux [ pkgs.glibc.bin pkgs.util-linux ];
            text = ''
              export NARJAR_BIN="''${NARJAR_BIN:-${lib.getExe build.narjar}}"
              export NARJAR_SOURCE_ROOT=${repositorySrc}
              export NARJAR_BINCACHE_EXPR="''${NARJAR_BINCACHE_EXPR:-${repositorySrc}/benchmarks/bincache.nix}"
              export NARJAR_BENCHMARK_LAUNCH_COMMAND="nix run .#continuation-benchmark --"
              exec ${lib.getExe pkgs.bash} ${repositorySrc}/scripts/continuation-benchmark "$@"
            '';
          };
        in
        build
        // {
          inherit
            pkgs
            toolchain
            fuzzToolchain
            fuzzVendorDir
            provenance
            advisoryCheck
            nixE2E
            nativeHttpTests
            edgeE2E
            continuationBenchmark
            ociE2E
            ;
        };

      systems = lib.genAttrs supportedSystems mkSystem;
      staticPkgs = systems.${staticSystem}.pkgs;
      skopeoForBuild = staticPkgs.writeShellScriptBin "skopeo" ''
        exec ${lib.getExe staticPkgs.skopeo} --tmpdir "$NIX_BUILD_TOP" "$@"
      '';
      static = mkCraneBuild {
        pkgs = staticPkgs;
        toolchain = mkToolchain staticPkgs [ staticTarget ];
        cargoExtraArgs = "--locked --target ${staticTarget}";
        extraArgs = {
          CARGO_BUILD_TARGET = staticTarget;
          # Native build scripts must use musl headers and libraries for target objects.
          CC_x86_64_unknown_linux_musl = "${staticPkgs.pkgsStatic.stdenv.cc}/bin/x86_64-unknown-linux-musl-cc";
          CXX_x86_64_unknown_linux_musl = "${staticPkgs.pkgsStatic.stdenv.cc}/bin/x86_64-unknown-linux-musl-c++";
          AR_x86_64_unknown_linux_musl = "${staticPkgs.pkgsStatic.stdenv.cc}/bin/x86_64-unknown-linux-musl-ar";
          CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "${staticPkgs.pkgsStatic.stdenv.cc}/bin/x86_64-unknown-linux-musl-cc";
          nativeBuildInputs = [
            staticPkgs.pkgsStatic.stdenv.cc
            staticPkgs.pkgsStatic.pkg-config
          ];
          buildInputs = [ staticPkgs.pkgsStatic.sqlite ];
        };
      };
      containerImage = staticPkgs.dockerTools.buildLayeredImage {
        name = "narjar";
        tag = "latest";
        contents = [ static.narjar ];
        extraCommands = ''
          mkdir -p var/lib/narjar
          chmod 0700 var/lib/narjar
        '';
        fakeRootCommands = ''
          chown ${containerUser} var/lib/narjar
        '';
        config = {
          Entrypoint = [ "${static.narjar}/bin/narjar" ];
          Cmd = [
            "serve"
            "--data-dir"
            "/var/lib/narjar"
            "--listen"
            "0.0.0.0:5000"
          ];
          User = containerUser;
          WorkingDir = "/var/lib/narjar";
          ExposedPorts."5000/tcp" = { };
          Volumes."/var/lib/narjar" = { };
        };
      };
      ociImage =
        staticPkgs.runCommand "narjar-oci.tar"
          {
            nativeBuildInputs = [ skopeoForBuild ];
          }
          ''
            skopeo --insecure-policy copy \
              docker-archive:${containerImage} \
              oci-archive:$out:narjar
          '';
    in
    {
      nixosModules.default = import ./nix/module.nix { inherit self; };

      packages =
        lib.mapAttrs (_system: env: {
          narjar = env.narjar;
          default = env.narjar;
          cargo-artifacts = env.cargoArtifacts;
          nix-e2e = env.nixE2E;
          edge-e2e = env.edgeE2E;
          continuation-benchmark = env.continuationBenchmark;
        }) systems
        // {
          ${staticSystem} = {
            narjar = systems.${staticSystem}.narjar;
            default = systems.${staticSystem}.narjar;
            cargo-artifacts = systems.${staticSystem}.cargoArtifacts;
            narjar-static = static.narjar;
            narjar-oci = ociImage;
            static-cargo-artifacts = static.cargoArtifacts;
            nix-e2e = systems.${staticSystem}.nixE2E;
            edge-e2e = systems.${staticSystem}.edgeE2E;
            continuation-benchmark = systems.${staticSystem}.continuationBenchmark;
          };
        };

      apps = lib.mapAttrs (_system: env: {
        default = {
          type = "app";
          program = lib.getExe' env.narjar "narjar";
          meta.description = "Run narjar";
        };
        provenance = {
          type = "app";
          program = lib.getExe env.provenance;
          meta.description = "Report the locked Narjar build identity";
        };
        advisory-check = {
          type = "app";
          program = lib.getExe env.advisoryCheck;
          meta.description = "Audit locked dependencies against current RustSec advisories";
        };
        nix-e2e = {
          type = "app";
          program = lib.getExe env.nixE2E;
          meta.description = "Run the real-Nix end-to-end verification";
        };
        native-http-tests = {
          type = "app";
          program = lib.getExe env.nativeHttpTests;
          meta.description = "Run native HTTP tests outside the build user namespace";
        };
        edge-e2e = {
          type = "app";
          program = lib.getExe env.edgeE2E;
          meta.description = "Test local caching and upstream outages using private Nix stores";
        };
        oci-e2e = {
          type = "app";
          program = lib.getExe env.ociE2E;
          meta.description = "Run the OCI image persistent-volume verification";
        };
        continuation-benchmark = {
          type = "app";
          program = lib.getExe env.continuationBenchmark;
          meta.description = "Run the pinned Narjar/bincache operational benchmark";
        };
      }) systems;

      checks = lib.mapAttrs (
        system: env:
        let
          runRustCheck = command:
            env.craneLib.mkCargoDerivation (
              (builtins.removeAttrs env.commonArgs [ "cargoExtraArgs" ])
              // {
                inherit (env) cargoArtifacts;
                pnameSuffix = "-rust-${command}";
                doCheck = false;
                doInstallCargoArtifacts = false;
                nativeBuildInputs = env.commonArgs.nativeBuildInputs ++ [ env.pkgs.cargo-nextest ];
                buildPhaseCargoCommand = ''
                  export CARGO_PROFILE
                  ${env.pkgs.bash}/bin/bash ${repositorySrc}/ci/check-rust.sh ${command}
                '';
                installPhaseCommand = "touch $out";
              }
            );
          format = runRustCheck "fmt";
          clippy = runRustCheck "clippy";
          tests = runRustCheck "test";
          docs = runRustCheck "doc";
          rust-check-contract = env.pkgs.runCommand "narjar-rust-check-contract"
            { nativeBuildInputs = [ env.pkgs.bash env.pkgs.gnugrep ]; }
            ''
              ${env.pkgs.bash}/bin/bash ${repositorySrc}/ci/check-rust-contract.sh
              touch $out
            '';
          release-workflow = env.pkgs.runCommand "narjar-release-workflow"
            {
              nativeBuildInputs = [
                env.pkgs.actionlint
                env.pkgs.bash
                env.pkgs.coreutils
                env.pkgs.jq
                env.pkgs.shellcheck
              ];
            }
            ''
              cp -R ${repositorySrc}/ci ${repositorySrc}/.github .
              chmod -R u+w ci .github
              actionlint .github/workflows/flake.yml .github/workflows/release.yml .github/workflows/cargo-install.yml
              shellcheck ci/check-release-candidate.sh ci/check-published-crate.sh \
                ci/publish-github-release.sh ci/test-release-candidate.sh ci/test-release-publication.sh \
                ci/check-cargo-install-without-nix.sh
              bash ci/test-release-candidate.sh
              bash ci/test-release-publication.sh
              touch $out
            '';
          source-filter = env.pkgs.runCommand "narjar-source-filter" { } ''
            test -f ${repositorySrc}/Cargo.toml
            test -f ${repositorySrc}/Cargo.lock
            test -f ${repositorySrc}/src/main.rs
            test -f ${repositorySrc}/flake.nix
            test -f ${repositorySrc}/flake.lock
            test -f ${repositorySrc}/AGENTS.md
            test -f ${repositorySrc}/devenv.nix
            test -f ${repositorySrc}/devenv.yaml
            test -f ${repositorySrc}/devenv.lock
            test -f ${repositorySrc}/rust-toolchain.toml
            test -f ${repositorySrc}/README.md
            test -f ${env.src}/tests/fixtures/nix-2.31.5-http-v0.1.tsv
            test -f ${env.src}/docs/operations.md
            test ! -e ${repositorySrc}/target
            test ! -e ${repositorySrc}/.direnv
            test ! -e ${repositorySrc}/benchmarks/results
            touch $out
          '';
          lock-consistency = env.pkgs.runCommand "narjar-lock-consistency" { } ''
            test -s ${env.src}/Cargo.lock
            test -s ${repositorySrc}/flake.lock
            test -s ${repositorySrc}/devenv.lock
            touch $out
          '';
          cargo-source-filter = env.pkgs.runCommand "narjar-cargo-source-filter" { } ''
            test -f ${env.src}/Cargo.toml
            test -f ${env.src}/Cargo.lock
            test -f ${env.src}/src/main.rs
            test -f ${env.src}/tests/fixtures/nix-2.31.5-http-v0.1.tsv
            test -f ${env.src}/tests/fixtures/tls/localhost-cert.pem
            test -f ${env.src}/tests/fixtures/tls/localhost-key.pem
            test ! -e ${env.src}/benchmarks/results
            touch $out
          '';
          cratePackageCheck = env.pkgs.runCommand "narjar-crate-package-check"
            {
              nativeBuildInputs = [
                env.toolchain
                env.pkgs.cargo-nextest
                env.pkgs.coreutils
                env.pkgs.gnugrep
                env.pkgs.jq
                env.pkgs.pkg-config
              ];
              buildInputs = [ env.pkgs.nix env.pkgs.sqlite ];
            }
            ''
              export HOME="$TMPDIR/home"
              export CARGO_HOME="$TMPDIR/cargo-home"
              mkdir -p "$HOME" "$CARGO_HOME"
              cat ${env.cargoVendorDir}/config.toml > "$CARGO_HOME/config.toml"
              cat >> "$CARGO_HOME/config.toml" <<EOF
              [net]
              offline = true
              EOF
              cp -R ${repositorySrc} source
              chmod -R u+w source
              cd source
              bash ci/check-cargo-package.sh
              touch "$out"
            '';
          fuzzTargetCheck = env.pkgs.runCommand "narjar-fuzz-target-check"
            {
              nativeBuildInputs = [ env.fuzzToolchain env.pkgs.pkg-config env.pkgs.cargo-nextest ];
              buildInputs = [ env.pkgs.sqlite ];
            }
            ''
              export HOME="$TMPDIR/home"
              export CARGO_HOME="$TMPDIR/cargo-home"
              mkdir -p "$HOME" "$CARGO_HOME"
              cat ${env.fuzzVendorDir}/config.toml > "$CARGO_HOME/config.toml"
              cat >> "$CARGO_HOME/config.toml" <<EOF
              [net]
              offline = true
              EOF
              cp -R ${repositorySrc} source
              chmod -R u+w source
              cd source
              export RUSTC="${env.fuzzToolchain}/bin/rustc"
              export CARGO_TARGET_DIR="$PWD/target/fuzz"
              cargo check --locked --manifest-path fuzz/Cargo.toml --bins
              cargo nextest run --locked --manifest-path fuzz/Cargo.toml --test auth_request
              touch "$out"
            '';
          semantic-descriptor = env.pkgs.runCommand "narjar-semantic-descriptor" { } ''
            ${env.pkgs.bash}/bin/bash ${repositorySrc}/tests/semantic-descriptor.sh
            touch $out
          '';
          virtual-nar-segments = env.pkgs.runCommand "narjar-virtual-nar-segments" { } ''
            ${env.pkgs.bash}/bin/bash ${repositorySrc}/tests/virtual-nar-segments.sh
            touch $out
          '';
          oci-e2e-isolation = env.pkgs.runCommand "narjar-oci-e2e-isolation"
            {
              nativeBuildInputs = [ env.pkgs.bash env.pkgs.coreutils env.pkgs.gnugrep ];
            }
            ''
            ${env.pkgs.bash}/bin/bash ${repositorySrc}/tests/oci-e2e-isolation.sh
            touch $out
          '';
          continuationBenchmarkLauncher = env.pkgs.runCommand "narjar-continuation-benchmark-launcher"
            {
              nativeBuildInputs = [ env.pkgs.bash env.pkgs.coreutils env.pkgs.gnugrep ];
            }
            ''
              ${env.pkgs.bash}/bin/bash ${repositorySrc}/tests/continuation-benchmark-packaged.sh \
                ${env.continuationBenchmark}/bin/narjar-continuation-benchmark \
                ${repositorySrc}
              touch $out
            '';
          publication-lock-benchmark = env.pkgs.runCommand "narjar-publication-lock-benchmark" { } ''
            ${env.pkgs.bash}/bin/bash ${repositorySrc}/tests/publication-lock-benchmark.sh
            touch $out
          '';
          runtime-smoke = env.pkgs.runCommand "narjar-runtime-smoke" { } ''
            mkdir data
            ${env.narjar}/bin/narjar init --data-dir "$PWD/data"
            ${env.narjar}/bin/narjar serve \
              --data-dir "$PWD/data" \
              --listen 127.0.0.1:0 \
              --workers 1 > "$out" &
            pid=$!
            trap 'kill "$pid" 2>/dev/null || true' EXIT
            for attempt in $(seq 1 100); do
              grep -q '^listening http://127.0.0.1:' "$out" && break
              kill -0 "$pid"
              sleep 0.05
            done
            grep -q '^listening http://127.0.0.1:' "$out"
            kill -TERM "$pid"
            wait "$pid"
            trap - EXIT
          '';
          runtime-closure =
            let
              closure = env.pkgs.closureInfo { rootPaths = [ env.narjar ]; };
            in
            env.pkgs.runCommand "narjar-runtime-closure" { } ''
              test -s ${closure}/store-paths
              forbidden_reference_status=0
              grep -Eq '(rustc|cargo-|rust-analyzer|clippy|nix-[0-9])' ${closure}/store-paths || forbidden_reference_status=$?
              test "$forbidden_reference_status" -eq 1
              touch $out
            '';
          module-evaluation = env.pkgs.writeText "narjar-module-evaluation" (
            import ./nix/module-eval-test.nix {
              pkgs = import nixpkgs {system = "x86_64-linux";};
            }
          );
        in
        {
          inherit
            format
            clippy
            tests
            docs
            rust-check-contract
            release-workflow
            source-filter
            lock-consistency
            cargo-source-filter
            cratePackageCheck
            fuzzTargetCheck
            semantic-descriptor
            virtual-nar-segments
            oci-e2e-isolation
            publication-lock-benchmark
            runtime-smoke
            runtime-closure
            module-evaluation
            ;
          cargo-artifacts = env.cargoArtifacts;
          compile = env.narjar;
          package = env.narjar;
        }
        // lib.optionalAttrs env.pkgs.stdenv.isLinux {
          module-startup = import ./nix/module-startup-test.nix {
            pkgs = env.pkgs;
            package = env.narjar;
          };
        }
        // lib.optionalAttrs (system == staticSystem) {
          continuation-benchmark-launcher = continuationBenchmarkLauncher;
        }
        // lib.optionalAttrs (system == staticSystem) {
          static-cargo-artifacts = static.cargoArtifacts;
          static-package = static.narjar;
          oci-archive =
            env.pkgs.runCommand "narjar-oci-archive"
              {
                nativeBuildInputs = [
                  env.pkgs.jq
                  skopeoForBuild
                ];
              }
              ''
                skopeo --insecure-policy inspect oci-archive:${ociImage} > image.json
                skopeo --insecure-policy inspect --config oci-archive:${ociImage} > config.json
                jq -e '.Architecture == "amd64" and .Os == "linux"' image.json
                jq -e '.config.User == "${containerUser}"' config.json
                touch $out
              '';
          static-elf =
            env.pkgs.runCommand "narjar-static-elf"
              {
                nativeBuildInputs = [
                  env.pkgs.binutils
                  env.pkgs.file
                ];
              }
              ''
                file ${static.narjar}/bin/narjar > $out
                ! readelf -l ${static.narjar}/bin/narjar | grep -q INTERP
                ! readelf -d ${static.narjar}/bin/narjar | grep -q NEEDED
              '';
        }
      ) systems;
    };
}
