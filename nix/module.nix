{self}: {
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.narjar;
  isHttpUrl = value: builtins.match "https?://[^/?#@]+([/?#].*)?" value != null;
  isStoreMeshName = name: builtins.match "[0-9A-Za-z._-]+" name != null;
  storeMeshNamesAreValid = peers: builtins.all isStoreMeshName (builtins.attrNames peers);
  storeMeshTargetsAreNonEmpty = peers: builtins.all (target: target != "") (builtins.attrValues peers);
  edgeTrustedPublicKeys = cfg.edge.trustedPublicKeys ++ lib.concatMap (upstream: upstream.trustedPublicKeys) cfg.edge.upstreams;
  executable = lib.getExe' cfg.package "narjar";
  stateDirectory = lib.removePrefix "/var/lib/" cfg.dataDir;
  canonicalDataDir =
    lib.match "^/var/lib/[^/]+$" cfg.dataDir
    != null
    && !builtins.elem stateDirectory ["." ".."];
  isCanonicalAbsoluteDirectory = path:
    lib.hasPrefix "/" path
    && path != "/"
    && builtins.all (component: component != "" && component != "." && component != "..")
    (lib.drop 1 (lib.splitString "/" path));
  isStrictChildPath = parent: path:
    path != parent && lib.hasPrefix "${lib.removeSuffix "/" parent}/" path;
  isWithinPath = parent: path: path == parent || isStrictChildPath parent path;
  pathsOverlap = first: second:
    first == second || isStrictChildPath first second || isStrictChildPath second first;
  nativeRootsParent = "${cfg.nativeStore.stateDir}/gcroots/auto";
  nativeRootsBase = "${nativeRootsParent}/narjar";
  nativeRootsPathIsSafe =
    isCanonicalAbsoluteDirectory cfg.nativeStore.storeDir
    && isCanonicalAbsoluteDirectory cfg.nativeStore.stateDir
    && isCanonicalAbsoluteDirectory cfg.nativeStore.rootsDir
    && cfg.nativeStore.rootsDir == nativeRootsBase
    && !pathsOverlap cfg.nativeStore.storeDir cfg.nativeStore.rootsDir
    && !pathsOverlap cfg.dataDir cfg.nativeStore.rootsDir;
  runtimeDataDir =
    if cfg.dynamicUser
    then "/var/lib/private/${stateDirectory}"
    else cfg.dataDir;
  zfsSampleDirectory = "/run/narjar-zfs-stats";
  zfsSampleFile = "${zfsSampleDirectory}/sample.json";
  nativeGcLock = "${cfg.nativeStore.stateDir}/gc.lock";
  trustedPublicKeysFile =
    if cfg.auth.trustedPublicKeys != null
    then cfg.auth.trustedPublicKeys
    else if cfg.edge.enable && edgeTrustedPublicKeys != []
    then pkgs.writeText "narjar-edge-trusted-keys" (lib.concatStringsSep "\n" edgeTrustedPublicKeys + "\n")
    else null;
  filesystemSampleFile =
    if cfg.statsFilesystemSample != null
    then cfg.statsFilesystemSample
    else if cfg.statsZfsDataset != null
    then zfsSampleFile
    else null;
  fixedDirectories =
    [
      "${runtimeDataDir}/nar"
      "${runtimeDataDir}/nar/.tmp"
      "${runtimeDataDir}/.tmp"
      "${runtimeDataDir}/.narjar-transactions"
      "${runtimeDataDir}/realisations"
      "${runtimeDataDir}/realisations/.tmp"
      "${runtimeDataDir}/auth"
      "${runtimeDataDir}/.narjar-validation"
      "${runtimeDataDir}/.narjar-ingress"
      "${runtimeDataDir}/.narjar-egress"
    ]
    ++ lib.optionals (cfg.storageBackend == "chunked") [
      "${runtimeDataDir}/.narjar-chunks"
      "${runtimeDataDir}/.narjar-manifests"
    ];
  fixedFiles = [
    "${runtimeDataDir}/lock"
    "${runtimeDataDir}/.narjar-layout"
    "${runtimeDataDir}/nix-cache-info"
    "${runtimeDataDir}/trusted-public-keys"
    "${runtimeDataDir}/auth/write.tokens"
  ];
  optionalFixedFiles = [
    "${runtimeDataDir}/.narjar-clean"
    "${runtimeDataDir}/.narjar-recovery"
    "${runtimeDataDir}/auth/read.tokens"
  ];
  credentials = lib.filter (credential: credential.source != null) [
    {
      name = "read.tokens";
      source = cfg.auth.readTokens;
      target = "auth/read.tokens";
      mode = "0600";
    }
    {
      name = "write.tokens";
      source = cfg.auth.writeTokens;
      target = "auth/write.tokens";
      mode = "0600";
    }
    {
      name = "trusted-public-keys";
      source = trustedPublicKeysFile;
      target = "trusted-public-keys";
      mode = "0600";
    }
  ];
  credentialOwner = lib.optionalString (!cfg.dynamicUser) ''
    ${pkgs.coreutils}/bin/chown --no-dereference narjar:narjar -- "$credential_tmp"
  '';
  installCredentials = lib.optionalString (credentials != []) ''
    credential_tmp=
    cleanup_credential_tmp() {
      if [ -n "$credential_tmp" ]; then
        ${pkgs.coreutils}/bin/rm -f -- "$credential_tmp"
      fi
    }
    trap cleanup_credential_tmp EXIT
    install_credential() {
      local source="$1" target="$2" mode="$3" directory
      directory=''${target%/*}
      credential_tmp=$(${pkgs.coreutils}/bin/mktemp "$directory/.narjar-credential.XXXXXX")
      ${pkgs.coreutils}/bin/install -m "$mode" -- "$source" "$credential_tmp"
      ${credentialOwner}
      ${pkgs.coreutils}/bin/sync -d "$credential_tmp"
      ${pkgs.coreutils}/bin/mv -fT -- "$credential_tmp" "$target"
      credential_tmp=
      ${pkgs.coreutils}/bin/sync "$directory"
    }
    ${lib.concatMapStringsSep "\n" (credential: ''
        install_credential \
          "$NARJAR_CREDENTIALS_DIRECTORY/${credential.name}" \
          ${lib.escapeShellArg "${runtimeDataDir}/${credential.target}"} \
          ${lib.escapeShellArg credential.mode}
      '')
      credentials}
  '';
  failIfFixedPathHasWrongType = path: testOperator: expectedType: ''
    if [ -L ${lib.escapeShellArg path} ] || [ ! -${testOperator} ${lib.escapeShellArg path} ]; then
      ${pkgs.coreutils}/bin/printf '%s\n' ${lib.escapeShellArg "narjar: expected a real ${expectedType} at ${path}"} >&2
      exit 1
    fi
  '';
  # Lock every path component before a privileged chmod/chown can follow it.
  secureRuntimeDataDirectory = ''
    if [ -L ${lib.escapeShellArg runtimeDataDir} ] || { [ -e ${lib.escapeShellArg runtimeDataDir} ] && [ ! -d ${lib.escapeShellArg runtimeDataDir} ]; }; then
      ${pkgs.coreutils}/bin/printf '%s\n' ${lib.escapeShellArg "narjar: expected a real directory at ${runtimeDataDir}"} >&2
      exit 1
    fi
    ${pkgs.coreutils}/bin/mkdir -p -m 0700 -- ${lib.escapeShellArg runtimeDataDir}
    ${pkgs.coreutils}/bin/chown --no-dereference root:root -- ${lib.escapeShellArg runtimeDataDir}
    ${pkgs.coreutils}/bin/chmod --no-dereference 0700 -- ${lib.escapeShellArg runtimeDataDir}
  '';
  lockFixedDirectories =
    lib.concatMapStringsSep "\n" (path: ''
      ${failIfFixedPathHasWrongType path "d" "directory"}
      ${pkgs.coreutils}/bin/chmod --no-dereference 0700 -- ${lib.escapeShellArg path}
      ${pkgs.coreutils}/bin/chown --no-dereference root:root -- ${lib.escapeShellArg path}
    '')
    fixedDirectories;
  validateFixedDirectories = lib.concatMapStringsSep "\n" (path: failIfFixedPathHasWrongType path "d" "directory") fixedDirectories;
  managedCredentialPaths = map (credential: "${runtimeDataDir}/${credential.target}") credentials;
  unmanagedFixedFiles = lib.filter (path: !(builtins.elem path managedCredentialPaths)) fixedFiles;
  validateUnmanagedFixedFiles = lib.concatMapStringsSep "\n" (path: failIfFixedPathHasWrongType path "f" "regular file") unmanagedFixedFiles;
  validateManagedCredentialTargets =
    lib.concatMapStringsSep "\n" (path: ''
      if [ -L ${lib.escapeShellArg path} ] || { [ -e ${lib.escapeShellArg path} ] && [ ! -f ${lib.escapeShellArg path} ]; }; then
        ${pkgs.coreutils}/bin/printf '%s\n' ${lib.escapeShellArg "narjar: expected a regular managed credential file at ${path}"} >&2
        exit 1
      fi
    '')
    managedCredentialPaths;
  validateOptionalFixedFiles =
    lib.concatMapStringsSep "\n" (path: ''
      if [ -L ${lib.escapeShellArg path} ] || { [ -e ${lib.escapeShellArg path} ] && [ ! -f ${lib.escapeShellArg path} ]; }; then
        ${pkgs.coreutils}/bin/printf '%s\n' ${lib.escapeShellArg "narjar: expected an optional regular file at ${path}"} >&2
        exit 1
      fi
    '')
    optionalFixedFiles;
  validateFilesBeforeCredentialInstall = "${validateUnmanagedFixedFiles}\n${validateManagedCredentialTargets}\n${validateOptionalFixedFiles}";
  validateFilesAfterCredentialInstall = "${lib.concatMapStringsSep "\n" (path: failIfFixedPathHasWrongType path "f" "regular file") fixedFiles}\n${validateOptionalFixedFiles}";
  validateFixedPaths = "${validateFixedDirectories}\n${validateFilesBeforeCredentialInstall}";
  chownFixedFiles =
    lib.concatMapStringsSep "\n" (path: ''
      ${pkgs.coreutils}/bin/chown --no-dereference narjar:narjar -- ${lib.escapeShellArg path}
    '')
    fixedFiles;
  restoreFixedDirectories = lib.concatMapStringsSep "\n" (path: ''
    ${pkgs.coreutils}/bin/chown --no-dereference narjar:narjar -- ${lib.escapeShellArg path}
  '') (lib.reverseList fixedDirectories);
  chownOptionalFixedPaths =
    lib.concatMapStringsSep "\n" (path: ''
      if [ -e ${lib.escapeShellArg path} ]; then
        ${pkgs.coreutils}/bin/chown --no-dereference narjar:narjar -- ${lib.escapeShellArg path}
      fi
    '')
    optionalFixedFiles;
  setFixedFileModes =
    lib.concatMapStringsSep "\n" (path: ''
      ${pkgs.coreutils}/bin/chmod --no-dereference 0600 -- ${lib.escapeShellArg path}
    '')
    fixedFiles;
  setOptionalFixedFileModes =
    lib.concatMapStringsSep "\n" (path: ''
      if [ -e ${lib.escapeShellArg path} ]; then
        ${pkgs.coreutils}/bin/chmod --no-dereference 0600 -- ${lib.escapeShellArg path}
      fi
    '')
    optionalFixedFiles;
  initializeIfNeeded = ''
    test ! -L ${lib.escapeShellArg runtimeDataDir}
    if [ ! -e ${lib.escapeShellArg "${runtimeDataDir}/nix-cache-info"} ]; then
      ${executable} ${initArgs}
    fi
  '';
  prepareCredentials = ''
    ${lib.optionalString (cfg.auth.readTokens == null) ''
      if [ -e ${lib.escapeShellArg "${runtimeDataDir}/auth/read.tokens"} ]; then
        ${pkgs.coreutils}/bin/rm -f -- ${lib.escapeShellArg "${runtimeDataDir}/auth/read.tokens"}
        ${pkgs.coreutils}/bin/sync ${lib.escapeShellArg "${runtimeDataDir}/auth"}
      fi
    ''}
    ${installCredentials}
  '';
  preStartScript = "set -eu\n${initializeIfNeeded}\n${validateFixedPaths}\n${prepareCredentials}\n${validateFilesAfterCredentialInstall}";
  privilegedPreStartScript = ''
    set -eu
    ${secureRuntimeDataDirectory}
    ${initializeIfNeeded}
    ${lockFixedDirectories}
    ${validateFilesBeforeCredentialInstall}
    ${prepareCredentials}
    ${validateFilesAfterCredentialInstall}
    ${chownFixedFiles}
    ${chownOptionalFixedPaths}
    ${setFixedFileModes}
    ${setOptionalFixedFileModes}
    ${restoreFixedDirectories}
    ${pkgs.coreutils}/bin/chown --no-dereference narjar:narjar -- ${lib.escapeShellArg runtimeDataDir}
    ${lib.optionalString cfg.nativeStore.enable ''
      gc_lock=${lib.escapeShellArg nativeGcLock}
      roots_dir=${lib.escapeShellArg cfg.nativeStore.rootsDir}
      roots_parent=${lib.escapeShellArg nativeRootsParent}
      resolved_roots=$(${pkgs.coreutils}/bin/realpath -m -- "$roots_dir")
      resolved_parent=$(${pkgs.coreutils}/bin/realpath -e -- "$roots_parent")
      if [ "$resolved_roots" != "$roots_dir" ] || [ "$resolved_parent" != "$roots_parent" ]; then
        ${pkgs.coreutils}/bin/printf '%s\n' "narjar: native-store roots path must not traverse symlinks" >&2
        exit 1
      fi
      ancestor=$roots_parent
      while :; do
        ancestor_metadata=$(${pkgs.coreutils}/bin/stat -c '%u:%a' -- "$ancestor")
        ancestor_owner=''${ancestor_metadata%%:*}
        ancestor_mode=''${ancestor_metadata#*:}
        if [ "$ancestor_owner" != 0 ] || (( (8#$ancestor_mode & 0022) != 0 )); then
          ${pkgs.coreutils}/bin/printf '%s\n' "narjar: native-store roots ancestors must be root-owned and not group/world writable" >&2
          exit 1
        fi
        [ "$ancestor" = / ] && break
        ancestor=''${ancestor%/*}
        [ -n "$ancestor" ] || ancestor=/
      done
      if [ -L "$roots_dir" ] || { [ -e "$roots_dir" ] && [ ! -d "$roots_dir" ]; }; then
        ${pkgs.coreutils}/bin/printf '%s\n' "narjar: expected a real directory at $roots_dir" >&2
        exit 1
      fi
      if [ -L "$gc_lock" ] || { [ -e "$gc_lock" ] && [ ! -f "$gc_lock" ]; }; then
        ${pkgs.coreutils}/bin/printf '%s\n' "narjar: expected a regular Nix GC lock at $gc_lock" >&2
        exit 1
      fi
      if [ -e "$roots_dir" ]; then
        roots_metadata=$(${pkgs.coreutils}/bin/stat -c '%F:%U:%G:%a' -- "$roots_dir")
        if [ "$roots_metadata" != 'directory:narjar:narjar:700' ]; then
          ${pkgs.coreutils}/bin/printf '%s\n' "narjar: existing native-store roots directory must already be owned by narjar with mode 0700" >&2
          exit 1
        fi
      else
        ${pkgs.coreutils}/bin/mkdir -m 0700 -- "$roots_dir"
        ${pkgs.coreutils}/bin/chown narjar:narjar -- "$roots_dir"
      fi
      ${pkgs.coreutils}/bin/touch -- "$gc_lock"
      ${pkgs.coreutils}/bin/chown --no-dereference root:narjar-nix-gc -- "$gc_lock"
      ${pkgs.coreutils}/bin/chmod --no-dereference 0640 -- "$gc_lock"
    ''}
  '';
  privilegedPreStart = pkgs.writeShellScript "narjar-pre-start" privilegedPreStartScript;
  initArgs = lib.escapeShellArgs (
    [
      "init"
      "--data-dir"
      runtimeDataDir
      "--priority"
      (toString cfg.cachePriority)
      "--storage-backend"
      cfg.storageBackend
    ]
    ++ lib.optionals cfg.privateRead ["--private-read"]
  );
  serveArgs = lib.escapeShellArgs (
    [
      "serve"
      "--data-dir"
      runtimeDataDir
      "--listen"
      cfg.listen
      "--workers"
      (toString cfg.workers)
      "--max-in-flight"
      (toString cfg.maxInFlight)
      "--max-nar-bytes"
      (toString cfg.maxNarBytes)
      "--max-encoded-nar-bytes"
      (toString cfg.maxEncodedNarBytes)
      "--max-decoder-memory-bytes"
      (toString cfg.maxDecoderMemoryBytes)
      "--min-free-bytes"
      (toString cfg.minFreeBytes)
      "--shutdown-grace-seconds"
      (toString cfg.shutdownGraceSeconds)
      "--io-timeout-seconds"
      (toString cfg.ioTimeoutSeconds)
      "--egress-compression"
      cfg.egressCompression
      "--storage-backend"
      cfg.storageBackend
    ]
    ++ lib.optionals (cfg.gc.enable && cfg.gc.evictionOrder == "last-use") ["--track-access"]
    ++ lib.optionals cfg.nativeStore.enable [
      "--serve-source"
      "native-store"
      "--native-store-dir"
      cfg.nativeStore.storeDir
      "--native-state-dir"
      cfg.nativeStore.stateDir
      "--native-roots-dir"
      cfg.nativeStore.rootsDir
      "--native-min-lease-seconds"
      (toString cfg.nativeStore.minLeaseSeconds)
    ]
    ++ lib.optionals cfg.edge.enable [
      "--serve-source"
      "read-through"
    ]
    ++ lib.optionals cfg.edge.enable (lib.concatMap (upstream: ["--edge-upstream" upstream.url] ++ lib.concatMap (key: ["--edge-upstream-key" "${upstream.url}#${key}"]) upstream.trustedPublicKeys) cfg.edge.upstreams)
    ++ lib.optionals (cfg.edge.upstreams == []) (lib.optionals cfg.edge.enable ["--edge-upstream" cfg.edge.upstream])
    ++ lib.optionals (cfg.edge.enable && cfg.edge.writable) ["--edge-writable"]
    ++ lib.optionals cfg.edge.enable [
      "--edge-lease-seconds"
      (toString cfg.edge.leaseSeconds)
      "--edge-max-fills"
      (toString cfg.edge.maxFills)
      "--edge-timeout-seconds"
      (toString cfg.edge.timeoutSeconds)
      "--edge-fill-timeout-seconds"
      (toString cfg.edge.fillTimeoutSeconds)
      "--edge-negative-ttl-seconds"
      (toString cfg.edge.negativeTtlSeconds)
    ]
    ++ lib.optionals (cfg.nativeStore.signingKeyFile != null) [
      "--native-signing-key-file"
      "%d/native-signing-key"
    ]
    ++ lib.optionals cfg.statsInventory [
      "--stats-inventory-interval-seconds"
      (toString cfg.statsInventoryIntervalSeconds)
    ]
    ++ lib.optionals (filesystemSampleFile != null) [
      "--stats-filesystem-sample"
      filesystemSampleFile
    ]
    ++ lib.optionals (cfg.publicUrl != null) ["--public-url" cfg.publicUrl]
    ++ lib.optionals cfg.discovery.enable ["--advertise"]
    ++ lib.optionals (cfg.discovery.name != null) ["--discovery-name" cfg.discovery.name]
    ++ lib.optionals cfg.onboarding.enable ["--onboarding"]
    ++ lib.optionals cfg.onboarding.diagnostics ["--onboarding-diagnostics"]
    ++ lib.optionals cfg.p2p.enable [
      "--peer-share-store"
      cfg.p2p.storeDir
      "--peer-share-upstream"
      cfg.p2p.upstream
    ]
    ++ lib.optionals cfg.p2p.publishAll [
      "--peer-share-publish-all"
      "--peer-share-state-dir"
      cfg.nativeStore.stateDir
    ]
    ++ lib.optionals (cfg.p2p.signingKeyFile != null) [
      "--peer-share-signing-key-file"
      "%d/peer-share-signing-key"
    ]
    ++ lib.optionals cfg.peerixTracker.enable [
      "--peerix-tracker"
      "--peerix-tracker-upstream"
      cfg.peerixTracker.upstream
    ]
    ++ lib.optionals cfg.peerixEndpoint.enable [
      "--peerix-endpoint"
      "--peerix-endpoint-stall-seconds"
      (toString cfg.peerixEndpoint.stallSeconds)
    ]
    ++ lib.optionals cfg.peerSubstituter.peerix.enable ["--peerix-discovery"]
    ++ lib.concatMap (url: ["--peerix-tracker-url" url]) cfg.peerSubstituter.peerix.trackers
    ++ lib.optionals cfg.peerSubstituter.peerix.noTracker ["--peerix-no-tracker"]
    ++ lib.optionals cfg.peerSubstituter.peerix.lan ["--peerix-lan"]
    ++ lib.concatMap (id: ["--peerix-endpoint-id" id]) cfg.peerSubstituter.peerix.endpointIds
    ++ lib.optionals cfg.peerSubstituter.mdns ["--peer-substituter-mdns"]
    ++ lib.optionals cfg.peerSubstituter.readThrough ["--peer-substituter-read-through"]
    ++ lib.optionals (cfg.peerixEndpoint.stateDir != null) [
      "--peerix-endpoint-state-dir"
      cfg.peerixEndpoint.stateDir
    ]
    ++ lib.concatLists (
      lib.mapAttrsToList (name: target: [
        "--store-mesh-host"
        "${name}=${target}"
      ])
      cfg.storeMesh.hosts
    )
    ++ lib.concatLists (
      lib.mapAttrsToList (name: target: [
        "--store-mesh-allow"
        "${name}=${target}"
      ])
      cfg.storeMesh.allow
    )
    ++ lib.optionals (cfg.storeMesh.listen != null) [
      "--store-mesh-listen"
      cfg.storeMesh.listen
    ]
    ++ lib.optional cfg.storeMesh.autodiscover "--store-mesh-autodiscover"
  );
  zfsProperties = [
    "mountpoint"
    "used"
    "logicalused"
    "referenced"
    "logicalreferenced"
    "usedbydataset"
    "usedbysnapshots"
    "usedbychildren"
    "usedbyrefreservation"
    "available"
    "compressratio"
    "refcompressratio"
    "compression"
    "recordsize"
  ];
  zfsSampleCollector = lib.optionalString (cfg.statsZfsDataset != null) (pkgs.writeShellScript "narjar-zfs-stats-sample" ''
    set -eu
    dataset=${lib.escapeShellArg (
      if cfg.statsZfsDataset == null
      then ""
      else cfg.statsZfsDataset
    )}
    expected_mountpoint=${lib.escapeShellArg cfg.dataDir}
    storage_root=${lib.escapeShellArg runtimeDataDir}
    sample_directory=${lib.escapeShellArg zfsSampleDirectory}
    temporary_file=

    cleanup() {
      if [ -n "$temporary_file" ]; then
        ${pkgs.coreutils}/bin/rm -f -- "$temporary_file"
      fi
    }
    trap cleanup EXIT

    actual_mountpoint=$(${pkgs.zfs}/bin/zfs get -H -o value mountpoint "$dataset")
    test "$actual_mountpoint" = "$expected_mountpoint"
    mounted_source=$(${pkgs.util-linux}/bin/findmnt --noheadings --raw --output SOURCE --target "$expected_mountpoint")
    mounted_type=$(${pkgs.util-linux}/bin/findmnt --noheadings --raw --output FSTYPE --target "$expected_mountpoint")
    test "$mounted_source" = "$dataset"
    test "$mounted_type" = "zfs"
    descendant_count=$(${pkgs.zfs}/bin/zfs list -H -r -o name "$dataset" | ${pkgs.coreutils}/bin/wc -l)
    test "$descendant_count" -eq 1

    properties=$(${pkgs.zfs}/bin/zfs get -Hp -o property,value ${lib.escapeShellArg (lib.concatStringsSep "," zfsProperties)} "$dataset")
    temporary_file=$(${pkgs.coreutils}/bin/mktemp "$sample_directory/.sample.XXXXXX")
    printf '%s\n' "$properties" | ${pkgs.jq}/bin/jq -Rn \
      --arg storage_root "$storage_root" \
      --arg dataset "$dataset" '
        [inputs | split("\t") | {(.[0]): .[1]}] | add | . as $p |
        {
          schema_version: 1,
          storage_root: $storage_root,
          dataset: $dataset,
          mountpoint: $p.mountpoint,
          sampled_at_unix_seconds: (now | floor),
          used_bytes: ($p.used | tonumber),
          logical_used_bytes: ($p.logicalused | tonumber),
          referenced_bytes: ($p.referenced | tonumber),
          logical_referenced_bytes: ($p.logicalreferenced | tonumber),
          used_by_dataset_bytes: ($p.usedbydataset | tonumber),
          used_by_snapshots_bytes: ($p.usedbysnapshots | tonumber),
          used_by_children_bytes: ($p.usedbychildren | tonumber),
          used_by_refreservation_bytes: ($p.usedbyrefreservation | tonumber),
          available_bytes: ($p.available | tonumber),
          compression_ratio: $p.compressratio,
          referenced_compression_ratio: $p.refcompressratio,
          compression: $p.compression,
          record_size_bytes: ($p.recordsize | tonumber)
        }
      ' > "$temporary_file"
    ${pkgs.coreutils}/bin/chmod 0644 "$temporary_file"
    ${pkgs.coreutils}/bin/mv -fT -- "$temporary_file" ${lib.escapeShellArg zfsSampleFile}
    temporary_file=
  '');
  commonServiceConfig = {
    PrivateTmp = true;
    ProtectSystem = "strict";
    ReadWritePaths =
      [runtimeDataDir]
      ++ lib.optionals cfg.nativeStore.enable [nativeRootsParent nativeGcLock]
      ++ lib.optionals (cfg.peerixEndpoint.stateDir != null) [cfg.peerixEndpoint.stateDir];
    UMask = "0077";
  };
  serviceIdentityConfig =
    if cfg.dynamicUser
    then {
      DynamicUser = true;
      User = "narjar";
      Group = "narjar";
      StateDirectory = stateDirectory;
      StateDirectoryMode = "0700";
    }
    else {
      User = "narjar";
      Group = "narjar";
    };
  gcArgs = lib.escapeShellArgs (
    [
      "gc"
      "--online"
      "--data-dir"
      runtimeDataDir
      "--apply"
      "--storage-backend"
      cfg.storageBackend
      "--eviction-order"
      cfg.gc.evictionOrder
      "--retry-attempts"
      (toString cfg.gc.retryAttempts)
      "--retry-delay-millis"
      (toString cfg.gc.retryDelayMillis)
    ]
    ++ lib.optionals (cfg.gc.maxDeletions != null) ["--max-deletions" (toString cfg.gc.maxDeletions)]
    ++ lib.optionals (cfg.gc.minFreeBytes != null) ["--min-free-bytes" (toString cfg.gc.minFreeBytes)]
    ++ lib.optionals (cfg.gc.targetFreeBytes != null) ["--target-free-bytes" (toString cfg.gc.targetFreeBytes)]
    ++ lib.optionals (cfg.gc.maxBytes != null) [
      "--max-bytes"
      (toString cfg.gc.maxBytes)
    ]
    ++ lib.optionals (cfg.gc.targetBytes != null) [
      "--target-bytes"
      (toString cfg.gc.targetBytes)
    ]
    ++ lib.optionals (cfg.gc.maxAgeSeconds != null) [
      "--max-age-seconds"
      (toString cfg.gc.maxAgeSeconds)
    ]
    ++ lib.optionals (cfg.gc.maxAgeDays != null) [
      "--delete-older-than"
      "${toString cfg.gc.maxAgeDays}d"
    ]
    ++ lib.optionals (cfg.gc.minAgeSeconds != 0) [
      "--min-age-seconds"
      (toString cfg.gc.minAgeSeconds)
    ]
    ++ lib.optionals (cfg.gc.protectedRoots != null) [
      "--protected-roots"
      cfg.gc.protectedRoots
    ]
  );
in {
  imports = [./lan.nix ./p2p.nix];
  options.services.narjar = {
    enable = lib.mkEnableOption "the Narjar binary cache";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "self.packages.${pkgs.stdenv.hostPlatform.system}.default";
      description = "Narjar package to run.";
    };

    dataDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/narjar";
      description = "State directory below /var/lib.";
    };

    dynamicUser = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Run with a transient user and systemd-managed state storage.";
    };

    cachePriority = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 30;
      description = "Nix binary-cache priority written during first-run initialization.";
    };

    privateRead = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Require read credentials by initializing the cache with private reads.";
    };

    nativeStore = {
      enable = lib.mkEnableOption "serving paths from the local Nix store";

      storeDir = lib.mkOption {
        type = lib.types.str;
        default = "/nix/store";
        description = "Nix store directory used by the native-store source.";
      };

      stateDir = lib.mkOption {
        type = lib.types.str;
        default = "/nix/var/nix";
        description = "Nix state directory containing gc.lock and gcroots.";
      };

      rootsDir = lib.mkOption {
        type = lib.types.str;
        default = "${config.services.narjar.nativeStore.stateDir}/gcroots/auto/narjar";
        description = "Private Narjar-owned directory below Nix's discovered gcroots tree.";
      };

      minLeaseSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 5187600;
        description = "Minimum lifetime for each Narjar-owned Nix GC root.";
      };

      signingKeyFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Nix secret signing key for unsigned native paths, loaded through systemd credentials. Its public key must be trusted by this cache.";
      };
    };

    edge = {
      enable = lib.mkEnableOption "a local read-through cache that returns cache misses when configured upstreams are unavailable";
      writable = lib.mkEnableOption "authenticated local Nix push uploads alongside read-through fills";
      upstream = lib.mkOption {
        type = lib.types.str;
        default = "";
        description = "Legacy single HTTP(S) binary cache to download from on local misses. Redirects remain scoped to this cache origin and path.";
      };
      upstreams = lib.mkOption {
        type = lib.types.listOf (lib.types.submodule ({...}: {
          options = {
            url = lib.mkOption {
              type = lib.types.str;
              description = "HTTP(S) upstream URL, tried in list order.";
            };
            trustedPublicKeys = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [];
              description = "Public keys trusted only when validating this upstream, also added to the local recovery trust set.";
            };
          };
        }));
        default = [];
        description = "Ordered upstream list. Setting this disables upstream redirects; use upstream and trustedPublicKeys for legacy single-upstream edge behavior.";
      };
      trustedPublicKeys = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Legacy single-upstream signing keys, also installed for Nix when configureClient is enabled. These public keys are stored in the Nix store.";
      };
      leaseSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 5187600;
        description = "Seconds GC must retain metadata and its NAR after returning narinfo. The default is 60 days plus one hour, covering two default Nix positive-cache periods and delayed NAR requests. Retention survives restarts.";
      };
      maxFills = lib.mkOption {
        type = lib.types.ints.positive;
        default = 4;
        description = "Maximum simultaneous upstream downloads. Additional misses for unrelated objects return 404.";
      };
      timeoutSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 30;
        description = "Timeout in seconds for upstream connection setup, idle network I/O or waiting for another request's download. Downloads that keep making progress can run longer.";
      };
      fillTimeoutSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 3600;
        description = "Total upstream download timeout in seconds, including time spent making progress. Increase for large NARs on slow links.";
      };
      negativeTtlSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 1;
        description = "Seconds the local cache remembers upstream misses and failures, capped at 60.";
      };
      configureClient = lib.mkEnableOption "using this loopback edge as the sole Nix substituter, with fallback disabled";
      clientPositiveTtlSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 300;
        description = "Seconds Nix caches successful narinfo lookups. leaseSeconds must be at least twice this value plus 300 seconds to allow for delayed NAR requests.";
      };
      clientNegativeTtlSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 1;
        description = "Seconds Nix caches missing narinfo before trying again.";
      };
    };

    peerixTracker = {
      enable = lib.mkEnableOption "the peerix tracker on this server";
      upstream = lib.mkOption {
        type = lib.types.str;
        default = "https://sophronesis.dev/peerix";
        description = "Tracker whose peer lists and find results this server learns. Narjar does not register its peers there.";
      };
    };

    peerixEndpoint = {
      enable = lib.mkEnableOption "an Iroh endpoint for the peerix narinfo and NAR protocols";
      stateDir = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Directory for the endpoint secret. The module creates it, mode 0700, for the static narjar user. Unset keeps iroh_secret.key under peerix/ in the data directory.";
      };
      stallSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 60;
        description = "Seconds a stalled peerix stream may sit before it is aborted.";
      };
    };

    peerSubstituter = {
      readThrough = lib.mkEnableOption "saving verified peer NARs in a dedicated public Narjar cache before returning narinfo";
      mdns = lib.mkEnableOption "mDNS cache peers for the local Nix substituter";
      peerix = {
        enable = lib.mkEnableOption "peerix tracker discovery for the local Nix substituter";
        trackers = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [];
          description = "Peerix tracker URLs. An empty list uses the Narjar peerix tracker unless noTracker is set.";
        };
        noTracker = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Disable tracker traffic while retaining explicit endpoint IDs.";
        };
        lan = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Enable peerix UDP discovery on port 12304 and answer requests for offered paths.";
        };
        endpointIds = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [];
          description = "Explicit Iroh endpoint IDs to query without tracker discovery.";
        };
      };
    };

    storeMesh = {
      hosts = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = {};
        description = "OS hostname to a private LAN or Tailscale address or hostname. A missing port means 9722. This machine's hostname is not fetched.";
      };
      allow = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = {};
        description = "Inbound-only store-mesh peers allowed to connect without being queried for substitutions. A missing port means 9722.";
      };
      listen = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "HTTP/2 address for shareable paths. Unset publishes nothing.";
      };
      autodiscover = lib.mkEnableOption "mDNS store-mesh peer discovery and private-LAN/Tailscale inbound authorization";
    };

    listen = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1:5000";
      description = "TCP address passed to narjar serve.";
    };

    workers = lib.mkOption {
      type = lib.types.ints.positive;
      default = 8;
    };

    maxInFlight = lib.mkOption {
      type = lib.types.ints.positive;
      default = 64;
    };

    maxNarBytes = lib.mkOption {
      type = lib.types.ints.positive;
      default = 16 * 1024 * 1024 * 1024;
      description = "Maximum decoded NAR size.";
    };

    maxEncodedNarBytes = lib.mkOption {
      type = lib.types.ints.positive;
      default = 16 * 1024 * 1024 * 1024;
      description = "Maximum encoded NAR upload size.";
    };

    maxDecoderMemoryBytes = lib.mkOption {
      type = lib.types.ints.positive;
      default = 128 * 1024 * 1024;
      description = "Maximum decoder working memory per compressed upload.";
    };

    minFreeBytes = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 1024 * 1024 * 1024;
    };

    shutdownGraceSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 30;
    };

    ioTimeoutSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 30;
      description = "Per-connection I/O timeout passed to narjar serve.";
    };

    egressCompression = lib.mkOption {
      type = lib.types.enum ["none" "zstd" "xz"];
      default = "none";
      description = "NAR representation advertised to Nix clients.";
    };

    storageBackend = lib.mkOption {
      type = lib.types.enum ["flat" "chunked"];
      default = "flat";
      description = "Payload storage layout used by initialization, serving, and maintenance.";
    };

    statsInventory = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable the delayed, bounded cache-population sampler.";
    };

    statsInventoryIntervalSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 900;
      description = "Interval between cache-population scans when statsInventory is enabled.";
    };

    statsZfsDataset = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional ZFS dataset mounted directly at dataDir; enables a bounded one-minute read-only usage sample.";
    };

    statsFilesystemSample = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional externally maintained filesystem sample JSON file passed to narjar serve.";
    };

    gc = {
      enable = lib.mkEnableOption "scheduled Narjar garbage collection";

      evictionOrder = lib.mkOption {
        type = lib.types.enum ["publication" "last-use"];
        default = "publication";
        description = "Ordering for pressure eviction. Last-use enables coalesced read tracking; maximum age still means publication age.";
      };

      maxDeletions = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.positive;
        default = 1000;
        description = "Maximum selected publications and orphans per pass. A selected chunked object may contain many chunks; inventory and individual-object work are not time-bounded.";
      };

      minFreeBytes = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.unsigned;
        default = null;
        description = "Trigger a bounded pass below this measured filesystem available capacity. Requires targetFreeBytes and maxDeletions.";
      };

      targetFreeBytes = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.unsigned;
        default = null;
        description = "Desired measured free capacity, at least minFreeBytes. Compression and snapshots may leave the target unmet.";
      };

      retryAttempts = lib.mkOption {
        type = lib.types.ints.between 1 16;
        default = 3;
        description = "Total attempts for busy or changed-inventory replies; other errors are not retried.";
      };

      retryDelayMillis = lib.mkOption {
        type = lib.types.ints.between 0 30000;
        default = 1000;
        description = "Delay between online contention retries.";
      };

      randomizedDelaySeconds = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 300;
        description = "Maximum randomized delay for the collection timer.";
      };

      schedule = lib.mkOption {
        type = lib.types.str;
        default = "weekly";
        description = "systemd OnCalendar expression for daemon-owned online garbage collection.";
      };

      maxBytes = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.unsigned;
        default = null;
        description = "Start collection above this size; also the target when targetBytes is unset.";
      };

      targetBytes = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.unsigned;
        default = null;
        description = "Post-collection size target; must not exceed maxBytes when both are set.";
      };

      maxAgeSeconds = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.unsigned;
        default = null;
        description = "Maximum publication age in seconds.";
      };

      maxAgeDays = lib.mkOption {
        type = lib.types.nullOr (lib.types.ints.between 0 213503982334601);
        default = null;
        description = "Collect eligible publications and orphan payloads at least this many 24-hour days old. Mutually exclusive with maxAgeSeconds; protected roots and online grace still apply.";
      };

      minAgeSeconds = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 0;
        description = "Minimum publication age in seconds.";
      };

      protectedRoots = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "File containing protected store paths or hashes.";
      };
    };

    auth = {
      readTokens = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Host path loaded as the read token credential; null removes the managed read-token file.";
      };

      writeTokens = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Host path loaded as the write token credential; null preserves the operator-managed file.";
      };

      trustedPublicKeys = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Host path loaded as the trusted public keys credential; null preserves the operator-managed file.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    nix.settings = lib.mkIf cfg.edge.configureClient {
      substituters = lib.mkForce ["http://${cfg.listen}"];
      trusted-public-keys = lib.mkAfter edgeTrustedPublicKeys;
      fallback = false;
      narinfo-cache-positive-ttl = cfg.edge.clientPositiveTtlSeconds;
      narinfo-cache-negative-ttl = cfg.edge.clientNegativeTtlSeconds;
    };
    assertions = [
      {
        assertion = !cfg.peerixTracker.enable || isHttpUrl cfg.peerixTracker.upstream;
        message = "services.narjar.peerixTracker.upstream must be an HTTP(S) URL with a host";
      }
      {
        assertion = builtins.all isHttpUrl cfg.peerSubstituter.peerix.trackers;
        message = "services.narjar.peerSubstituter.peerix.trackers entries must be HTTP(S) URLs with a host";
      }
      {
        assertion = !(cfg.peerSubstituter.peerix.noTracker && cfg.peerSubstituter.peerix.trackers != []);
        message = "services.narjar.peerSubstituter.peerix.noTracker cannot be combined with trackers";
      }
      {
        assertion = cfg.peerixEndpoint.stateDir == null || cfg.peerixEndpoint.enable;
        message = "services.narjar.peerixEndpoint.stateDir requires services.narjar.peerixEndpoint.enable";
      }
      {
        assertion = cfg.peerixEndpoint.stateDir == null || !cfg.dynamicUser;
        message = "services.narjar.peerixEndpoint.stateDir requires dynamicUser = false so the directory is created for the narjar user";
      }
      {
        assertion = storeMeshNamesAreValid cfg.storeMesh.hosts;
        message = "services.narjar.storeMesh.hosts names are letters, digits, '-', '_', and '.'";
      }
      {
        assertion = storeMeshTargetsAreNonEmpty cfg.storeMesh.hosts;
        message = "services.narjar.storeMesh.hosts values are private LAN or Tailscale addresses or hostnames";
      }
      {
        assertion = storeMeshNamesAreValid cfg.storeMesh.allow;
        message = "services.narjar.storeMesh.allow names are letters, digits, '-', '_', and '.'";
      }
      {
        assertion = storeMeshTargetsAreNonEmpty cfg.storeMesh.allow;
        message = "services.narjar.storeMesh.allow values are private LAN or Tailscale addresses or hostnames";
      }
      {
        assertion = builtins.all (name: !(builtins.hasAttr name cfg.storeMesh.hosts)) (builtins.attrNames cfg.storeMesh.allow);
        message = "services.narjar.storeMesh.allow entries must not duplicate services.narjar.storeMesh.hosts";
      }
      {
        assertion =
          !cfg.peerSubstituter.readThrough
          || (
            !cfg.nativeStore.enable
            && !cfg.edge.enable
            && cfg.auth.readTokens == null
            && (cfg.storeMesh.hosts != {} || cfg.peerSubstituter.mdns || cfg.storeMesh.autodiscover || cfg.peerSubstituter.peerix.enable || cfg.peerSubstituter.peerix.lan || cfg.peerSubstituter.peerix.endpointIds != [])
            && isCanonicalAbsoluteDirectory cfg.dataDir
            && !pathsOverlap cfg.dataDir "/nix/store"
            && (!cfg.p2p.enable || !pathsOverlap cfg.dataDir cfg.p2p.storeDir)
          );
        message = "Peer read-through requires a dedicated public Narjar cache outside the Nix store and a mesh or discovered peer.";
      }
      {
        assertion = cfg.storeMesh.listen == null || cfg.storeMesh.listen != "";
        message = "services.narjar.storeMesh.listen is an address";
      }
      {
        assertion = !cfg.edge.enable || (!cfg.nativeStore.enable && cfg.egressCompression == "none" && cfg.workers >= 2 && cfg.maxInFlight >= 2);
        message = "services.narjar.edge requires raw output, two workers and connection admissions, and cannot be combined with nativeStore";
      }
      {
        assertion =
          !cfg.edge.enable
          || (
            if cfg.edge.upstreams == []
            then lib.hasPrefix "https://" cfg.edge.upstream || lib.hasPrefix "http://" cfg.edge.upstream
            else builtins.length cfg.edge.upstreams <= 16 && builtins.length (lib.unique (map (upstream: upstream.url) cfg.edge.upstreams)) == builtins.length cfg.edge.upstreams && builtins.all (upstream: (lib.hasPrefix "https://" upstream.url || lib.hasPrefix "http://" upstream.url) && upstream.trustedPublicKeys != []) cfg.edge.upstreams
          );
        message = "services.narjar.edge upstreams must be at most 16 unique HTTP(S) URLs with per-upstream keys";
      }
      {
        assertion = !cfg.edge.enable || trustedPublicKeysFile != null;
        message = "services.narjar.edge requires trustedPublicKeys or auth.trustedPublicKeys";
      }
      {
        assertion = !cfg.edge.enable || cfg.edge.trustedPublicKeys == [] || cfg.auth.trustedPublicKeys == null;
        message = "services.narjar.edge.trustedPublicKeys and auth.trustedPublicKeys are mutually exclusive";
      }
      {
        assertion = !cfg.edge.enable || cfg.edge.upstreams == [] || cfg.auth.trustedPublicKeys == null;
        message = "services.narjar.edge.upstreams keys must be included in the managed recovery trust file; auth.trustedPublicKeys cannot replace it";
      }
      {
        assertion = !cfg.edge.writable || (cfg.edge.enable && cfg.auth.writeTokens != null);
        message = "services.narjar.edge.writable requires edge.enable and auth.writeTokens";
      }
      {
        assertion = !cfg.edge.configureClient || (cfg.edge.enable && !cfg.privateRead && edgeTrustedPublicKeys != [] && (lib.hasPrefix "127.0.0.1:" cfg.listen || lib.hasPrefix "[::1]:" cfg.listen));
        message = "services.narjar.edge.configureClient requires an enabled loopback edge and edge.trustedPublicKeys";
      }
      {
        assertion = !cfg.edge.configureClient || cfg.edge.leaseSeconds >= 2 * cfg.edge.clientPositiveTtlSeconds + 300;
        message = "services.narjar.edge.leaseSeconds must cover two client positive TTL windows plus 300 seconds";
      }
      {
        assertion =
          canonicalDataDir;
        message = "services.narjar.dataDir must be one canonical directory below /var/lib, such as /var/lib/narjar";
      }
      {
        assertion =
          !cfg.gc.enable
          || cfg.gc.maxBytes != null
          || cfg.gc.targetBytes != null
          || cfg.gc.maxAgeSeconds != null
          || cfg.gc.maxAgeDays != null
          || cfg.gc.minFreeBytes != null;
        message = "services.narjar.gc requires a size, age, or physical free-space policy";
      }
      {
        assertion = (cfg.gc.minFreeBytes == null) == (cfg.gc.targetFreeBytes == null);
        message = "services.narjar.gc physical pressure requires both minFreeBytes and targetFreeBytes";
      }
      {
        assertion = cfg.gc.minFreeBytes == null || cfg.gc.targetFreeBytes == null || (cfg.gc.maxDeletions != null && cfg.gc.targetFreeBytes >= cfg.gc.minFreeBytes);
        message = "services.narjar.gc physical pressure requires maxDeletions and targetFreeBytes >= minFreeBytes";
      }
      {
        assertion = cfg.gc.maxAgeSeconds == null || cfg.gc.maxAgeDays == null;
        message = "services.narjar.gc.maxAgeSeconds and maxAgeDays are mutually exclusive";
      }
      {
        assertion =
          !cfg.gc.enable
          || cfg.gc.targetBytes == null
          || cfg.gc.maxBytes == null
          || cfg.gc.targetBytes <= cfg.gc.maxBytes;
        message = "services.narjar.gc.targetBytes cannot exceed services.narjar.gc.maxBytes";
      }
      {
        assertion = cfg.statsZfsDataset == null || cfg.statsZfsDataset != "";
        message = "services.narjar.statsZfsDataset must be null or a non-empty ZFS dataset name";
      }
      {
        assertion = cfg.statsFilesystemSample == null || cfg.statsZfsDataset == null;
        message = "services.narjar.statsFilesystemSample and statsZfsDataset are mutually exclusive";
      }
      {
        assertion = !cfg.privateRead || cfg.auth.readTokens != null;
        message = "services.narjar.privateRead requires services.narjar.auth.readTokens";
      }
      {
        assertion = !cfg.nativeStore.enable || !cfg.dynamicUser;
        message = "services.narjar.nativeStore requires dynamicUser = false so its GC-root directory has stable ownership";
      }
      {
        assertion = cfg.nativeStore.signingKeyFile == null || cfg.nativeStore.enable;
        message = "services.narjar.nativeStore.signingKeyFile requires nativeStore.enable";
      }
      {
        assertion = !cfg.nativeStore.enable || cfg.nativeStore.storeDir == "/nix/store";
        message = "services.narjar.nativeStore HTTP serving currently requires storeDir = /nix/store";
      }
      {
        assertion = !cfg.nativeStore.enable || cfg.storageBackend == "flat";
        message = "services.narjar.nativeStore requires storageBackend = flat";
      }
      {
        assertion = !cfg.nativeStore.enable || cfg.egressCompression == "none";
        message = "services.narjar.nativeStore requires egressCompression = none";
      }
      {
        assertion = !cfg.nativeStore.enable || nativeRootsPathIsSafe;
        message = "services.narjar.nativeStore.rootsDir must equal stateDir/gcroots/auto/narjar and be outside the Nix store and Narjar data directory";
      }
    ];

    users.groups.narjar = lib.mkIf (!cfg.dynamicUser) {};
    users.groups.narjar-nix-gc = lib.mkIf cfg.nativeStore.enable {};
    users.users.narjar = lib.mkIf (!cfg.dynamicUser) {
      isSystemUser = true;
      group = "narjar";
    };
    systemd.tmpfiles.rules =
      lib.optional (!cfg.dynamicUser) "d ${cfg.dataDir} 0700 narjar narjar -"
      ++ lib.optional (!cfg.dynamicUser && cfg.peerixEndpoint.stateDir != null) "d ${cfg.peerixEndpoint.stateDir} 0700 narjar narjar -";

    systemd.services.narjar = {
      description = "Narjar binary cache";
      wantedBy = ["multi-user.target"];
      after = ["network.target"];
      unitConfig.RequiresMountsFor = lib.unique (
        [cfg.dataDir]
        ++ lib.optionals cfg.nativeStore.enable [cfg.nativeStore.storeDir cfg.nativeStore.stateDir nativeRootsParent]
        ++ lib.optionals cfg.p2p.enable [cfg.p2p.storeDir]
        ++ lib.optionals cfg.p2p.publishAll [cfg.nativeStore.stateDir]
        ++ lib.optionals (cfg.peerixEndpoint.stateDir != null) [cfg.peerixEndpoint.stateDir]
      );

      preStart = lib.mkIf cfg.dynamicUser preStartScript;

      serviceConfig =
        commonServiceConfig
        // serviceIdentityConfig
        // {
          Environment = "NARJAR_CREDENTIALS_DIRECTORY=%d";
          SupplementaryGroups = lib.optional cfg.nativeStore.enable "narjar-nix-gc";
          ExecStartPre = lib.mkIf (!cfg.dynamicUser) "+${privilegedPreStart}";
          LoadCredential =
            map (credential: "${credential.name}:${credential.source}") credentials
            ++ lib.optional (cfg.nativeStore.signingKeyFile != null) "native-signing-key:${cfg.nativeStore.signingKeyFile}"
            ++ lib.optional (cfg.p2p.signingKeyFile != null) "peer-share-signing-key:${cfg.p2p.signingKeyFile}";
          ExecStart = "${executable} ${serveArgs}";
          Type = "notify";
          NotifyAccess = "main";
          Restart = "on-failure";
          TimeoutStartSec = "1h";
          TimeoutStopSec = lib.mkDefault (cfg.shutdownGraceSeconds + 10);

          AmbientCapabilities = "";
          CapabilityBoundingSet = "";
          LockPersonality = true;
          MemoryDenyWriteExecute = true;
          NoNewPrivileges = true;
          PrivateDevices = true;
          ProcSubset = "pid";
          ProtectClock = true;
          ProtectControlGroups = true;
          ProtectHome = true;
          ProtectHostname = true;
          ProtectKernelLogs = true;
          ProtectKernelModules = true;
          ProtectKernelTunables = true;
          ProtectProc = "invisible";
          RemoveIPC = true;
          RestrictAddressFamilies =
            [
              "AF_UNIX"
              "AF_INET"
              "AF_INET6"
            ]
            ++ lib.optional (cfg.discovery.enable || cfg.peerSubstituter.mdns || cfg.storeMesh.autodiscover) "AF_NETLINK";
          RestrictNamespaces = true;
          RestrictRealtime = true;
          SystemCallArchitectures = "native";
          SystemCallFilter = [
            "@system-service"
            "~@privileged"
            "~@resources"
          ];
        };
    };
    systemd.services.narjar-zfs-stats = lib.mkIf (cfg.statsZfsDataset != null) {
      description = "Sample Narjar ZFS dataset usage";
      after = ["local-fs.target" "zfs-import.target"];
      unitConfig.RequiresMountsFor = [cfg.dataDir];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = zfsSampleCollector;
        TimeoutStartSec = "15s";
        RuntimeDirectory = "narjar-zfs-stats";
        RuntimeDirectoryMode = "0755";
        RuntimeDirectoryPreserve = "yes";
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        NoNewPrivileges = true;
        DevicePolicy = "closed";
        DeviceAllow = ["/dev/zfs rw"];
        ReadWritePaths = [zfsSampleDirectory];
        RestrictAddressFamilies = [];
        RestrictNamespaces = true;
        RestrictRealtime = true;
      };
    };

    systemd.timers.narjar-zfs-stats = lib.mkIf (cfg.statsZfsDataset != null) {
      wantedBy = ["timers.target"];
      timerConfig = {
        OnBootSec = "60s";
        OnUnitActiveSec = "60s";
        Unit = "narjar-zfs-stats.service";
      };
    };
    systemd.services.narjar-gc = lib.mkIf cfg.gc.enable {
      description = "Narjar online garbage collection";
      requires = ["narjar.service"];
      after = ["narjar.service"];
      unitConfig.RequiresMountsFor = [cfg.dataDir];

      serviceConfig =
        commonServiceConfig
        // serviceIdentityConfig
        // {
          Type = "oneshot";
          ExecStart = "${executable} ${gcArgs}";
          RestrictAddressFamilies = ["AF_UNIX"];
          TimeoutStartSec = "1h";
        };
    };

    systemd.timers.narjar-gc = lib.mkIf cfg.gc.enable {
      wantedBy = ["timers.target"];
      timerConfig = {
        OnCalendar = cfg.gc.schedule;
        RandomizedDelaySec = cfg.gc.randomizedDelaySeconds;
        Persistent = true;
        Unit = "narjar-gc.service";
      };
    };
  };
}
