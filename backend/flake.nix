{
  description = "scaffold: a Rust service to copy and build on";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    rust-overlay.url = "github:oxalica/rust-overlay";
    rust-overlay.inputs.nixpkgs.follows = "nixpkgs";
    crane.url = "github:ipetkov/crane";
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
      crane,
      ...
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
      inherit (cargoToml.package) version;

      build =
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          };

          toolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;

          craneLib = ((crane.mkLib pkgs).overrideToolchain toolchain).overrideScope (
            _: prev: { writeTOML = prev.writeTOMLViaRemarshal; }
          );

          cargoFiles = pkgs.lib.fileset.unions [
            (craneLib.fileset.cargoTomlAndLock ./.)
            (craneLib.fileset.rust ./.)
            ./proto
            ./.env
            ./migrations
          ];

          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = cargoFiles;
          };

          lintSrc = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              cargoFiles
              (pkgs.lib.fileset.fileFilter (file: file.name == "clippy.toml") ./.)
            ];
          };

          testSrc = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              cargoFiles
              ./.cargo/config.toml
              ./.config/nextest.toml
              ./fuzz/corpus
            ];
          };

          buildTools = [
            toolchain
            pkgs.coreutils
            pkgs.protobuf
            pkgs.stdenv.cc
          ];

          postgres = import ./nix/postgres.nix { inherit pkgs; };

          testRun = "--workspace";

          doctestLimit = "timeout 10m";

          testPostgres = import ./nix/test-postgres.nix { inherit pkgs postgres; };

          sandboxTestPostgres = testPostgres {
            directory = ''"$NIX_BUILD_TOP/test-postgres"'';
          };

          onTestPostgres = command: ''
            DATABASE_URL="$(test-postgres up)"
            export DATABASE_URL PGREQUIREAUTH=none

            status=0
            ${pkgs.lib.trim command} || status=$?
            test-postgres ssi-check || status=$?
            if [ "$status" -ne 0 ]; then
              exit "$status"
            fi
          '';

          common = {
            pname = "scaffold";
            inherit version src;
            strictDeps = true;
            cargoExtraArgs = "--locked --workspace";
            nativeBuildInputs = [ pkgs.protobuf ];
            nativeCheckInputs = [ pkgs.cargo-nextest ];
          };

          deps = craneLib.buildDepsOnly common;

          tested = craneLib.buildPackage (
            common
            // {
              pnameSuffix = "-tested";
              src = testSrc;
              cargoArtifacts = deps;
              doInstallCargoArtifacts = true;
              nativeCheckInputs = common.nativeCheckInputs ++ [ sandboxTestPostgres ];

              __darwinAllowLocalNetworking = true;

              NEXTEST_SHOW_PROGRESS = "counter";
              checkPhaseCargoCommand = ''
                (
                  trap 'test-postgres remove' EXIT

                  ${onTestPostgres ''
                    cargo nextest run --cargo-profile "$CARGO_PROFILE" --profile ci \
                      --test-threads "$NIX_BUILD_CORES" --locked ${testRun}
                  ''}

                  ${doctestLimit} cargo test --profile "$CARGO_PROFILE" --doc --locked ${testRun}
                )
              '';
            }
          );

          scaffold = craneLib.buildPackage (
            common
            // {
              cargoArtifacts = tested;
              doCheck = false;

              meta = {
                description = "A Rust service to copy and build on";
                homepage = "https://github.com/lorenzolfm/scaffold";
                mainProgram = "scaffold";
                platforms = systems;
              };
            }
            // pkgs.lib.optionalAttrs (self ? rev) { SCAFFOLD_COMMIT = self.rev; }
          );

          binary = pkgs.lib.getExe scaffold;

          revision = self.rev or "dirty";
          uncheckedImage = pkgs.dockerTools.buildLayeredImage {
            name = common.pname;
            tag = "local";
            config = {
              Entrypoint = [ binary ];
              Env = [
                "SERVICE_VERSION=${revision}"
                "RUST_LOG=info"
                "DRAIN_SECONDS=4"
                "MIGRATE_WAIT_SECONDS=60"
                "ADMIN_HASHER_SLOTS=2"
                "ADMIN_ERROR_FLOOR_MILLIS=1000"
                "TRUSTED_PROXIES=none"
              ];
              User = "65532:65532";
              Labels = {
                "org.opencontainers.image.revision" = revision;
                "org.opencontainers.image.source" = scaffold.meta.homepage;
              };
            };
          };

          image = pkgs.runCommand "scaffold-image.tar.gz" { nativeBuildInputs = [ pkgs.jq ]; } ''
            tar -xzf ${uncheckedImage}

            config=$(jq -r '.[0].Config' manifest.json)
            user=$(jq -r '.config.User // ""' "$config")
            case "''${user%%:*}" in
              "" | 0 | root)
                echo "the image would run as root" >&2
                exit 1
                ;;
            esac

            jq -r '.[0].Layers[]' manifest.json | while read -r layer; do
              tar --list --absolute-names --file "$layer"
            done > files
            if grep -E '(^|/)s?bin/.' files | grep -vxF '${binary}'; then
              echo "the image holds the programs above, and it should hold only ${binary}" >&2
              exit 1
            fi

            ln -s ${uncheckedImage} "$out"
          '';

          clippyRun = "--all-targets --workspace";

          clippyFuzzRun = "-p fuzz --features libfuzzer --lib --bins";

          isolatedCrates = [
            "blind_index"
            "database"
            "features"
            "fuzz"
            "handlers"
            "keytext"
            "password"
            "seal"
            "stop"
            "totp"
            "webauthn"
          ];

          clippyGated = command: ''
            clippy_log="$(mktemp)"
            { ${pkgs.lib.trim command} 2>&1 1>&3 | tee "$clippy_log" >&2; } 3>&1
            if grep --quiet --extended-regexp 'clippy\.toml:[0-9]+:[0-9]+' "$clippy_log"; then
              echo "clippy.toml has a path above that clippy can't resolve, so its lint is off" >&2
              rm -f "$clippy_log"
              exit 1
            fi
            rm -f "$clippy_log"
          '';

          clippy = craneLib.cargoClippy (
            common
            // {
              src = lintSrc;
              cargoArtifacts = deps;
              buildPhase = ''
                runHook preBuild
                ${clippyGated "cargoWithProfile clippy --locked ${clippyRun} -- -D warnings"}
                ${clippyGated "cargoWithProfile clippy --locked ${clippyFuzzRun} -- -D warnings"}
                for crate in ${pkgs.lib.concatStringsSep " " isolatedCrates}; do
                  ${clippyGated ''
                    cargoWithProfile clippy --locked -p "$crate" --lib -- -D warnings
                  ''}
                done
                runHook postBuild
              '';
              doCheck = false;
              doInstallCargoArtifacts = false;
            }
          );

          testOnlyQueries = craneLib.mkCargoDerivation (
            common
            // {
              pnameSuffix = "-test-only-queries";
              cargoArtifacts = deps;
              nativeBuildInputs = common.nativeBuildInputs ++ [
                (import ./nix/test-only-queries.nix { inherit pkgs; })
              ];
              buildPhaseCargoCommand = "test-only-queries";
              doCheck = false;
              doInstallCargoArtifacts = false;
            }
          );

          fmtRust = craneLib.cargoFmt {
            inherit (common) pname version;
            src = pkgs.lib.fileset.toSource {
              root = ./.;
              fileset = pkgs.lib.fileset.unions [
                cargoFiles
                ./rustfmt.toml
              ];
            };
            cargoExtraArgs = "--all";
            doInstallCargoArtifacts = false;
          };

          fmtNix =
            pkgs.runCommand "scaffold-fmt-nix"
              {
                nativeBuildInputs = [ pkgs.nixfmt ];
                src = pkgs.lib.fileset.toSource {
                  root = ./.;
                  fileset = pkgs.lib.fileset.fileFilter (file: file.hasExt "nix") ./.;
                };
              }
              ''
                find "$src" -name '*.nix' -exec nixfmt --check {} +
                touch "$out"
              '';

          fmtProto =
            pkgs.runCommand "scaffold-fmt-proto"
              {
                nativeBuildInputs = [ pkgs.buf ];
                src = pkgs.lib.fileset.toSource {
                  root = ./.;
                  fileset = pkgs.lib.fileset.unions [
                    ./buf.yaml
                    ./proto
                  ];
                };
              }
              ''
                cd "$src"
                export BUF_CACHE_DIR="$NIX_BUILD_TOP/buf"
                buf format --diff --exit-code
                touch "$out"
              '';

          rustfmtConfig = builtins.fromTOML (builtins.readFile ./rustfmt.toml);
          width = rustfmtConfig.max_width;

          mutantsConfig = builtins.fromTOML (builtins.readFile ./.cargo/mutants.toml);
          mutantTimeoutSeconds =
            assert pkgs.lib.assertMsg (
              mutantsConfig ? minimum_test_timeout
            ) ".cargo/mutants.toml: minimum_test_timeout is not set";
            mutantsConfig.minimum_test_timeout;
          nextestConfig = builtins.fromTOML (builtins.readFile ./.config/nextest.toml);
          nextestDefault = nextestConfig.profile.default;
          wholeSeconds =
            file: name: duration:
            let
              seconds = builtins.match "([0-9]+)s" duration;
            in
            assert pkgs.lib.assertMsg (
              seconds != null
            ) "${file}: ${name}, ${duration}, is not in whole seconds";
            pkgs.lib.toInt (builtins.head seconds);
          longest = pkgs.lib.foldl' pkgs.lib.max 0;
          slowTimeoutLimitSeconds =
            where: timeout:
            let
              file = ".config/nextest.toml: ${where}";
            in
            assert pkgs.lib.assertMsg (builtins.isAttrs timeout)
              "${file}: slow-timeout is unset or a bare period, which ends no test";
            assert pkgs.lib.assertMsg (
              timeout ? terminate-after
            ) "${file}: slow-timeout has no terminate-after, so it ends no test";
            assert pkgs.lib.assertMsg (
              (timeout.on-timeout or "fail") == "fail"
            ) "${file}: slow-timeout's on-timeout, ${timeout.on-timeout}, passes a hung test";
            wholeSeconds file "slow-timeout's period" timeout.period * timeout.terminate-after
            + wholeSeconds file "slow-timeout's grace-period" (timeout.grace-period or "10s");
          retriedSeconds =
            where: limit: retries:
            let
              file = ".config/nextest.toml: ${where}";
              policy = if builtins.isInt retries then { count = retries; } else retries;
              backoff = policy.backoff or "fixed";
              seconds = name: wholeSeconds file "retries' ${name}";
              delay = seconds "delay" (policy.delay or "0s");
              maxDelay = pkgs.lib.mapNullable (seconds "max-delay") (policy.max-delay or null);
              capped = next: if maxDelay == null then next else pkgs.lib.min next maxDelay;
              exponential =
                builtins.foldl'
                  (delays: _: {
                    next = capped (delays.next * 2);
                    sum = delays.sum + delays.next;
                  })
                  {
                    next = capped delay;
                    sum = 0;
                  }
                  (builtins.genList (_: null) policy.count);
              delaysSeconds = if backoff == "fixed" then policy.count * delay else exponential.sum;
            in
            assert pkgs.lib.assertMsg (builtins.elem backoff [
              "fixed"
              "exponential"
            ]) "${file}: retries' backoff, ${backoff}, is neither fixed nor exponential";
            (policy.count + 1) * limit + delaysSeconds;
          nextestLimitSeconds =
            let
              overrides = nextestDefault.overrides or [ ];
              nameOf = override: "the override for ${override.filter or "a platform"}";
              overridesWith = name: builtins.filter (override: override ? ${name}) overrides;
              limitOf = override: slowTimeoutLimitSeconds (nameOf override) override.slow-timeout;
              profileTimeout = nextestDefault.slow-timeout or null;
              limit = longest (
                [ (slowTimeoutLimitSeconds "profile.default" profileTimeout) ]
                ++ map limitOf (overridesWith "slow-timeout")
              );
              retried = override: retriedSeconds (nameOf override) limit override.retries;
            in
            longest (
              [ (retriedSeconds "profile.default" limit (nextestDefault.retries or 0)) ]
              ++ map retried (overridesWith "retries")
            );
          mutantsRunDefaultProfile = pkgs.lib.assertMsg (builtins.elem "--profile=default" (
            mutantsConfig.additional_cargo_test_args or [ ]
          )) ".cargo/mutants.toml: additional_cargo_test_args doesn't pin --profile=default";
          mutantsPassNoNextestConfig =
            let
              cargoArgs = mutantsConfig.additional_cargo_args or [ ];
              testArgs = mutantsConfig.additional_cargo_test_args or [ ];
              passed = cargoArgs ++ testArgs;
              options = "--(retries|config-file|tool-config-file)(=.*)?";
              found = builtins.filter (arg: builtins.match options arg != null) passed;
            in
            pkgs.lib.assertMsg (
              found == [ ]
            ) ".cargo/mutants.toml: ${builtins.head found} changes the config the check reads";
          testStartSecondsMax = 60;
          mutantTimeoutOutlastsNextest =
            pkgs.lib.assertMsg (mutantTimeoutSeconds > testStartSecondsMax + nextestLimitSeconds)
              (
                ".cargo/mutants.toml: minimum_test_timeout, ${toString mutantTimeoutSeconds}s, "
                + "is not above the ${toString testStartSecondsMax}s a test may wait to start "
                + "and the ${toString nextestLimitSeconds}s that .config/nextest.toml gives it"
              );

          lineWidth = import ./nix/line-width.nix { inherit pkgs width; };

          lineWidthCheck =
            pkgs.runCommand "scaffold-line-width"
              {
                nativeBuildInputs = [
                  lineWidth
                  pkgs.findutils
                ];
                src = pkgs.lib.fileset.toSource {
                  root = ./.;
                  fileset = pkgs.lib.fileset.difference ./. ./fuzz/corpus;
                };
              }
              ''
                cd "$src"
                find . -type f -print0 | xargs --null line-width
                touch "$out"
              '';

          vulnixWhitelist =
            let
              inherit (pkgs) lib;
              entries = builtins.fromTOML (builtins.readFile ./vulnix.toml);
              listOf =
                matches: values:
                builtins.isList values
                && values != [ ]
                && lib.all (value: builtins.isString value && matches value) values;
              right =
                entry:
                builtins.isAttrs entry
                &&
                  builtins.attrNames entry == [
                    "comment"
                    "cve"
                    "until"
                  ]
                && listOf (cve: builtins.match "CVE-[0-9]{4}-[0-9]{4,}" cve != null) entry.cve
                && listOf (line: builtins.match "[[:space:]]*" line == null) entry.comment
                && builtins.isString entry.until
                && builtins.match "[0-9]{4}-[0-9]{2}-[0-9]{2}" entry.until != null;
              wrong = lib.filterAttrs (_: entry: !right entry) entries;
            in
            assert lib.assertMsg (wrong == { }) (
              "vulnix.toml: these need CVE ids in cve, a YYYY-MM-DD in until and lines in comment, "
              + "and nothing else: "
              + toString (builtins.attrNames wrong)
            );
            pkgs.runCommand "scaffold-vulnix-whitelist" { } ''
              latest=$(date --utc --date 'today + 6 months' +%F)
              check_until() {
                if [ "$(date --utc --date "$2" +%F 2>/dev/null)" != "$2" ]; then
                  echo "vulnix.toml: $1's until, $2, is no day of the calendar" >&2
                  exit 1
                fi
                if [[ "$2" > "$latest" ]]; then
                  echo "vulnix.toml: $1's until, $2, is past $latest, 6 months from today" >&2
                  exit 1
                fi
              }
              ${lib.concatStrings (
                lib.mapAttrsToList (name: entry: ''
                  check_until ${lib.escapeShellArg name} ${lib.escapeShellArg entry.until}
                '') entries
              )}
              touch "$out"
            '';

          selectExpressionsAreOneValue =
            pkgs.runCommand "scaffold-select-expressions"
              {
                nativeBuildInputs = [ pkgs.gnugrep ];
                src = pkgs.lib.fileset.toSource {
                  root = ./.;
                  fileset = pkgs.lib.fileset.fileFilter (file: file.hasExt "rs") ./.;
                };
              }
              ''
                cd "$src"
                status=0
                found="$(grep --recursive --files-with-matches --null-data --perl-regexp \
                  'select_expression\s*=\s*\(' .)" || status=$?
                case "$status" in
                  0)
                    printf '%s\n' "$found" >&2
                    echo "a select_expression is one value: give each column a field of its own" >&2
                    exit 1
                    ;;
                  1) ;;
                  *) exit "$status" ;;
                esac
                touch "$out"
              '';

          attestedLastRelease =
            let
              parsed = builtins.fromTOML (builtins.readFile ./.config/migrations-last-release.toml);
              names = parsed.migrations or null;
            in
            assert pkgs.lib.assertMsg (
              builtins.attrNames parsed == [ "migrations" ]
              && builtins.isList names
              && pkgs.lib.all (name: builtins.isString name && name != "") names
            ) ".config/migrations-last-release.toml: expected migrations = [ \"...\" ]";
            names;

          migrations =
            pkgs.runCommand "scaffold-migrations"
              {
                nativeBuildInputs = [
                  (postgres.cluster { directory = ''"$NIX_BUILD_TOP/postgres"''; })
                  pkgs.diesel-cli
                  pkgs.gawk
                  postgres.postgresql
                ];
                src = pkgs.lib.fileset.toSource {
                  root = ./.;
                  fileset = pkgs.lib.fileset.unions [
                    ./.config/migrations-last-release.toml
                    ./database/src/schema.rs
                    ./diesel.toml
                    ./migrations
                  ];
                };

                __darwinAllowLocalNetworking = true;
              }
              ''
                cd "$src"

                trap 'postgres-cluster stop' EXIT
                postgres-cluster start
                DATABASE_URL="$(postgres-cluster url)"
                export DATABASE_URL

                dump() {
                  pg_dump --schema-only --restrict-key=check \
                    --exclude-table=__diesel_schema_migrations "$DATABASE_URL"
                }

                catalog() {
                  psql "$DATABASE_URL" --no-psqlrc --quiet --tuples-only --no-align \
                    --field-separator=$'\t' --set=ON_ERROR_STOP=1 <<'SQL'
                  CREATE FUNCTION pg_temp.domain_rejects_null(type_oid oid) RETURNS boolean
                    LANGUAGE plpgsql AS $$
                  DECLARE
                    schema_name name;
                    type_name name;
                    base oid;
                  BEGIN
                    SELECT n.nspname, t.typname, t.typbasetype
                      INTO schema_name, type_name, base
                      FROM pg_type t
                      JOIN pg_namespace n ON n.oid = t.typnamespace
                     WHERE t.oid = type_oid;
                    IF base IS NULL OR base = 0 THEN
                      RETURN FALSE;
                    END IF;
                    EXECUTE format('SELECT NULL::%I.%I', schema_name, type_name);
                    RETURN FALSE;
                  EXCEPTION
                    WHEN not_null_violation OR check_violation THEN
                      RETURN TRUE;
                  END
                  $$;
                  SELECT 'rel', c.oid, n.nspname, c.relname, c.relkind
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                   WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f', 'c')
                     AND c.relname <> '__diesel_schema_migrations'
                     AND n.nspname !~ '^pg_'
                     AND n.nspname <> 'information_schema';
                  SELECT 'att', a.attrelid, a.attnum, n.nspname, c.relname, c.relkind,
                         a.attname, a.atttypid, a.atttypmod, a.attcollation, a.attnotnull,
                         a.attidentity, a.attgenerated, pg_temp.domain_rejects_null(a.atttypid)
                    FROM pg_attribute a
                    JOIN pg_class c ON c.oid = a.attrelid
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                   WHERE a.attnum > 0
                     AND NOT a.attisdropped
                     AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'c')
                     AND c.relname <> '__diesel_schema_migrations'
                     AND n.nspname !~ '^pg_'
                     AND n.nspname <> 'information_schema';
                  SELECT 'typ', t.oid, n.nspname, t.typname, t.typtype, t.typnotnull
                    FROM pg_type t
                    JOIN pg_namespace n ON n.oid = t.typnamespace
                   WHERE t.typtype IN ('c', 'd', 'e', 'r', 'm')
                     AND (t.typrelid = 0 OR EXISTS (
                       SELECT 1 FROM pg_class c WHERE c.oid = t.typrelid AND c.relkind = 'c'
                     ))
                     AND n.nspname !~ '^pg_'
                     AND n.nspname <> 'information_schema';
                  SELECT 'enm', e.oid, e.enumtypid, n.nspname, t.typname, e.enumlabel
                    FROM pg_enum e
                    JOIN pg_type t ON t.oid = e.enumtypid
                    JOIN pg_namespace n ON n.oid = t.typnamespace
                   WHERE n.nspname !~ '^pg_'
                     AND n.nspname <> 'information_schema';
                  SELECT 'prc', p.oid, n.nspname, p.proname,
                         pg_get_function_identity_arguments(p.oid), p.prorettype,
                         CASE WHEN p.prokind IN ('f', 'p', 'w')
                           THEN md5(pg_get_functiondef(p.oid))
                           ELSE '''
                         END
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                   WHERE n.nspname !~ '^pg_'
                     AND n.nspname <> 'information_schema';
                  SELECT 'trg', t.oid, t.tgrelid, n.nspname, c.relname, t.tgname,
                         t.tgenabled, md5(pg_get_triggerdef(t.oid))
                    FROM pg_trigger t
                    JOIN pg_class c ON c.oid = t.tgrelid
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                   WHERE NOT t.tgisinternal
                     AND n.nspname !~ '^pg_'
                     AND n.nspname <> 'information_schema';
                  SELECT 'idx', i.indexrelid, i.indrelid, n.nspname, c.relname, ic.relname,
                         i.indisunique
                    FROM pg_index i
                    JOIN pg_class c ON c.oid = i.indrelid
                    JOIN pg_class ic ON ic.oid = i.indexrelid
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                   WHERE c.relname <> '__diesel_schema_migrations'
                     AND n.nspname !~ '^pg_'
                     AND n.nspname <> 'information_schema';
                  SELECT 'con', con.oid,
                         CASE WHEN con.conrelid <> 0 THEN 'rel' ELSE 'typ' END,
                         CASE WHEN con.conrelid <> 0 THEN con.conrelid ELSE con.contypid END,
                         n.nspname,
                         CASE WHEN con.conrelid <> 0 THEN c.relname ELSE t.typname END,
                         con.conname, con.contype
                    FROM pg_constraint con
                    JOIN pg_namespace n ON n.oid = con.connamespace
                    LEFT JOIN pg_class c ON c.oid = con.conrelid
                    LEFT JOIN pg_type t ON t.oid = con.contypid
                   WHERE con.contype IN ('c', 'f', 'p', 'u', 'x', 'n')
                     AND (c.relname IS NULL OR c.relname <> '__diesel_schema_migrations')
                     AND n.nspname !~ '^pg_'
                     AND n.nspname <> 'information_schema';
                SQL
                }

                declare -A attested=()
                ${pkgs.lib.concatMapStringsSep "\n                " (
                  name: "attested[${pkgs.lib.escapeShellArg name}]=1"
                ) attestedLastRelease}

                shopt -s nullglob

                one_at_a_time="$NIX_BUILD_TOP/one-at-a-time"
                mkdir "$one_at_a_time"
                names=()
                declare -A seen=()
                for migration in migrations/*; do
                  name="$(basename "$migration")"
                  names+=("$name")
                  seen["$name"]=1
                  dump > "$NIX_BUILD_TOP/before-$name"
                  catalog > "$NIX_BUILD_TOP/catalog-before-$name"
                  ln -s "$src/$migration" "$one_at_a_time/"
                  diesel migration run --migration-dir "$one_at_a_time"
                  catalog > "$NIX_BUILD_TOP/catalog-after-$name"
                  is_attested=0
                  if [ -n "''${attested["$name"]:-}" ]; then
                    is_attested=1
                  fi
                  gawk --assign migration="$name" --assign attested="$is_attested" \
                    --file ${./nix/migrations-catalog.awk} \
                    "$NIX_BUILD_TOP/catalog-before-$name" "$NIX_BUILD_TOP/catalog-after-$name"
                done

                for name in "''${!attested[@]}"; do
                  if [ -z "''${seen["$name"]:-}" ]; then
                    echo "$name in .config/migrations-last-release.toml names no migration" >&2
                    exit 1
                  fi
                done

                for ((index = ''${#names[@]} - 1; index >= 0; index--)); do
                  name="''${names[index]}"
                  diesel migration revert --number=1 --migration-dir "$one_at_a_time"
                  dump > "$NIX_BUILD_TOP/reverted"
                  if ! diff -u "$NIX_BUILD_TOP/before-$name" "$NIX_BUILD_TOP/reverted"; then
                    echo "the down.sql of $name left behind what the diff above shows" >&2
                    exit 1
                  fi
                done

                diesel migration run

                if ! postgres-cluster start; then
                  echo "a migration changed a setting that postgres-cluster start reads back" >&2
                  exit 1
                fi

                defaults="$(psql "$DATABASE_URL" --no-psqlrc --tuples-only --no-align --command "
                  SELECT format('the column %s.%I', c.oid::regclass, a.attname)
                    FROM pg_attrdef d
                    JOIN pg_attribute a ON (a.attrelid, a.attnum) = (d.adrelid, d.adnum)
                    JOIN pg_class c ON c.oid = d.adrelid
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                   WHERE a.attgenerated = '''
                     AND c.relname <> '__diesel_schema_migrations'
                     AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                  UNION ALL
                  SELECT format('the column %s.%I, GENERATED BY DEFAULT',
                                c.oid::regclass, a.attname)
                    FROM pg_attribute a
                    JOIN pg_class c ON c.oid = a.attrelid
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                   WHERE a.attidentity = 'd'
                     AND NOT a.attisdropped
                     AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                  UNION ALL
                  SELECT format('the domain %s', t.oid::regtype)
                    FROM pg_type t
                    JOIN pg_namespace n ON n.oid = t.typnamespace
                   WHERE t.typtype = 'd'
                     AND t.typdefault IS NOT NULL
                     AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                   ORDER BY 1")"
                if [ -n "$defaults" ]; then
                  echo "$defaults" >&2
                  echo "each has a default, and the migrations give none:" \
                    "the code writes each value" >&2
                  exit 1
                fi

                first_normal_object_id=16384
                commented="$(psql "$DATABASE_URL" --no-psqlrc --tuples-only --no-align --command "
                  SELECT pg_describe_object(d.classoid, d.objoid, d.objsubid)
                    FROM pg_description d
                   WHERE d.objoid >= $first_normal_object_id
                  UNION ALL
                  SELECT pg_describe_object(s.classoid, s.objoid, 0)
                    FROM pg_shdescription s
                   WHERE s.objoid >= $first_normal_object_id
                   ORDER BY 1")"
                if [ -n "$commented" ]; then
                  echo "$commented" >&2
                  echo "each has a COMMENT ON: say it in a name, a type or a check" >&2
                  exit 1
                fi

                diesel print-schema > "$NIX_BUILD_TOP/schema.rs"
                if ! diff -u database/src/schema.rs "$NIX_BUILD_TOP/schema.rs"; then
                  echo "database/src/schema.rs isn't what the migrations make: run dev schema" >&2
                  exit 1
                fi

                touch "$out"
              '';

          testPostgresCheck = import ./nix/test-postgres-check.nix {
            inherit pkgs postgres sandboxTestPostgres;
          };

          dev = import ./nix/dev {
            inherit
              pkgs
              toolchain
              buildTools
              clippyRun
              clippyFuzzRun
              clippyGated
              isolatedCrates
              testRun
              doctestLimit
              onTestPostgres
              postgres
              testPostgres
              lineWidth
              ;
            testTools = common.nativeCheckInputs;
          };
        in
        {
          packages = {
            inherit dev scaffold;
            default = scaffold;
          }
          // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux { inherit image; };

          checks =
            assert mutantTimeoutOutlastsNextest;
            assert mutantsRunDefaultProfile;
            assert mutantsPassNoNextestConfig;
            {
              inherit
                clippy
                fmtRust
                fmtNix
                fmtProto
                migrations
                ;
              lineWidth = lineWidthCheck;
              inherit selectExpressionsAreOneValue testOnlyQueries vulnixWhitelist;
              testPostgres = testPostgresCheck;
            };

          formatter = pkgs.writeShellApplication {
            name = "scaffold-fmt";
            text = ''
              args=()
              for arg in "$@"; do
                case "$arg" in
                  --check) args=(--check) ;;
                  .) ;;
                  -*)
                    echo "nix fmt: unknown option '$arg'" >&2
                    exit 2
                    ;;
                  *) echo "nix fmt: ignored '$arg', as dev fmt formats the whole tree" >&2 ;;
                esac
              done
              exec ${pkgs.lib.getExe dev} fmt "''${args[@]}"
            '';
          };

          shell = pkgs.mkShell {
            packages = buildTools ++ [
              dev
              pkgs.cargo-nextest
              pkgs.diesel-cli
              pkgs.grpcurl
              postgres.postgresql
            ];

            shellHook = ''
              rust="$(rustc --version | cut -d' ' -f2)"
              echo "scaffold: rust $rust; run 'dev help' for the command set" >&2
            '';
          };
        };

      bySystem = nixpkgs.lib.genAttrs systems build;
    in
    {
      devShells = nixpkgs.lib.mapAttrs (_: built: { default = built.shell; }) bySystem;

      packages = nixpkgs.lib.mapAttrs (_: built: built.packages) bySystem;

      checks = nixpkgs.lib.mapAttrs (_: built: built.checks) bySystem;

      formatter = nixpkgs.lib.mapAttrs (_: built: built.formatter) bySystem;
    };
}
