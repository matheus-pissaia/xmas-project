{
  pkgs,
  toolchain,
  buildTools,
  clippyRun,
  clippyFuzzRun,
  clippyGated,
  isolatedCrates,
  testRun,
  doctestLimit,
  testTools,
  onTestPostgres,
  postgres,
  testPostgres,
  lineWidth,
}:
let
  inherit (pkgs) lib;

  localPostgres = postgres.cluster { directory = ''"$PWD/.postgres"''; };

  localTestPostgres = testPostgres {
    directory = ''"${
      if pkgs.stdenv.hostPlatform.isDarwin then "/tmp" else "/dev/shm"
    }/scaffold-test-$(id -u)-$(printf '%s' "$PWD" | cksum | cut --delimiter=' ' --fields=1)"'';
  };

  records = map (
    file:
    import (./commands + "/${file}") {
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
        testTools
        onTestPostgres
        postgres
        localPostgres
        localTestPostgres
        lineWidth
        ;
    }
  ) (builtins.attrNames (builtins.readDir ./commands));

  program =
    record:
    lib.getExe (
      pkgs.writeShellApplication {
        name = "dev-${record.name}";
        runtimeInputs = record.tools;
        inheritPath = false;
        runtimeEnv = lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
          LIBRARY_PATH = "${lib.getLib pkgs.libiconv}/lib";
        };
        text = ''
          export PATH="$PATH:''${CARGO_HOME:-''${HOME:-}/.cargo}/bin"
          ${record.text}
        '';
      }
    );

  signature = record: "dev ${record.name} ${record.usage}";
  width = lib.foldl' lib.max 0 (map (record: lib.stringLength (signature record)) records);

  helpLines = lib.concatMapStringsSep "\n" (
    record:
    let
      format = lib.escapeShellArg "  %s%-${toString width}s%s  %s\\n";
      signatureArgument = lib.escapeShellArg (signature record);
      helpArgument = lib.escapeShellArg record.help;
    in
    "printf ${format} \"$cyan\" ${signatureArgument} \"$reset\" ${helpArgument}"
  ) records;

  dispatch = lib.concatMapStringsSep "\n" (record: ''
    ${record.name})
      ${lib.optionalString (record.usage == "") ''
        if [ "$#" -ne 0 ]; then
          error "dev ${record.name} takes no arguments"
          exit 2
        fi
      ''}
      enter_checkout
      exec ${program record} "$@"
      ;;
  '') records;
in
pkgs.writeShellApplication {
  name = "dev";
  meta.description = "scaffold build recipes on the flake-pinned toolchain";
  text = ''
    paint() {
      if [ -t "$1" ] && [ -z "''${NO_COLOR:-}" ]; then
        bold=$'\033[1m'
        cyan=$'\033[36m'
        red=$'\033[1;31m'
        reset=$'\033[0m'
      else
        bold=""
        cyan=""
        red=""
        reset=""
      fi
    }

    usage() {
      paint "$1"
      printf '%s%s%s\n\n' "$bold" 'dev: scaffold build recipes (pinned nix tooling)' "$reset"
      ${helpLines}
    }

    error() {
      paint 2
      printf '%sdev:%s %s\n' "$red" "$reset" "$1" >&2
    }

    enter_checkout() {
      root="$(${lib.getExe pkgs.git} rev-parse --show-toplevel 2>/dev/null)" || root=""
      if ! ${lib.getExe pkgs.gnugrep} --quiet --line-regexp 'name = "scaffold"' \
        "$root/Cargo.toml" 2>/dev/null; then
        error "run this inside the scaffold checkout"
        exit 2
      fi
      cd "$root"
    }

    cmd="''${1:-help}"
    shift || true

    case "$cmd" in
      help | -h | --help)
        usage 1
        ;;
      ${dispatch}
      *)
        error "unknown command $cmd"
        printf '\n' >&2
        usage 2 >&2
        exit 2
        ;;
    esac
  '';
}
