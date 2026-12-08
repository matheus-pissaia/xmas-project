{
  pkgs,
  buildTools,
  testTools,
  onTestPostgres,
  localTestPostgres,
  ...
}:
{
  name = "mutants";
  usage = "[args...]";
  help = "cargo mutants on nextest; --in-diff <file> takes only the lines of a diff";
  tools =
    buildTools
    ++ testTools
    ++ [
      localTestPostgres
      pkgs.cargo-mutants
      pkgs.git
    ];
  text = ''
    refuse() {
      echo "dev mutants: $1 is refused, as the flake checks .cargo/mutants.toml's timeout" >&2
      exit 2
    }
    refuse_nextest() {
      case "$1" in
        --retries | --retries=* | --config-file | --config-file=* | --tool-config-file \
          | --tool-config-file=*)
          refuse "$1"
          ;;
      esac
    }

    to_nextest=false
    previous=
    for arg in "$@"; do
      refuse_nextest "$arg"
      if [ "$to_nextest" = false ]; then
        case "$arg" in
          --) to_nextest=true ;;
          -t | -t* | --timeout | --timeout=* | --minimum-test-timeout | --minimum-test-timeout=* \
            | --config | --config=* | --no-config | --baseline=skip)
            refuse "$arg"
            ;;
          skip) if [ "$previous" = --baseline ]; then refuse "--baseline skip"; fi ;;
          --cargo-test-arg=*) refuse_nextest "''${arg#--cargo-test-arg=}" ;;
          --cargo-arg=*) refuse_nextest "''${arg#--cargo-arg=}" ;;
          -C?*)
            value="''${arg#-C}"
            refuse_nextest "''${value#=}"
            ;;
        esac
      fi
      previous="$arg"
    done
    for variable in CARGO_MUTANTS_MINIMUM_TEST_TIMEOUT NEXTEST_RETRIES; do
      if [ -n "''${!variable+set}" ]; then
        refuse "$variable"
      fi
    done

    root="$PWD"
    ${onTestPostgres ''(cd "$OLDPWD" && cargo mutants --dir "$root" --workspace "$@")''}
  '';
}
