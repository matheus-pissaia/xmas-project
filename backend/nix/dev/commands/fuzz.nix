{ pkgs, buildTools, ... }:
{
  name = "fuzz";
  usage = "<target | all> [-merge=1 | libFuzzer args...]";
  help = "libFuzzer from fuzz/corpus; -merge=1 adds what earlier runs found to the corpus";
  tools = buildTools ++ [
    pkgs.cargo-fuzz
    pkgs.git
  ];
  text = ''
    shopt -s nullglob
    targets=()
    for file in fuzz/fuzz_targets/*.rs; do
      name="''${file##*/}"
      targets+=("''${name%.rs}")
    done
    if [ "''${#targets[@]}" -eq 0 ]; then
      echo "dev fuzz: fuzz/fuzz_targets holds no target" >&2
      exit 1
    fi

    usage() {
      echo "usage: dev fuzz <target | all> [-merge=1 | libFuzzer args...]" >&2
      echo "where a target is one of:" >&2
      printf '  %s\n' "''${targets[@]}" >&2
      exit 2
    }

    if [ "$#" -eq 0 ]; then
      usage
    fi
    chosen="$1"
    shift

    fuzz() {
      local target="$1" corpus found merge=false arg
      local -a limits=(-max_len=8192 -timeout=10 -rss_limit_mb=4096)
      shift
      corpus="fuzz/corpus/$target"
      found="target/fuzz/corpus/$target"
      if [ ! -d "$corpus" ]; then
        echo "dev fuzz: $corpus does not exist" >&2
        exit 1
      fi
      mkdir --parents "$found"
      for arg in "$@"; do
        case "$arg" in
          -merge=1)
            merge=true
            ;;
          -merge=*)
            echo "dev fuzz: use -merge=1 to merge into $corpus, not $arg" >&2
            exit 2
            ;;
        esac
      done
      if [ "$merge" = true ]; then
        set -- "$corpus" "$found" -- "''${limits[@]}" "$@"
      else
        set -- "$found" "$corpus" -- "''${limits[@]}" "$@"
      fi
      cargo fuzz run --features libfuzzer "$target" "$@"
    }

    if [ "$chosen" = all ]; then
      failed=()
      for target in "''${targets[@]}"; do
        fuzz "$target" "$@" || failed+=("$target")
      done
      if [ "''${#failed[@]}" -ne 0 ]; then
        echo "dev fuzz: these targets failed: ''${failed[*]}" >&2
        exit 1
      fi
      exit 0
    fi

    for target in "''${targets[@]}"; do
      if [ "$target" = "$chosen" ]; then
        fuzz "$target" "$@"
        exit
      fi
    done
    echo "dev fuzz: $chosen is no target" >&2
    usage
  '';
}
