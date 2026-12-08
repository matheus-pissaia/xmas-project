{
  pkgs,
  buildTools,
  clippyRun,
  clippyFuzzRun,
  clippyGated,
  isolatedCrates,
  ...
}:
{
  name = "clippy";
  usage = "[args...]";
  help = "cargo clippy over every target, warnings denied";
  tools = buildTools ++ [
    pkgs.git
    pkgs.gnugrep
  ];
  text = ''
    trap 'rm -f "''${clippy_log:-}"' EXIT

    diagnostic_width=()
    if [ -t 2 ]; then
      if [ -z "''${NO_COLOR:-}" ]; then
        export CARGO_TERM_COLOR="''${CARGO_TERM_COLOR:-always}"
      fi
      columns="$(stty size <&2 | cut --delimiter=' ' --fields=2)" || columns=""
      case "$columns" in
        "" | 0 | *[!0-9]*) ;;
        *)
          export CARGO_TERM_PROGRESS_WHEN="''${CARGO_TERM_PROGRESS_WHEN:-always}"
          export CARGO_TERM_PROGRESS_WIDTH="''${CARGO_TERM_PROGRESS_WIDTH:-$columns}"
          diagnostic_width=(--diagnostic-width="$columns")
          ;;
      esac
    fi

    clippy() {
      cargo clippy --locked --release ${clippyRun} "$@" -- -D warnings "''${diagnostic_width[@]}"
    }

    clippy_isolated() {
      cargo clippy --locked --release -p "$1" --lib -- -D warnings "''${diagnostic_width[@]}"
    }

    clippy_fuzz() {
      cargo clippy --locked --release ${clippyFuzzRun} -- -D warnings "''${diagnostic_width[@]}"
    }

    ${clippyGated ''clippy "$@"''}

    if [ "$#" -eq 0 ]; then
      ${clippyGated "clippy_fuzz"}
      for crate in ${pkgs.lib.concatStringsSep " " isolatedCrates}; do
        ${clippyGated ''clippy_isolated "$crate"''}
      done
    fi
  '';
}
