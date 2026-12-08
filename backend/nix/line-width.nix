{ pkgs, width }:
pkgs.writeShellApplication {
  name = "line-width";
  runtimeInputs = [
    pkgs.gawk
    pkgs.gnugrep
  ];
  text = ''
    text=()
    for file in "$@"; do
      status=0
      grep --quiet --binary-files=without-match "" -- "$file" || status=$?
      case "$status" in
        0) text+=("$file") ;;
        1) ;;
        *) exit "$status" ;;
      esac
    done

    if [ "''${#text[@]}" -eq 0 ]; then
      exit 0
    fi

    if ! LC_ALL=C awk -v width=${toString width} '
      FILENAME ~ /(^|\/)\.env$/ && /^[A-Z_][A-Z0-9_]*=/ { next }
      {
        line = $0
        gsub(/[\200-\277]/, "", line)
        if (length(line) > width) {
          printf "%s:%d: %d characters, more than %d\n", FILENAME, FNR, length(line), width
          over = 1
        }
      }
      END { exit over }
    ' "''${text[@]}"; then
      echo "each line above is more than ${toString width} characters: break it by hand" >&2
      exit 1
    fi
  '';
}
