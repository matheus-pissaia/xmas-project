{ pkgs }:
let
  seen = pkgs.writeText "test-only-queries-seen.jq" ''
    select(.reason == "compiler-message") | .message
    | if .code.code == "unfulfilled_lint_expectations" then
        .children[].message | capture("^test-only-queries (?<id>[0-9]+)$") | "exists\t\(.id)"
      elif .code.code == "deprecated" then
        (.message | capture(": test-only-queries (?<id>[0-9]+)$")) as $probe
        | .spans[] | select(.is_primary)
        | "use\t\($probe.id)\t\(.file_name)\t\(.line_start)"
      else empty end
  '';
  errors = pkgs.writeText "test-only-queries-errors.jq" ''
    select(.reason == "compiler-message" and .message.level == "error") | .message.rendered
  '';
  unused = pkgs.writeText "test-only-queries-unused.awk" ''
    FILENAME == ARGV[1] { file[$1] = $2; start[$1] = $3; end[$1] = $4; next }
    FILENAME == ARGV[2] { impls++; at[impls] = $1; from[impls] = $2; head[impls] = $3
      to[impls] = $4; next }
    $1 == "exists" { exists[$2] = 1; next }
    $1 == "use" { uses++; id[uses] = $2; in_file[uses] = $3; line[uses] = $4 }
    END {
      for (use = 1; use <= uses; use++) {
        for (impl = 1; impl <= impls; impl++) {
          if (in_file[use] == at[impl] && line[use] >= from[impl] && line[use] <= head[impl]) {
            own[impl, id[use]] = 1
          }
        }
      }
      for (use = 1; use <= uses; use++) {
        item = id[use]
        if (in_file[use] == file[item] && line[use] >= start[item] && line[use] <= end[item]) {
          continue
        }
        counts = 1
        for (impl = 1; impl <= impls; impl++) {
          if (in_file[use] == at[impl] && line[use] >= from[impl] && line[use] <= to[impl] \
            && (impl, item) in own) {
            counts = 0
          }
        }
        if (counts) {
          used[item] = 1
        }
      }
      for (item in exists) {
        if (!(item in used)) {
          print "item\t" item
          for (impl = 1; impl <= impls; impl++) {
            if ((impl, item) in own && !(impl in out)) {
              out[impl] = 1
              print "impl\t" at[impl] "\t" from[impl]
            }
          }
        }
      }
    }
  '';
in
pkgs.writeShellApplication {
  name = "test-only-queries";
  runtimeInputs = [
    pkgs.coreutils
    pkgs.findutils
    pkgs.gawk
    pkgs.gnused
    pkgs.jq
  ];
  text = ''
    if [ "$#" -ne 0 ]; then
      echo "usage: test-only-queries, from the root of a copy of the workspace" >&2
      exit 2
    fi
    for file in database/src/queries.rs src/lib.rs; do
      if [ ! -f "$file" ]; then
        echo "test-only-queries: there is no $file here: run it from the root of the workspace" >&2
        exit 2
      fi
    done

    work="$(mktemp --directory)"
    trap 'rm -rf -- "$work"' EXIT

    cat >> database/src/queries.rs <<'EOF'

    #[derive(Debug)]
    pub struct TestOnlyQueriesCanaryRow;

    impl TestOnlyQueriesCanaryRow {
        fn new() -> Self {
            TestOnlyQueriesCanaryRow
        }
    }

    pub fn test_only_queries_canary() -> TestOnlyQueriesCanaryRow {
        TestOnlyQueriesCanaryRow::new()
    }

    #[cfg(feature = "testing")]
    pub fn test_only_queries_gated_canary() {}

    pub fn test_only_queries_used_canary() {}
    EOF
    cat >> src/lib.rs <<'EOF'

    const _: fn() = database::queries::test_only_queries_used_canary;
    EOF

    mapfile -t files < <(
      find database/src \
        \( -path database/src/queries.rs -o -path 'database/src/queries/*.rs' \) -type f |
        LC_ALL=C sort
    )
    wait "$!"
    touch "$work/items" "$work/impls"
    for file in "''${files[@]}"; do
      last="$(wc --lines < "$work/items")"
      gawk --file ${./test-only-queries.awk} -v file="$file" -v items="$work/items" \
        -v impls="$work/impls" -v last="$last" "$file" > "$work/probed"
      cat "$work/probed" > "$file"
    done

    items="$(wc --lines < "$work/items")"
    touch "$work/found"
    round=1
    while :; do
      if [ "$round" -gt "$((items + 1))" ]; then
        echo "test-only-queries: $round checks, for $items items" >&2
        exit 1
      fi
      status=0
      cargo check --locked --release --workspace --lib --bins --message-format=json \
        > "$work/messages" || status=$?
      if [ "$status" -ne 0 ]; then
        jq --raw-output --from-file ${errors} "$work/messages" >&2
        if [ "$round" -gt 1 ]; then
          echo "test-only-queries: the workspace fails without an item it took out, which" \
            "something uses that the compiler doesn't warn of: see above" >&2
        fi
        exit "$status"
      fi
      jq --raw-output --from-file ${seen} "$work/messages" > "$work/seen"
      if [ "$round" -eq 1 ]; then
        cp "$work/seen" "$work/first"
      fi

      gawk --field-separator '\t' --file ${unused} "$work/items" "$work/impls" "$work/seen" \
        > "$work/unused"
      if [ ! -s "$work/unused" ]; then
        break
      fi
      gawk --field-separator '\t' '$1 == "item" { print $2 }' "$work/unused" >> "$work/found"

      while IFS=$'\t' read -r kind first second; do
        if [ "$kind" = item ]; then
          IFS=$'\t' read -r _ file start _ < <(gawk -v id="$first" '$1 == id' "$work/items")
          line=$((start - 2))
          want="#[deprecated = \"test-only-queries $first\"]"
        else
          file="$first"
          line=$((second - 1))
          want="#[cfg(all())]"
        fi
        if [ "$(sed --quiet "''${line}p" "$file")" != "$want" ]; then
          echo "test-only-queries: $file:$line isn't $want" >&2
          exit 1
        fi
        sed --in-place "''${line}s/.*/#[cfg(any())]/" "$file"
      done < "$work/unused"
      round=$((round + 1))
    done

    gawk --field-separator '\t' '
      FILENAME == ARGV[1] { found[$1] = 1; next }
      FILENAME == ARGV[2] { if ($1 == "exists") { there[$2] = 1 }; next }
      { printf "%s\t%s\t%d\t%s\t%s\n", $1, $2, $5, $6, ($1 in there) ($1 in found) }
    ' "$work/found" "$work/first" "$work/items" > "$work/report"

    canaries=(
      "struct TestOnlyQueriesCanaryRow:11"
      "fn test_only_queries_canary:11"
      "fn test_only_queries_gated_canary:00"
      "fn test_only_queries_used_canary:10"
    )
    status=0
    for canary in "''${canaries[@]}"; do
      item="''${canary%:*}"
      want="''${canary##*:}"
      got="$(gawk --field-separator '\t' -v item="$item" '$4 == item { print $5 }' "$work/report")"
      if [ "$got" != "$want" ]; then
        echo "test-only-queries: the canary $item is \"$got\" and not \"$want\" (there, found)," \
          "so the compiler doesn't say what this reads" >&2
        status=1
      fi
    done
    if [ "$status" -ne 0 ]; then
      exit 1
    fi

    gawk --field-separator '\t' '
      $5 == "11" && $4 !~ / (TestOnlyQueriesCanaryRow|test_only_queries_[a-z_]*canary)$/ {
        printf "%s:%d: %s\n", $2, $3, $4
        found = 1
      }
      END { exit found }
    ' "$work/report" >&2 || {
      echo "only the tests use each above: put it behind #[cfg(feature = \"testing\")]" >&2
      exit 1
    }
  '';
}
