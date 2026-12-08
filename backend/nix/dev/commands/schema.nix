{ pkgs, postgres, ... }:
{
  name = "schema";
  usage = "";
  help = "regenerate database/src/schema.rs from the migrations, rewriting it only if it changed";
  tools = [
    (postgres.cluster { directory = ''"$THROWAWAY_POSTGRES"''; })
    pkgs.coreutils
    pkgs.diesel-cli
    pkgs.diffutils
  ];
  text = ''
    unset POSTGRES_PORT

    THROWAWAY_POSTGRES="$(mktemp -d)"
    export THROWAWAY_POSTGRES
    candidate="$(mktemp database/src/.schema.rs.XXXXXX)"

    cleanup() {
      trap "" INT TERM HUP
      rm -f "$candidate"
      postgres-cluster stop
      rm -rf "$THROWAWAY_POSTGRES"
    }
    trap cleanup EXIT

    trap "" INT TERM HUP
    postgres-cluster start > /dev/null
    trap - INT TERM HUP

    DATABASE_URL="$(postgres-cluster url)"
    export DATABASE_URL
    diesel migration run > /dev/null

    diesel print-schema > "$candidate"
    if cmp --silent "$candidate" database/src/schema.rs; then
      echo "database/src/schema.rs is up to date"
    else
      chmod 644 "$candidate"
      mv "$candidate" database/src/schema.rs
      echo "database/src/schema.rs changed"
    fi
  '';
}
