{ pkgs, postgres }:
{ directory }:
pkgs.writeShellApplication {
  name = "test-postgres";
  runtimeInputs = [
    (postgres.cluster {
      inherit directory;
      reach = postgres.socket;
      database = "postgres";
      settings = {
        fsync = "off";
        synchronous_commit = "off";
        full_page_writes = "off";

        max_connections = "4000";

        dynamic_shared_memory_type = "mmap";
      };
    })
    postgres.postgresql
    pkgs.coreutils
    pkgs.diesel-cli
    pkgs.findutils
    pkgs.flock
  ];
  inheritPath = false;
  text = ''
    umask 077

    lock_wait_seconds_max=120

    template_count_max=8

    backend_wait_tenths_max=10

    export PGREQUIREAUTH=none

    take_lock() {
      exec 9> "$1/lock"
      if ! flock --timeout "$lock_wait_seconds_max" 9; then
        echo "another run has held $1/lock for $lock_wait_seconds_max seconds" >&2
        exit 1
      fi
    }

    sql() {
      psql --no-psqlrc --tuples-only --no-align --quiet --set=ON_ERROR_STOP=1 \
        --dbname="$(postgres-cluster url)" --command="$1"
    }

    migrations_copy() {
      copy="$(mktemp -d "$1/migrations.XXXXXX")"
      find migrations -type f ! -name .diesel_lock \
        -exec cp --parents --target-directory="$copy" {} +
    }

    migrations_hash() {
      find migrations -type f -print0 |
        LC_ALL=C sort --zero-terminated |
        xargs --null --no-run-if-empty sha256sum |
        sha256sum |
        cut --characters=1-32
    }

    drop_all_but_newest() {
      sql "SELECT datname FROM pg_database WHERE starts_with(datname::text, '$1')
           ORDER BY oid DESC OFFSET $2" |
        while read -r name; do
          sql "DROP DATABASE $name WITH (FORCE)"
        done
    }

    template_build() {
      building="test_building_$1"
      sql "CREATE DATABASE $building TEMPLATE template0"
      diesel migration run --database-url "$(postgres-cluster url "$building")" \
        --migration-dir "$2" > /dev/null
      sql "ALTER DATABASE $building ALLOW_CONNECTIONS false"
      sql "ALTER DATABASE $building RENAME TO test_template_$1"
    }

    up() {
      directory="$(postgres-cluster directory)"
      take_lock "$directory"

      rm -rf "$directory"/data.* "$directory"/migrations.*

      : > "$directory/log"

      postgres-cluster start 9>&- > /dev/null

      drop_all_but_newest test_building_ 0

      migrations_copy "$directory"

      hash="$(cd "$copy" && migrations_hash)"
      if [[ ! "$hash" =~ ^[0-9a-f]{32}$ ]]; then
        echo "the hash of migrations/ is '$hash', where database::testing takes 32 hex digits" >&2
        exit 1
      fi
      exists="$(sql "SELECT 1 FROM pg_database WHERE datname = 'test_template_$hash'")"
      if [ "$exists" != 1 ]; then
        template_build "$hash" "$copy/migrations"
        drop_all_but_newest test_template_ "$template_count_max"
      fi
      rm -rf "$copy"

      postgres-cluster url "test_template_$hash"
    }

    ssi_check() {
      for ((tenth = 0; tenth < backend_wait_tenths_max; tenth++)); do
        backends="$(sql "SELECT count(*) FROM pg_stat_activity
                         WHERE backend_type = 'client backend' AND pid <> pg_backend_pid()")"
        if [ "$backends" = 0 ]; then
          break
        fi
        sleep 0.1
      done

      used="$(sql "SELECT blks_zeroed + blks_hit + blks_read + blks_written
                   FROM pg_stat_slru WHERE name = 'serializable'")"
      if [ -z "$used" ]; then
        echo "pg_stat_slru has no row named serializable, so nothing can see SSI run out" >&2
        exit 1
      fi
      if [ "$used" != 0 ]; then
        sql "SELECT pg_stat_reset_slru('serializable')" > /dev/null
        echo "SSI's bookkeeping ran out since the last check, so a test can have failed" >&2
        echo "because of another's. Raise max_connections in nix/test-postgres.nix, or find" >&2
        echo "what holds a serializable transaction open while the others commit." >&2
        exit 1
      fi
    }

    remove() {
      directory="$(postgres-cluster directory)"
      take_lock "$directory"
      postgres-cluster stop 9>&-
      if [ -d "$directory/data" ]; then
        mv --no-target-directory "$directory/data" "$directory/data.removed"
      fi
      find "$directory" -mindepth 1 -maxdepth 1 ! -name lock -exec rm -rf {} +
    }

    case "$#:$*" in
      1:up) up ;;
      1:ssi-check) ssi_check ;;
      1:remove) remove ;;
      *)
        echo "usage: test-postgres up|ssi-check|remove" >&2
        exit 2
        ;;
    esac
  '';
}
