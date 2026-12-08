{ pkgs }:
let
  inherit (pkgs) lib;

  postgresql = lib.getBin pkgs.postgresql_18;

  loopback = ''
    host=127.0.0.1
    password_file="$directory/password"
    password_args=(--pwfile="$password_file")

    auth=scram-sha-256
    require_auth="$auth"

    listen_options="-c listen_addresses=$host -c unix_socket_directories='''"

    port_first=10000
    port_count=20000
    port="''${POSTGRES_PORT:-}"
    if [ -z "$port" ]; then
      checksum="$(printf '%s' "$directory" | cksum)"
      port="$((port_first + ''${checksum%% *} % port_count))"
    fi

    if [[ ! "$port" =~ ^[1-9][0-9]{0,4}$ ]] || [ "$port" -gt 65535 ]; then
      echo "POSTGRES_PORT is not a port from 1 to 65535: $port" >&2
      exit 2
    fi

    ensure_password() {
      ensure_directory
      if [ ! -s "$password_file" ]; then
        if [ -d "$data" ]; then
          echo "$data was made with the password in $password_file, which is gone." >&2
          echo "Restore that file, or remove $directory and lose the data." >&2
          exit 1
        fi

        candidate="$(mktemp "$password_file.XXXXXX")"
        od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$candidate"
        ln "$candidate" "$password_file" 2> /dev/null || true
        rm -f "$candidate"
      fi

      password="$(cat "$password_file")"
      if [[ ! "$password" =~ ^[0-9a-f]{64}$ ]]; then
        echo "$password_file does not hold 64 hex digits" >&2
        exit 1
      fi
    }

    start_expect_reach() {
      start_expect listen_addresses 127.0.0.1
    }
  '';

  socket = ''
    host="$directory"
    password=""
    password_args=()
    auth=trust

    require_auth=none

    listen_options="-c listen_addresses=''' -c unix_socket_directories=$directory \
      -c unix_socket_permissions=0700"

    port=5432

    if [[ ! "$directory" =~ ^[A-Za-z0-9/._-]+$ ]]; then
      echo "$directory has a character that a URL or a setting would have to escape" >&2
      exit 2
    fi

    ensure_password() {
      :
    }

    start_expect_reach() {
      start_expect listen_addresses ""
      start_expect unix_socket_permissions 0700
    }
  '';

  cluster =
    {
      directory,
      reach ? loopback,
      database ? "scaffold",
      settings ? { },
    }:
    let
      eachSetting =
        separator: format: lib.concatStringsSep separator (lib.mapAttrsToList format settings);

      isPlain = text: builtins.match "[A-Za-z0-9._-]+" text != null;
      assertPlain =
        what: text:
        let
          message = "postgres.cluster: ${what} '${text}' needs quoting";
        in
        lib.assertMsg (isPlain text) message;
    in
    assert assertPlain "the database" database;
    assert lib.all (assertPlain "the setting") (lib.attrNames settings);
    assert lib.all (assertPlain "a setting's value") (lib.attrValues settings);
    pkgs.writeShellApplication {
      name = "postgres-cluster";
      runtimeInputs = [
        postgresql
        pkgs.coreutils
      ];
      inheritPath = false;
      text = ''
        directory=${directory}
        data="$directory/data"
        user=postgres
        database=${database}

        connect_timeout_seconds=10

        umask 077

        ensure_directory() {
          mkdir -p "$directory"
          actual="$(stat --format='%F %u %a' "$directory")"
          if [ "$actual" != "directory $(id -u) 700" ]; then
            echo "$directory has to be a directory of this account's, with mode 700." >&2
            echo "Its type, owner and mode are $actual. Another account may have made it first." >&2
            exit 1
          fi
        }

        ${reach}

        start() {
          ensure_directory
          ensure_password

          if [ ! -d "$data" ]; then
            unpublished="$(mktemp -d "$data.XXXXXX")"
            initdb --pgdata="$unpublished" --username="$user" "''${password_args[@]}" \
              --auth="$auth" --encoding=UTF8 --locale=C \
              --locale-provider=builtin --builtin-locale=C.UTF-8 \
              ${eachSetting " " (name: value: "--set=${name}=${value}")} > /dev/null
            mv --no-target-directory "$unpublished" "$data" 2> /dev/null || rm -rf "$unpublished"
          fi

          if ! pg_ctl status --pgdata="$data" > /dev/null; then
            if ! pg_ctl start --silent --pgdata="$data" --log="$directory/log" --wait --timeout=30 \
              --options="$listen_options -c port=$port \
                -c default_transaction_isolation=serializable ${
                  eachSetting " " (name: value: "-c ${name}=${value}")
                }"; then
              tail -n 5 "$directory/log" >&2
              exit 1
            fi
          fi

          export PGHOST="$host" PGPORT="$port" PGUSER="$user" PGPASSWORD="$password" \
            PGREQUIREAUTH="$require_auth" PGCONNECT_TIMEOUT="$connect_timeout_seconds"
          exists="$(start_query postgres "SELECT 1 FROM pg_database WHERE datname = '$database'")"
          if [ "$exists" != 1 ]; then
            createdb "$database"
          fi

          start_expect default_transaction_isolation serializable
          start_expect_reach
          ${eachSetting "\n" (name: value: "start_expect ${name} ${value}")}

          echo "postgres is up on $host:$port"
        }

        start_query() {
          psql --no-psqlrc --dbname="$1" --tuples-only --no-align --command="$2"
        }

        start_expect() {
          actual="$(start_query "$database" "SHOW $1")"
          if [ "$actual" != "$2" ]; then
            echo "postgres on $host:$port has $1 = $actual, where this expects $2." >&2
            echo "If it started before this script changed, restart it:" >&2
            echo "dev down, then dev up, or for the tests' cluster, dev test-stop." >&2
            exit 1
          fi
        }

        stop() {
          if [ -d "$data" ] && pg_ctl status --pgdata="$data" > /dev/null; then
            pg_ctl stop --silent --pgdata="$data" --mode=fast --wait --timeout=30
          fi
        }

        url_of() {
          printf 'postgres://%s@%s:%s/%s?connect_timeout=%s\n' \
            "$1" "''${host//\//%2F}" "$port" "$2" "$connect_timeout_seconds"
        }

        url() {
          ensure_password
          url_of "$user''${password:+:$password}" "$1"
        }

        run() {
          ensure_password
          DATABASE_URL="$(url_of "$user" "$database")"
          export DATABASE_URL PGPASSWORD="$password" PGREQUIREAUTH="$require_auth"
          exec "$@"
        }

        if [ "$#" -gt 1 ] && [ "$1" = run ]; then
          shift
          run "$@"
        fi

        case "$#:$*" in
          1:start) start ;;
          1:stop) stop ;;
          1:url) url "$database" ;;
          2:url\ *) url "$2" ;;
          1:directory)
            ensure_directory
            printf '%s\n' "$directory"
            ;;
          *)
            echo "usage: postgres-cluster start|stop|url [database]|directory|run program..." >&2
            exit 2
            ;;
        esac
      '';
    };
in
{
  inherit postgresql cluster socket;
}
