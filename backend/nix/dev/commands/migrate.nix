{ pkgs, localPostgres, ... }:
let
  diesel = pkgs.lib.getExe pkgs.diesel-cli;
in
{
  name = "migrate";
  usage = "[args...]";
  help = "run the pending migrations on this checkout's Postgres, or on what --database-url names";
  tools = [ localPostgres ];
  text = ''
    for arg in "$@"; do
      case "$arg" in
        --database-url | --database-url=*)
          exec ${diesel} migration run "$@"
          ;;
      esac
    done

    exec postgres-cluster run ${diesel} migration run "$@"
  '';
}
