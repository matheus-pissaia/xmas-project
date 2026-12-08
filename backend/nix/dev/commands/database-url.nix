{ localPostgres, ... }:
{
  name = "database-url";
  usage = "[database]";
  help = "print the URL of this checkout's Postgres, as .envrc exports it, or of the one named";
  tools = [ localPostgres ];
  text = ''
    exec postgres-cluster url "$@"
  '';
}
