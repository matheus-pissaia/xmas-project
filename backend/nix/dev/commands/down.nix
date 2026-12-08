{ localPostgres, ... }:
{
  name = "down";
  usage = "";
  help = "stop this checkout's Postgres and keep its data";
  tools = [ localPostgres ];
  text = ''
    exec postgres-cluster stop
  '';
}
