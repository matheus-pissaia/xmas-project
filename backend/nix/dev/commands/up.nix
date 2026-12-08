{ localPostgres, ... }:
{
  name = "up";
  usage = "";
  help = "start this checkout's Postgres, making it the first time; harmless if it is running";
  tools = [ localPostgres ];
  text = ''
    exec postgres-cluster start
  '';
}
