{ localTestPostgres, ... }:
{
  name = "test-stop";
  usage = "";
  help = "stop the Postgres that this checkout's tests use and remove it, with all it holds";
  tools = [ localTestPostgres ];
  text = ''
    exec test-postgres remove
  '';
}
