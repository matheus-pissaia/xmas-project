{ pkgs, buildTools, ... }:
{
  name = "run";
  usage = "[args...]";
  help = "the server, on the settings in .env and .env.override";
  tools = buildTools ++ [ pkgs.git ];
  text = ''
    exec cargo run --locked "$@"
  '';
}
