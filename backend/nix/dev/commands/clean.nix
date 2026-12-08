{ toolchain, ... }:
{
  name = "clean";
  usage = "[args...]";
  help = "cargo clean";
  tools = [ toolchain ];
  text = ''
    cargo clean "$@"
  '';
}
