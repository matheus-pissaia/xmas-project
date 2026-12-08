{ pkgs, ... }:
{
  name = "vulnix";
  usage = "[args...]";
  help = "check the runtime closure of the package, which the image holds, against NVD";
  tools = [
    pkgs.nix
    pkgs.vulnix
  ];
  text = ''
    package="$(nix build --no-update-lock-file --no-link --print-out-paths .#default)"
    vulnix --closure --whitelist vulnix.toml "$@" "$package"
  '';
}
