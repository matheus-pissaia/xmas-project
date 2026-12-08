{
  pkgs,
  buildTools,
  testRun,
  doctestLimit,
  testTools,
  onTestPostgres,
  localTestPostgres,
  ...
}:
{
  name = "test";
  usage = "[args...]";
  help = "the tests on nextest, then the doctests";
  tools =
    buildTools
    ++ testTools
    ++ [
      localTestPostgres
      pkgs.git
    ];
  text = ''
    case "''${TERM:-dumb}" in
      dumb) export NEXTEST_SHOW_PROGRESS="''${NEXTEST_SHOW_PROGRESS:-counter}" ;;
    esac

    ${onTestPostgres ''cargo nextest run --locked ${testRun} "$@"''}

    exec ${doctestLimit} cargo test --doc --locked ${testRun}
  '';
}
