{ pkgs, ... }:
let
  python = "${pkgs.python3}/bin/python3";
  checkRules = pkgs.writeShellScript "check-rules" ''
    ${python} -m unittest discover -s tests && ${python} scripts/check.py
  '';
in
{
  packages = [
    pkgs.actionlint
    pkgs.python3
    pkgs.ruff
    pkgs.zizmor
  ];

  scripts.check = {
    description = "Run the tests and check every rule file";
    exec = ''cd "$DEVENV_ROOT" && exec ${checkRules}'';
  };

  git-hooks.hooks = {
    actionlint.enable = true;
    nixfmt.enable = true;
    ruff.enable = true;
    ruff-format.enable = true;
    zizmor = {
      enable = true;
      args = [ "--offline" ];
    };
    rules = {
      enable = true;
      entry = "${checkRules}";
      files = "^(rules|blocklists|scripts|tests)/";
      pass_filenames = false;
    };
  };
}
