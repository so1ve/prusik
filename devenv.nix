{ inputs, pkgs, ... }:

{
  overlays = [ inputs.js-toolchain-overlay.overlays.default ];

  languages = {
    javascript = {
      enable = true;
      package = pkgs.node-bin.majors."26";
      pnpm.enable = true;
    };

    rust = {
      enable = true;
      toolchainFile = ./rust-toolchain.toml;
    };
  };

  packages = with pkgs; [
    actionlint
    binaryen
    git
    git-cliff
    just
    nixd
    nixfmt-tree
    pkg-config
    sqlite
    tombi
    wasm-bindgen-cli_0_2_130
  ];
}
