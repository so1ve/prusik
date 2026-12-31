{
  description = "Pure-Rust Tangled 1.0 Knot for standalone servers and Cloudflare Workers";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
    }:
    let
      workspaceToml = fromTOML (builtins.readFile ./Cargo.toml);
      crateToml = fromTOML (builtins.readFile ./crates/prusik/Cargo.toml);
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      mkPrusik =
        pkgs:
        let
          rustToolchain = (rust-overlay.lib.mkRustBin { } pkgs).fromRustupToolchainFile ./rust-toolchain.toml;
          rustPlatform = pkgs.makeRustPlatform {
            cargo = rustToolchain;
            rustc = rustToolchain;
          };
        in
        rustPlatform.buildRustPackage {
          pname = crateToml.package.name;
          inherit (workspaceToml.workspace.package) version;

          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./Cargo.lock
              ./Cargo.toml
              ./LICENSE
              ./README.md
              ./crates
              ./rust-toolchain.toml
              ./sql
            ];
          };

          cargoLock.lockFile = ./Cargo.lock;

          nativeBuildInputs = with pkgs; [
            pkg-config
          ];

          buildInputs = with pkgs; [
            aws-lc
            sqlite
          ];

          nativeCheckInputs = with pkgs; [
            cacert
            git
            openssh
            unzip
          ];

          preCheck = ''
            export SSL_CERT_FILE="${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
          '';

          postInstall = ''
            install -Dm644 LICENSE $out/share/doc/prusik/LICENSE
            install -Dm644 README.md $out/share/doc/prusik/README.md
          '';

          cargoBuildFlags = [
            "--package"
            crateToml.package.name
          ];
          cargoTestFlags = [
            "--package"
            crateToml.package.name
          ];

          meta = {
            inherit (crateToml.package) description;
            homepage = workspaceToml.workspace.package.repository;
            license = pkgs.lib.licenses.mit;
            mainProgram = "prusik";
            platforms = pkgs.lib.platforms.linux;
          };
        };
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          prusik = mkPrusik pkgs;
        in
        {
          inherit prusik;
          default = prusik;
        }
      );

      apps = forAllSystems (
        system:
        let
          prusikApp = {
            type = "app";
            program = nixpkgs.lib.getExe self.packages.${system}.prusik;
            meta.description = crateToml.package.description;
          };
        in
        {
          prusik = prusikApp;
          default = prusikApp;
        }
      );

      formatter = forAllSystems (system: nixpkgs.legacyPackages.${system}.nixfmt-tree);

      overlays.default = final: _prev: {
        prusik = mkPrusik final;
      };
    };
}
