{
  description = "Serverless-first, multi-cloud Tangled 1.0 Knot implementation in pure Rust";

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
      cargoToml = fromTOML (builtins.readFile ./crates/prusik-server/Cargo.toml);
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      mkPackage =
        pkgs:
        let
          rustToolchain = (rust-overlay.lib.mkRustBin { } pkgs).fromRustupToolchainFile ./rust-toolchain.toml;
          rustPlatform = pkgs.makeRustPlatform {
            cargo = rustToolchain;
            rustc = rustToolchain;
          };
        in
        rustPlatform.buildRustPackage {
          pname = cargoToml.package.name;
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

          nativeCheckInputs = with pkgs; [
            git
            python3
            unzip
          ];

          postInstall = ''
            install -Dm644 LICENSE $out/share/doc/prusik/LICENSE
            install -Dm644 README.md $out/share/doc/prusik/README.md
          '';

          cargoBuildFlags = [
            "--package"
            cargoToml.package.name
          ];
          cargoTestFlags = [
            "--package"
            cargoToml.package.name
          ];

          meta = {
            inherit (cargoToml.package) description;
            homepage = workspaceToml.workspace.package.repository;
            license = pkgs.lib.licenses.mit;
            mainProgram = cargoToml.package.name;
            platforms = pkgs.lib.platforms.linux;
          };
        };
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          prusik = mkPackage pkgs;
        in
        {
          inherit prusik;
          default = prusik;
        }
      );

      apps = forAllSystems (
        system:
        let
          app = {
            type = "app";
            program = nixpkgs.lib.getExe self.packages.${system}.prusik;
            meta.description = cargoToml.package.description;
          };
        in
        {
          prusik = app;
          default = app;
        }
      );

      formatter = forAllSystems (system: nixpkgs.legacyPackages.${system}.nixfmt-tree);

      overlays.default = final: _prev: {
        prusik = mkPackage final;
      };
    };
}
