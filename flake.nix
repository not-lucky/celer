{
  description = "Celer — high-performance Rust HTTP benchmarking and load-testing engine";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
      in
      {
        devShells = rec {
          # Default development shell for building and testing Celer
          default = pkgs.mkShell {
            name = "celer-dev";
            buildInputs = with pkgs; [
              rustc
              cargo
              rustfmt
              clippy
              pkg-config
              cmake
            ];
            shellHook = ''
              echo "Celer dev shell ready (rustc $(rustc --version | awk '{print $2}'))"
            '';
          };

          # Benchmark shell extending default with comparable HTTP load generators
          bench = pkgs.mkShell {
            name = "celer-bench";
            inputsFrom = [ default ];
            packages = with pkgs; [
              oha
              wrk
              wrk2
              vegeta
              bombardier
              plow
              hey
              k6
              nghttp2
              openssl
              python3
            ];
            shellHook = ''
              echo "Celer bench shell ready (celer + oha, wrk, wrk2, vegeta, bombardier, plow, hey, k6, h2load)"
            '';
          };
        };
      }
    );
}
