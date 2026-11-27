#!/usr/bin/env bash
set -euo pipefail

AEGIS_VERSION="1.0.1"
INSTALL_DIR="${HOME}/.local/bin"

usage() {
  cat <<'EOF'
AEGIS-7 installer

Usage:
  ./install.sh            Build and install to ~/.local/bin (native binary)
  ./install.sh --docker   Build and start with Docker Compose
  ./install.sh --here     Build in this directory, do not install globally

Options:
  -h, --help              Show this help
EOF
}

MODE="local"
case "${1:-}" in
  --docker) MODE="docker" ;;
  --here)   MODE="here" ;;
  -h|--help) usage; exit 0 ;;
  "") ;;
  *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
esac

if [ "$MODE" = "docker" ]; then
  command -v docker >/dev/null 2>&1 || { echo "docker not found" >&2; exit 1; }
  docker compose up --build -d
  echo "AEGIS-7 running at http://127.0.0.1:8787"
  exit 0
fi

command -v go >/dev/null 2>&1 || { echo "Go 1.22+ is required (found no go binary)" >&2; exit 1; }

cd "$(dirname "$0")"
mkdir -p data
go build -trimpath -ldflags "-s -w -X main.version=${AEGIS_VERSION}" -o aegis-7 .

if [ "$MODE" = "here" ]; then
  echo "Built ./aegis-7 (AEGIS-7 v${AEGIS_VERSION})"
  echo "Run: ./aegis-7 -addr 127.0.0.1:8787"
  exit 0
fi

mkdir -p "$INSTALL_DIR"
install -m 0755 aegis-7 "$INSTALL_DIR/aegis-7"
echo "Installed: $INSTALL_DIR/aegis-7"
echo
echo "Start it:"
echo "  $INSTALL_DIR/aegis-7 -addr 127.0.0.1:8787 -data \"\${HOME}/.local/share/aegis-7/state.json\""
echo "Then open http://127.0.0.1:8787"
