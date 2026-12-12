#!/usr/bin/env bash
set -euo pipefail

AEGIS_VERSION="1.2.0"
INSTALL_DIR="${HOME}/.local/bin"
STATE_DIR="${HOME}/.local/share/aegis"
LEGACY_STATE_DIR="${HOME}/.local/share/aegis-7"

usage() {
  cat <<'EOF'
Aegis installer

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
  echo "Aegis running at http://127.0.0.1:8787"
  exit 0
fi

command -v go >/dev/null 2>&1 || { echo "Go 1.22+ is required (found no go binary)" >&2; exit 1; }

cd "$(dirname "$0")"
mkdir -p data
go build -trimpath -ldflags "-s -w -X main.version=${AEGIS_VERSION}" -o aegis-7
cp aegis-7 aegis

if [ "$MODE" = "here" ]; then
  echo "Built ./aegis (preferred) and ./aegis-7 (compatibility alias), Aegis v${AEGIS_VERSION}"
  echo "Run: ./aegis -addr 127.0.0.1:8787"
  exit 0
fi

if [ -d "$LEGACY_STATE_DIR" ]; then
  migrated=0
  for file in state.json state.auth.json; do
    if [ ! -e "$STATE_DIR/$file" ] && [ -f "$LEGACY_STATE_DIR/$file" ]; then
      mkdir -p "$STATE_DIR"
      cp -p "$LEGACY_STATE_DIR/$file" "$STATE_DIR/$file"
      migrated=1
    fi
  done
  if [ "$migrated" -eq 1 ]; then
    echo "Migrated existing local state to $STATE_DIR"
  fi
fi

mkdir -p "$INSTALL_DIR"
install -m 0755 aegis-7 "$INSTALL_DIR/aegis-7"
install -m 0755 aegis-7 "$INSTALL_DIR/aegis"
echo "Installed: $INSTALL_DIR/aegis"
echo "Compatibility alias: $INSTALL_DIR/aegis-7"
echo
echo "Start it:"
echo "  $INSTALL_DIR/aegis -addr 127.0.0.1:8787 -data \"$STATE_DIR/state.json\""
echo "Then open http://127.0.0.1:8787"
