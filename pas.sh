#!/usr/bin/env bash
set -euo pipefail

case "$(uname -s)" in
  Darwin) os=darwin ;;
  Linux) os=linux ;;
  *) echo 'Use the Windows installer on Windows.' >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=x64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) echo 'This CPU architecture has no Pioneer Application Services build.' >&2; exit 1 ;;
esac

base=${PIONEER_APPS_RELEASE_BASE:-https://github.com/pioneerdotai/pas/releases/latest/download}
destination=${PIONEER_APPS_INSTALL_DIR:-$HOME/.local/bin}
asset="pas-$os-$arch"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL "${base%/}/$asset" -o "$work/$asset"
curl -fsSL "${base%/}/$asset.sha256" -o "$work/checksum"
expected=$(awk 'NR == 1 {print $1}' "$work/checksum")
if command -v sha256sum >/dev/null; then
  actual=$(sha256sum "$work/$asset" | awk '{print $1}')
else
  actual=$(shasum -a 256 "$work/$asset" | awk '{print $1}')
fi
if [[ ! "$expected" =~ ^[a-fA-F0-9]{64}$ || "$actual" != "$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')" ]]; then
  echo 'Pioneer Application Services download failed SHA-256 verification.' >&2
  exit 1
fi

mkdir -p "$destination"
install -m 755 "$work/$asset" "$destination/pas"
printf 'Installed %s/pas\n' "$destination"
case ":$PATH:" in
  *":$destination:"*) echo 'Run pas to get started.' ;;
  *) printf 'Add %s to PATH or run %s/pas.\n' "$destination" "$destination" ;;
esac
