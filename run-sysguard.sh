#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PUBLISH_DIR="${ROOT_DIR}/backend/publish-linux"

echo "================================================="
echo "  IFX / SysGuard EDR — Linux Self-Hosted Mode"
echo "================================================="

if [ "${1:-}" = "--build" ] || [ ! -x "${PUBLISH_DIR}/SysGuard.Backend" ]; then
  echo "[1/3] Building React production UI..."
  (
    cd "${ROOT_DIR}/frontend"
    if [ ! -d node_modules ]; then
      npm install
    fi
    npm run build
  )

  ARCH="$(uname -m)"
  case "${ARCH}" in
    x86_64|amd64) RID="linux-x64" ;;
    aarch64|arm64) RID="linux-arm64" ;;
    *)
      echo "[ERROR] Unsupported Linux architecture: ${ARCH}" >&2
      exit 1
      ;;
  esac

  echo "[2/3] Publishing .NET 10 backend (${RID})..."
  dotnet publish "${ROOT_DIR}/backend/SysGuard.Backend.csproj" -c Release -r "${RID}" --self-contained false -o "${PUBLISH_DIR}"

  echo "[3/3] Bundling frontend static assets into ${PUBLISH_DIR}/wwwroot ..."
  mkdir -p "${PUBLISH_DIR}/wwwroot"
  cp -rf "${ROOT_DIR}/frontend/dist/." "${PUBLISH_DIR}/wwwroot/"
fi

echo "Launching IFX EDR on http://127.0.0.1:5050 ..."
exec "${PUBLISH_DIR}/SysGuard.Backend"
