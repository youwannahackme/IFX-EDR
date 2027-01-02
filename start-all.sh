#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "================================================="
echo "  IFX / SysGuard EDR — Linux Development Launcher"
echo "================================================="

if ! command -v dotnet >/dev/null 2>&1; then
  echo "[ERROR] .NET 10 SDK (dotnet) not found in PATH." >&2
  exit 1
fi

if ! command -v npm >/dev/null 2>&1; then
  echo "[ERROR] Node.js / npm not found in PATH." >&2
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "[INFO] Running as standard user (UID $(id -u))."
  echo "       For full cross-user /proc memory inspection, socket termination, and nftables firewall control,"
  echo "       run the backend with sudo or grant CAP_SYS_PTRACE, CAP_NET_ADMIN, and CAP_DAC_READ_SEARCH."
fi

cleanup() {
  echo ""
  echo "[IFX] Shutting down backend and frontend..."
  [[ -n "${BACKEND_PID:-}" ]] && kill "${BACKEND_PID}" 2>/dev/null || true
  [[ -n "${FRONTEND_PID:-}" ]] && kill "${FRONTEND_PID}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "[1/2] Starting .NET 10 Backend on http://127.0.0.1:5050 ..."
(
  cd "${ROOT_DIR}/backend"
  dotnet run -c Release
) &
BACKEND_PID=$!

echo "[2/2] Starting Vite Frontend on http://localhost:5173 ..."
(
  cd "${ROOT_DIR}/frontend"
  if [ ! -d node_modules ]; then
    npm install
  fi
  npm run dev
) &
FRONTEND_PID=$!

wait
