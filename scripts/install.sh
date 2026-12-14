#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DEST_DIR="${HOME}/.gemini/config/plugins/agy-ssd-guard"
DATA_DIR="${HOME}/.gemini/antigravity/agy-ssd-guard"

ACTION="install"
WARN_MB=10
MAX_MB=32
HARD_CAP_MB=96
RAMDISK_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --status)
      ACTION="status"
      shift
      ;;
    --uninstall)
      ACTION="uninstall"
      shift
      ;;
    --warn-mb)
      WARN_MB="${2:?Missing value for --warn-mb}"
      shift 2
      ;;
    --max-mb)
      MAX_MB="${2:?Missing value for --max-mb}"
      shift 2
      ;;
    --hard-cap-mb)
      HARD_CAP_MB="${2:?Missing value for --hard-cap-mb}"
      shift 2
      ;;
    --ramdisk-dir)
      RAMDISK_DIR="${2:-}"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

HOOK_ENTRY="${DEST_DIR}/src/hook-entry.cjs"

if [[ "$ACTION" == "status" ]]; then
  if [[ -f "$HOOK_ENTRY" ]]; then
    exec node "$HOOK_ENTRY" --status
  else
    exec node "${REPO_ROOT}/src/hook-entry.cjs" --status
  fi
fi

if [[ "$ACTION" == "uninstall" ]]; then
  if [[ -f "$HOOK_ENTRY" ]]; then
    node "$HOOK_ENTRY" --stop || true
  elif [[ -f "${REPO_ROOT}/src/hook-entry.cjs" ]]; then
    node "${REPO_ROOT}/src/hook-entry.cjs" --stop || true
  fi
  rm -rf "$DEST_DIR"
  echo "Removed plugin directory: $DEST_DIR"
  exit 0
fi

mkdir -p "${DEST_DIR}/src" "${DEST_DIR}/rules" "$DATA_DIR"
cp -f "${REPO_ROOT}/plugin.json" "${DEST_DIR}/plugin.json"
cp -f "${REPO_ROOT}/hooks.json" "${DEST_DIR}/hooks.json"
cp -f "${REPO_ROOT}/README.md" "${DEST_DIR}/README.md"
cp -f "${REPO_ROOT}/rules/AGENTS.md" "${DEST_DIR}/rules/AGENTS.md"
cp -f "${REPO_ROOT}/src/guard-core.cjs" "${DEST_DIR}/src/guard-core.cjs"
cp -f "${REPO_ROOT}/src/hook-entry.cjs" "${DEST_DIR}/src/hook-entry.cjs"
cp -f "${REPO_ROOT}/src/upgrade-probe.cjs" "${DEST_DIR}/src/upgrade-probe.cjs"
cp -f "${REPO_ROOT}/src/watchdog-daemon.cjs" "${DEST_DIR}/src/watchdog-daemon.cjs"

cat > "${DATA_DIR}/config.json" <<EOF
{
  "enabled": true,
  "autoProbeOnUpgrade": true,
  "warnLogMB": ${WARN_MB},
  "maxLogMB": ${MAX_MB},
  "hardCapMB": ${HARD_CAP_MB},
  "pollIntervalMs": 3000,
  "activeWindowMs": 20000,
  "keepHeadKB": 256,
  "keepTailKB": 256,
  "ramdiskTasksDir": "${RAMDISK_DIR}"
}
EOF

echo "Installed agy-ssd-guard plugin to $DEST_DIR"
node "$HOOK_ENTRY" --stop >/dev/null 2>&1 || true
node "$HOOK_ENTRY" --ensure
