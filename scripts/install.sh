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
MIN_MB=5
OLDER_THAN_HOURS=24
APPLY_FLAG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --status)
      ACTION="status"
      shift
      ;;
    --audit)
      ACTION="audit"
      shift
      ;;
    --clean-stale)
      ACTION="clean-stale"
      shift
      ;;
    --min-mb)
      MIN_MB="${2:?Missing value for --min-mb}"
      shift 2
      ;;
    --older-than-hours)
      OLDER_THAN_HOURS="${2:?Missing value for --older-than-hours}"
      shift 2
      ;;
    --apply)
      APPLY_FLAG="--apply"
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
ACTIVE_ENTRY="$HOOK_ENTRY"
if [[ ! -f "$ACTIVE_ENTRY" ]]; then
  ACTIVE_ENTRY="${REPO_ROOT}/src/hook-entry.cjs"
fi

if [[ "$ACTION" == "status" ]]; then
  exec node "$ACTIVE_ENTRY" --status
fi

if [[ "$ACTION" == "audit" ]]; then
  exec node "$ACTIVE_ENTRY" --audit
fi

if [[ "$ACTION" == "clean-stale" ]]; then
  if [[ -n "$APPLY_FLAG" ]]; then
    exec node "$ACTIVE_ENTRY" --clean-stale --min-mb "$MIN_MB" --older-than-hours "$OLDER_THAN_HOURS" --apply
  else
    exec node "$ACTIVE_ENTRY" --clean-stale --min-mb "$MIN_MB" --older-than-hours "$OLDER_THAN_HOURS"
  fi
fi

if [[ "$ACTION" == "uninstall" ]]; then
  if [[ -f "$ACTIVE_ENTRY" ]]; then
    node "$ACTIVE_ENTRY" --stop || true
  fi
  rm -rf "$DEST_DIR"
  echo "Removed plugin directory: $DEST_DIR"
  exit 0
fi

mkdir -p "${DEST_DIR}/src" "${DEST_DIR}/rules" "${DEST_DIR}/skills/agy-ssd-guard" "$DATA_DIR"
cp -f "${REPO_ROOT}/plugin.json" "${DEST_DIR}/plugin.json"
cp -f "${REPO_ROOT}/hooks.json" "${DEST_DIR}/hooks.json"
cp -f "${REPO_ROOT}/README.md" "${DEST_DIR}/README.md"
cp -f "${REPO_ROOT}/rules/AGENTS.md" "${DEST_DIR}/rules/AGENTS.md"
cp -f "${REPO_ROOT}/skills/agy-ssd-guard/SKILL.md" "${DEST_DIR}/skills/agy-ssd-guard/SKILL.md"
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
