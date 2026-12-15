#!/bin/bash
# Gwless in-place updater — run inside the LXC container.
#   bash /opt/gwless/update.sh            update to the latest GitHub release
#   bash /opt/gwless/update.sh --force    reinstall it even if already installed
#   bash /opt/gwless/update.sh v0.3.20    install that release (also to go back)
#
# Updates come from GitHub releases, never from main. The release's tarball is
# checked against the .sha256 published with it before anything is unpacked.
set -euo pipefail

# Braces: bash reads the whole script before running it, so unpacking a new
# update.sh over this one mid-run cannot change what runs.
{
# Installed by Ansible: a new version is a new gwless_version there instead.
if [ -f /etc/gwless/env ]; then
    echo "ERROR: this gwless is installed and updated by Ansible (/etc/gwless/env): nothing was changed"
    exit 1
fi

GWLESS_REPO="https://github.com/jonaskul/gwless"
GWLESS_DIR="/opt/gwless"
CONFIG_FILE="${GWLESS_DIR}/config.yaml"
CONFIG_BACKUP="/tmp/gwless-config.yaml.bak"
LOG_FILE="/tmp/gwless-update.log"
FORCE=""
WANT=""
for arg in "$@"; do
    case "$arg" in
        --force) FORCE="--force" ;;
        v[0-9]*|[0-9]*) WANT="v${arg#v}" ;;
        *) echo "Unknown argument: $arg"; exit 2 ;;
    esac
done

# ── Version comparison ────────────────────────────────────────────────────────
ver_tuple() { echo "$1" | tr -d 'v' | awk -F. '{printf "%05d%05d%05d", $1, $2, $3}'; }

CURRENT_VERSION="$(cat "${GWLESS_DIR}/VERSION" 2>/dev/null | tr -d '[:space:]' || echo "0.0.0")"
echo "[version] Installed: ${CURRENT_VERSION}"

if [ -n "$WANT" ]; then
    TAG="$WANT"
    echo "[version] Installing release ${TAG} as asked"
else
    echo "[version] Looking up the latest release..."
    # GitHub answers /releases/latest with a redirect to the latest release's tag.
    TAG="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "${GWLESS_REPO}/releases/latest" \
           | sed -n 's|.*/releases/tag/||p')" || TAG=""
    if [ -z "$TAG" ]; then
        echo "ERROR: could not find the latest release of ${GWLESS_REPO}"
        exit 1
    fi
fi
REMOTE_VERSION="${TAG#v}"

if [ -z "$WANT" ] && [ "$(ver_tuple "$REMOTE_VERSION")" -le "$(ver_tuple "$CURRENT_VERSION")" ] && [ "$FORCE" != "--force" ]; then
    echo "[version] Already up to date (${CURRENT_VERSION}). Use --force to reinstall."
    exit 0
fi
echo "[version] ${CURRENT_VERSION} → ${REMOTE_VERSION}"

# ── Download and verify the release ───────────────────────────────────────────
NAME="gwless-${REMOTE_VERSION}"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

echo "[1/4] Downloading release ${TAG}..."
for f in "${NAME}.tar.gz" "${NAME}.tar.gz.sha256"; do
    curl -fsSL "${GWLESS_REPO}/releases/download/${TAG}/${f}" -o "${STAGE}/${f}" \
      || { echo "ERROR: release ${TAG} has no ${f}"; exit 1; }
done

echo "[2/4] Checking the checksum..."
(cd "$STAGE" && sha256sum -c --status "${NAME}.tar.gz.sha256") \
  || { echo "ERROR: ${NAME}.tar.gz does not match its checksum — nothing was installed"; exit 1; }
echo "[2/4] ${NAME}.tar.gz matches $(cut -c1-12 < "${STAGE}/${NAME}.tar.gz.sha256")…"

mkdir "${STAGE}/x"
tar -xzf "${STAGE}/${NAME}.tar.gz" -C "${STAGE}/x" --no-same-owner
[ "$(tr -d '[:space:]' < "${STAGE}/x/${NAME}/VERSION")" = "${REMOTE_VERSION}" ] \
  || { echo "ERROR: release ${TAG} carries VERSION $(cat "${STAGE}/x/${NAME}/VERSION") — nothing was installed"; exit 1; }
python3 -c "import py_compile, sys; py_compile.compile(sys.argv[1], doraise=True)" "${STAGE}/x/${NAME}/backend/main.py" \
  || { echo "ERROR: syntax error in backend/main.py — nothing was installed"; exit 1; }

# ── Backup config before touching anything ────────────────────────────────────
if [ -f "$CONFIG_FILE" ]; then
    cp "$CONFIG_FILE" "$CONFIG_BACKUP"
    echo "[pre-update] Config backed up to $CONFIG_BACKUP"
else
    echo "[pre-update] WARNING: $CONFIG_FILE does not exist before update"
fi

echo "[3/4] Installing ${REMOTE_VERSION}..."
tar -xzf "${STAGE}/${NAME}.tar.gz" --strip-components=1 --no-same-owner \
    --exclude='*/config.yaml' \
    --exclude='*/oui.json' \
    --exclude='*/history.db' \
    -C "${GWLESS_DIR}"

# ── Restore config (safety net in case tar somehow overwrote it) ──────────────
if [ -f "$CONFIG_BACKUP" ]; then
    cp "$CONFIG_BACKUP" "$CONFIG_FILE"
    chmod 600 "$CONFIG_FILE"
    echo "[post-extract] Config restored from backup"
fi

echo "[4/4] Updating Python dependencies..."
pip3 install -r "${GWLESS_DIR}/requirements.txt" \
  --break-system-packages --quiet \
  --no-warn-script-location --root-user-action=ignore

echo "Restarting service..."
nohup bash -c '
  sleep 2
  systemctl restart gwless 2>&1
  for i in $(seq 1 20); do
    sleep 1
    if systemctl is-active --quiet gwless; then
      echo "[gwless] Service started OK" >> '"$LOG_FILE"'
      exit 0
    fi
  done
  echo "[gwless] Service failed to start after update:" >> '"$LOG_FILE"'
  journalctl -u gwless -n 30 --no-pager >> '"$LOG_FILE"' 2>&1
' >> "$LOG_FILE" 2>&1 &

echo "Done. Service restarting in ~3 seconds."
echo "Log: $LOG_FILE"
exit 0
}
