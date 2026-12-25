#!/usr/bin/env bash
set -euo pipefail

# DB2WORM Linux installer & upgrader (#23, #75)
# - Installs binaries + bundled hash-verified 7zz and LZLab
# - Creates dedicated unprivileged `db2worm` system user & group
# - Anchors `data_dir` to `/var/lib/db2worm` (never relative `./db2worm-data`)
# - Preserves local systemd overrides in `/etc/systemd/system/db2worm.service.d/`
# - Safely drains/restarts a running service on upgrade and verifies `/health` version

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (e.g., sudo ./install.sh)" >&2
  exit 1
fi

FORCE_RESTART=0
for arg in "$@"; do
  case "${arg}" in
    --force) FORCE_RESTART=1 ;;
    *) echo "Unknown argument: ${arg}" >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="/usr/local/bin"
SUDO_LINK="/usr/bin/db2worm"
# Bundled LZLab; not in ${BIN_DIR}, so an lzlab you installed there yourself stays untouched.
LZLAB_DIR="/usr/local/lib/db2worm"
ETC_DIR="/etc/db2worm"
CONFIG_PATH="${ETC_DIR}/db2worm.toml"
DATA_DIR="/var/lib/db2worm"
BIND_ADDR="127.0.0.1:8742"
UNIT_PATH="/etc/systemd/system/db2worm.service"
DROPIN_DIR="/etc/systemd/system/db2worm.service.d"
SERVICE_USER="db2worm"
SERVICE_GROUP="db2worm"

# Respect existing bind_addr & data_dir from /etc/db2worm/db2worm.toml on upgrades (#100)
# Match opening and closing TOML delimiters separately so apostrophes inside double-quoted paths
# (e.g. `data_dir = "/srv/John's backups"`) or double quotes inside single-quoted literals stay intact.
parse_toml_string_key() {
  local key="$1"
  local file="$2"
  sed -nE \
    -e "s/^[[:space:]]*${key}[[:space:]]*=[[:space:]]*\"([^\"]+)\".*/\1/p" \
    -e "s/^[[:space:]]*${key}[[:space:]]*=[[:space:]]*'([^']+)'.*/\1/p" \
    "${file}" | head -n 1 || true
}

if [[ -f "${CONFIG_PATH}" ]]; then
  CFG_DATA_DIR="$(parse_toml_string_key "data_dir" "${CONFIG_PATH}")"
  if [[ -n "${CFG_DATA_DIR}" && "${CFG_DATA_DIR}" == /* ]]; then
    DATA_DIR="${CFG_DATA_DIR}"
  fi
  CFG_BIND_ADDR="$(parse_toml_string_key "bind_addr" "${CONFIG_PATH}")"
  if [[ -n "${CFG_BIND_ADDR}" ]]; then
    BIND_ADDR="${CFG_BIND_ADDR}"
  fi
fi
HEALTH_ADDR="${BIND_ADDR/#0.0.0.0:/127.0.0.1:}"
HEALTH_ADDR="${HEALTH_ADDR/#\[::\]:/[::1]:}"
HEALTH_URL="http://${HEALTH_ADDR}/health"

# 0. Verify required health-check prerequisite before making any system changes (#43)
if ! command -v curl >/dev/null 2>&1; then
  if [[ "${FORCE_RESTART}" -eq 1 ]]; then
    echo "WARNING: curl not installed and --force set; skipping active-backup drain and live /health checks." >&2
  else
    echo "ERROR: curl is required to drain active backups and verify live /health (install curl or pass --force)." >&2
    exit 1
  fi
fi

# 1. Ensure dedicated unprivileged service account exists (#23)
if ! getent group "${SERVICE_GROUP}" >/dev/null 2>&1; then
  groupadd --system "${SERVICE_GROUP}"
fi
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --gid "${SERVICE_GROUP}" \
    --home-dir "${DATA_DIR}" \
    --no-create-home \
    --shell /usr/sbin/nologin \
    "${SERVICE_USER}"
fi

# 2. Check if daemon is already running and wait for in-flight backups before upgrading (#75, #125)
WAS_ACTIVE=0
if systemctl is-active --quiet db2worm.service 2>/dev/null; then
  WAS_ACTIVE=1
  if command -v curl >/dev/null 2>&1; then
    WAITED=0
    while true; do
      HEALTH_JSON="$(curl -g -fsS --noproxy '*' --max-time 3 "${HEALTH_URL}" 2>/dev/null || true)"
      if [[ -n "${HEALTH_JSON}" ]] && [[ "${HEALTH_JSON}" == *'"running_jobs":0'* ]]; then
        break
      fi
      if [[ "${FORCE_RESTART}" -eq 1 ]]; then
        echo "WARNING: --force set; proceeding with upgrade despite active or unresponsive /health." >&2
        break
      fi
      if [[ "${WAITED}" -ge 120 ]]; then
        if [[ -z "${HEALTH_JSON}" ]]; then
          echo "ERROR: ${HEALTH_URL} remained unreachable for 120s while db2worm.service is active. Aborting upgrade (pass --force to override)." >&2
        else
          echo "ERROR: Active backup job(s) still running after 120s. Aborting upgrade to avoid interrupting backup (pass --force to override)." >&2
        fi
        exit 1
      fi
      if [[ -z "${HEALTH_JSON}" ]]; then
        echo "Waiting for ${HEALTH_URL} to respond cleanly before upgrade (${WAITED}s/120s)..."
      else
        echo "Waiting for active DB2WORM backup job(s) to finish before upgrade (${WAITED}s/120s)..."
      fi
      sleep 5
      WAITED=$((WAITED + 5))
    done
  fi
fi

# 3. Back up existing binaries/unit and install new binaries, bundled 7-Zip (#77) & LZLab
BINS=(
  "${BIN_DIR}/db2wormd"
  "${BIN_DIR}/db2worm-restore"
  "${BIN_DIR}/db2worm-watch"
  "${BIN_DIR}/db2worm"
  "${BIN_DIR}/7zz"
  "${LZLAB_DIR}/lzlab"
)
for bin in "${BINS[@]}"; do
  rm -f "${bin}.prev"
done
UPGRADE_IN_PROGRESS=0
rm -f "${UNIT_PATH}.prev"
UNIT_TMP=""

rollback_upgrade() {
  UPGRADE_IN_PROGRESS=0
  for bin in "${BINS[@]}"; do
    if [[ -f "${bin}.prev" ]]; then
      echo "Rolling back binary ${bin} from .prev..." >&2
      mv -f "${bin}.prev" "${bin}" || true
    fi
  done
  if [[ -f "${UNIT_PATH}.prev" ]]; then
    echo "Rolling back systemd unit from ${UNIT_PATH}.prev..." >&2
    mv -f "${UNIT_PATH}.prev" "${UNIT_PATH}" || true
    systemctl daemon-reload || true
    if [[ "${WAS_ACTIVE}" -eq 1 ]]; then
      systemctl restart db2worm.service || true
    fi
  else
    echo "Cleaning up failed fresh install unit ${UNIT_PATH}..." >&2
    systemctl stop db2worm.service 2>/dev/null || true
    systemctl disable db2worm.service 2>/dev/null || true
    rm -f "${UNIT_PATH}" || true
    systemctl daemon-reload || true
  fi
}

cleanup_and_rollback_on_error() {
  local rc=$?
  rm -f "${UNIT_TMP:-}"
  if [[ "${rc}" -ne 0 && "${UPGRADE_IN_PROGRESS}" -eq 1 ]]; then
    echo "ERROR: install.sh aborted mid-upgrade (exit ${rc}); invoking automatic rollback." >&2
    rollback_upgrade
  fi
}
trap cleanup_and_rollback_on_error EXIT

for bin in "${BINS[@]}"; do
  if [[ -f "${bin}" ]]; then
    cp -pf "${bin}" "${bin}.prev"
  fi
done
if [[ -f "${UNIT_PATH}" ]]; then
  cp -pf "${UNIT_PATH}" "${UNIT_PATH}.prev"
fi
UPGRADE_IN_PROGRESS=1

install -m 0755 "${SCRIPT_DIR}/db2wormd" "${BIN_DIR}/db2wormd"
install -m 0755 "${SCRIPT_DIR}/db2worm-restore" "${BIN_DIR}/db2worm-restore"
install -m 0755 "${SCRIPT_DIR}/db2worm-watch" "${BIN_DIR}/db2worm-watch"
install -m 0755 "${SCRIPT_DIR}/db2worm" "${BIN_DIR}/db2worm"

if [[ -f "${SCRIPT_DIR}/7zz" ]]; then
  install -m 0755 "${SCRIPT_DIR}/7zz" "${BIN_DIR}/7zz"
fi
if [[ -f "${SCRIPT_DIR}/lzlab" ]]; then
  install -d -m 0755 "${LZLAB_DIR}"
  install -m 0755 "${SCRIPT_DIR}/lzlab" "${LZLAB_DIR}/lzlab"
fi

# 4. Provision state & config directories on fresh installs without clobbering custom admin ACLs/ownership on upgrades (#23, #125)
if [[ ! -d "${ETC_DIR}" ]]; then
  install -d -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" "${ETC_DIR}"
fi
if [[ ! -d "${DATA_DIR}" ]]; then
  install -d -m 0700 -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" "${DATA_DIR}"
fi
# Provision dedicated staging directory so local MS SQL Server (`mssql`) can write .bak/.trn
# without ever exposing `secrets.enc.json` or `vault.key` inside `${DATA_DIR}`.
if [[ ! -d "${DATA_DIR}/staging" ]]; then
  install -d -m 2750 -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" "${DATA_DIR}/staging"
fi
if id -u mssql >/dev/null 2>&1; then
  if command -v setfacl >/dev/null 2>&1; then
    # Traverse-only (--x) on ${DATA_DIR} (no read/list!), full rwx + default inheritance for BOTH
    # `${SERVICE_USER}` and `mssql` on staging ONLY (plus setgid) so `db2worm` can read/clean `.bak`/`.trn`
    # files written by `mssql:mssql` without EACCES.
    chmod g+s "${DATA_DIR}/staging" || true
    setfacl -m u:mssql:--x "${DATA_DIR}" || true
    setfacl -m "u:${SERVICE_USER}:rwx,u:mssql:rwx,m::rwx" \
      -d -m "u:${SERVICE_USER}:rwx,u:mssql:rwx,m::rwx" \
      "${DATA_DIR}/staging" || true
  else
    echo "WARNING: local 'mssql' user detected, but 'setfacl' is not installed. Install ACL tools (e.g., 'apt install acl' or 'dnf install acl') and re-run install.sh so SQL Server can write staging files to ${DATA_DIR}/staging." >&2
  fi
fi
install -d -m 0755 "${DROPIN_DIR}"

if [[ ! -f "${ETC_DIR}/db2worm.env" ]]; then
  cat > "${ETC_DIR}/db2worm.env" <<'EOF'
# DB2WORM secrets environment file (mode 0600, owned by db2worm).
# Put a value that contains spaces, quotes or a backslash in single quotes: NAME='va"l\ue'
# Uncomment and set required secrets before switching to Production mode:
# DB2WORM_7Z_PASSWORD=
# DB2WORM_SMB_PASSWORD=
# DB2WORM_S3_ACCESS_KEY=
# DB2WORM_S3_SECRET_KEY=
# DB2WORM_MSSQL_PASSWORD=
# DB2WORM_PG_PASSWORD=
# DB2WORM_TELEGRAM_BOT_TOKEN=
# DB2WORM_SMTP_PASSWORD=
# DB2WORM_ADMIN_TOKEN=
EOF
  chown "${SERVICE_USER}:${SERVICE_GROUP}" "${ETC_DIR}/db2worm.env"
  chmod 0600 "${ETC_DIR}/db2worm.env"
fi

if [[ ! -f "${ETC_DIR}/db2worm.toml" ]]; then
  "${BIN_DIR}/db2wormd" init-config \
    --output "${ETC_DIR}/db2worm.toml" \
    --data-dir "${DATA_DIR}"
  chown "${SERVICE_USER}:${SERVICE_GROUP}" "${ETC_DIR}/db2worm.toml"
  chmod 0600 "${ETC_DIR}/db2worm.toml"
fi

# 5. Install base systemd unit atomically (put local administrator edits in /etc/systemd/system/db2worm.service.d/override.conf)
UNIT_TMP="$(mktemp "${UNIT_PATH}.XXXXXX")"
if ! "${BIN_DIR}/db2wormd" print-systemd \
  --binary "${BIN_DIR}/db2wormd" \
  --config "${ETC_DIR}/db2worm.toml" \
  --data-dir "${DATA_DIR}" \
  > "${UNIT_TMP}" || [[ ! -s "${UNIT_TMP}" ]]; then
  echo "ERROR: print-systemd failed or produced an empty unit file; rolling back." >&2
  rollback_upgrade
  exit 1
fi
chmod 0644 "${UNIT_TMP}"
mv -f "${UNIT_TMP}" "${UNIT_PATH}"
UNIT_TMP=""

systemctl daemon-reload
systemctl enable db2worm.service
if [[ "${WAS_ACTIVE}" -eq 1 ]]; then
  if ! systemctl restart db2worm.service; then
    rollback_upgrade
    exit 1
  fi
else
  if ! systemctl start db2worm.service; then
    rollback_upgrade
    exit 1
  fi
fi

# 6. Verify service is active and running version matches installed binary (#75, #100)
if ! systemctl is-active --quiet db2worm.service; then
  echo "ERROR: db2worm.service failed to enter active state after start/restart!" >&2
  journalctl -u db2worm.service -n 20 --no-pager >&2 || true
  rollback_upgrade
  exit 1
fi
INSTALLED_VER="$("${BIN_DIR}/db2wormd" --version | awk '{print $2}')"
if command -v curl >/dev/null 2>&1; then
  LIVE_HEALTH=""
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    LIVE_HEALTH="$(curl -g -fsS --noproxy '*' --max-time 2 "${HEALTH_URL}" 2>/dev/null || true)"
    if [[ -n "${LIVE_HEALTH}" ]]; then
      break
    fi
    sleep 1
  done
  if [[ -z "${LIVE_HEALTH}" ]]; then
    echo "ERROR: db2worm.service is active but ${HEALTH_URL} did not respond within 10s!" >&2
    journalctl -u db2worm.service -n 20 --no-pager >&2 || true
    rollback_upgrade
    exit 1
  fi
  if [[ "${LIVE_HEALTH}" != *"\"version\":\"${INSTALLED_VER}\""* ]]; then
    echo "ERROR: Version mismatch after upgrade! Installed=${INSTALLED_VER}, live /health=${LIVE_HEALTH}" >&2
    rollback_upgrade
    exit 1
  fi
elif [[ "${FORCE_RESTART}" -ne 1 ]]; then
  echo "ERROR: curl is required to verify live /health version after start/restart (install curl or pass --force)." >&2
  rollback_upgrade
  exit 1
fi

# On RHEL, sudo does not search ${BIN_DIR} (secure_path). An existing file stays untouched.
if [[ ! -e "${SUDO_LINK}" && ! -L "${SUDO_LINK}" ]]; then
  ln -s "${BIN_DIR}/db2worm" "${SUDO_LINK}" || true
fi

UPGRADE_IN_PROGRESS=0
rm -f "${UNIT_PATH}.prev"
for bin in "${BINS[@]}"; do
  rm -f "${bin}.prev"
done

echo "DB2WORM ${INSTALLED_VER} installed and running. Put local unit overrides in ${DROPIN_DIR}/override.conf."
echo
echo "Next steps:"
echo "  sudo db2worm           Menu for everything below"
echo "  sudo db2worm web       How to open the web interface"
echo "  sudo db2worm password  Protect the web interface with a password"
echo "  sudo db2worm status    Is everything backed up?"
echo "  sudo db2worm check     System check"
