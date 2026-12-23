#!/usr/bin/env bash
# Installs DB2WORM on this machine with real systemd and sudo, uses it, installs it a second time
# and removes it with the commands from README.md. Only for throwaway machines and containers.
#
# Usage: sudo linux_install_test.sh <directory with db2wormd, db2worm-restore and db2worm-watch>
set -euo pipefail

BIN_SRC="$(realpath "$1")"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HEALTH="http://127.0.0.1:8742/health"
ENV_FILE="/etc/db2worm/db2worm.env"
SUDO_PATH="/etc/sudoers.d/zz-install-test"
WORK="$(mktemp -d)"
finish() {
  local rc=$?
  rm -rf "${WORK}" "${SUDO_PATH}"
  if [[ "${rc}" -ne 0 ]]; then
    echo "FAILED (exit ${rc})" >&2
    journalctl -u db2worm --no-pager -n 40 >&2 || true
  fi
}
trap finish EXIT

step() { echo; echo "=== $*"; }
fail() { echo "ERROR: $*" >&2; exit 1; }
# systemctl returns before the service is ready.
wait_healthy() {
  for _ in $(seq 30); do
    if [[ "$(curl -fsS "${HEALTH}" 2>/dev/null)" == *'"version"'* ]]; then return 0; fi
    sleep 0.5
  done
  fail "no answer from ${HEALTH}"
}
main_pid() { systemctl show -p MainPID --value db2worm; }

[[ "${EUID}" -eq 0 ]] || fail "run as root"
[[ ! -e /etc/db2worm && ! -e /usr/local/bin/db2wormd ]] || fail "DB2WORM is already installed here"

# The setting of RHEL, where sudo does not search /usr/local/bin.
(umask 0337 && echo 'Defaults secure_path="/sbin:/bin:/usr/sbin:/usr/bin"' > "${SUDO_PATH}")
visudo -cqf "${SUDO_PATH}"

step "Unpack like an administrator"
mkdir "${WORK}/dist" "${WORK}/unpacked"
cp "${BIN_SRC}"/{db2wormd,db2worm-restore,db2worm-watch} "${REPO}"/packaging/linux/{install.sh,db2worm} "${WORK}/dist/"
cp "${REPO}/vendor/lzlab/linux-x64/lzlab" "${WORK}/dist/"
chmod +x "${WORK}"/dist/*
tar --owner=0 --group=0 --numeric-owner -czf "${WORK}/db2worm.tar.gz" -C "${WORK}/dist" .
tar --no-same-owner -xzf "${WORK}/db2worm.tar.gz" -C "${WORK}/unpacked"

step "Install"
"${WORK}/unpacked/install.sh"
wait_healthy
[[ "$(stat -c '%U %a' "${ENV_FILE}")" == "db2worm 600" ]] || fail "${ENV_FILE} is readable for others"
[[ "$(ps -o user= -p "$(main_pid)")" == db2worm* ]] || fail "the service does not run as db2worm"
[[ "$(systemctl show -p KillMode --value db2worm)" == mixed ]] || fail "KillMode"
if systemd-analyze verify /etc/systemd/system/db2worm.service 2>&1 | grep -i "db2worm.service:"; then
  fail "systemd complains about the unit"
fi

step "Status, check and restart through sudo"
sudo db2worm status
sudo db2worm check || true # Fails on purpose: nothing is configured yet.
before="$(main_pid)"
sudo db2worm restart
wait_healthy
[[ "$(main_pid)" != "${before}" ]] || fail "the service did not restart"

step "The command reads the secrets file like systemd"
cat > "${ENV_FILE}" <<'ENV'
# comment
; comment
DB2WORM_T1=plain value  
DB2WORM_T2='single "quoted" \ $x '
DB2WORM_T3="double \"quoted\" \\ \$x \d # no comment"
DB2WORM_T4=back\\slash\ x\d
DB2WORM_T5 = 'joined '"parts"
DB2WORM_T6=line\
continued
DB2WORM_T7='two
lines'
DB2WORM_T8=
DB2WORM_T9=quote"inside'x#y
DB2WORM_T10=ümlaut€
not valid
ENV
systemctl restart db2worm
wait_healthy
tr '\0' '\1' < "/proc/$(main_pid)/environ" | tr '\1\n' '\n~' | grep '^DB2WORM_T' | sort > "${WORK}/systemd.env"
sed 's|^DAEMON=.*|DAEMON=/usr/bin/env|' /usr/local/bin/db2worm > /usr/local/bin/db2worm-envtest
chmod 0755 /usr/local/bin/db2worm-envtest
runuser -u db2worm -- /usr/local/bin/db2worm-envtest --as-service-user -0 |
  tr '\0' '\1' | tr '\1\n' '\n~' | grep '^DB2WORM_T' | sort > "${WORK}/command.env"
rm /usr/local/bin/db2worm-envtest
cat "${WORK}/systemd.env"
[[ "$(wc -l < "${WORK}/systemd.env")" -eq 10 ]] || fail "systemd did not read all lines"
diff "${WORK}/systemd.env" "${WORK}/command.env" || fail "service and command read different values"

step "Install again (upgrade)"
mkdir -p /etc/systemd/system/db2worm.service.d
printf '[Service]\nEnvironment=DB2WORM_OVERRIDE=1\n' > /etc/systemd/system/db2worm.service.d/override.conf
sha256sum /etc/db2worm/* > "${WORK}/etc.sha256"
before="$(main_pid)"
"${WORK}/unpacked/install.sh"
sha256sum -c --quiet "${WORK}/etc.sha256" || fail "the second installation changed the configuration"
[[ "$(main_pid)" != "${before}" ]] || fail "the upgrade did not restart the service"
[[ "$(systemctl show -p Environment --value db2worm)" == *DB2WORM_OVERRIDE=1* ]] || fail "the local override is gone"
[[ -z "$(find /usr/local/bin /etc/systemd/system -name '*.prev')" ]] || fail "backup copies are left"
sudo db2worm status > /dev/null

step "PostgreSQL may hand over WAL files, and nothing else"
id -u postgres > /dev/null 2>&1 || useradd --system --shell /bin/bash postgres
echo y | sudo db2worm wal-setup > /dev/null
handover="$(runuser -u postgres -- sudo -n -u db2worm /usr/local/bin/db2worm archive-wal "../x" c < /dev/null 2>&1 || true)"
[[ "${handover}" == Usage:* ]] || fail "archive-wal did not run for postgres: ${handover}"
for forbidden in status "--as-service-user auth status"; do
  # shellcheck disable=SC2086
  if runuser -u postgres -- sudo -n -u db2worm /usr/local/bin/db2worm ${forbidden} > /dev/null 2>&1; then
    fail "postgres may run: db2worm ${forbidden}"
  fi
done

step "Uninstall with the commands from README.md"
awk '/^```/ { inside = !inside; if (!inside && found) exit; block = ""; next }
     inside { block = block $0 "\n"; if (/disable --now db2worm/) found = 1 }
     END { printf "%s", block }' "${REPO}/README.md" > "${WORK}/uninstall.sh"
grep -q "disable --now db2worm" "${WORK}/uninstall.sh" || fail "README.md has no uninstall commands"
bash -euxo pipefail "${WORK}/uninstall.sh"
if systemctl cat db2worm > /dev/null 2>&1; then fail "the unit still exists"; fi
if pgrep -x db2wormd > /dev/null; then fail "db2wormd still runs"; fi
left="$(find /usr/bin /usr/local /etc/systemd /etc/sudoers.d -name '*db2worm*')"
[[ -z "${left}" ]] || fail "left behind: ${left}"
[[ -f /etc/db2worm/db2worm.toml && -f /var/lib/db2worm/catalog.db ]] || fail "configuration or catalog is gone"

echo
echo "OK"
