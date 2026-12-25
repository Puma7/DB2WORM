#!/usr/bin/env bash
# Runs the LZL hotspare chain with two real SQL Servers and an SMB3 share:
#   primary: native backup -> .lzl + .lzr -> share
#   hotspare: fetch -> repair and unpack -> RESTORE + DBCC CHECKDB
#
# Uses the bundled LZLab in the directory layout of install.sh. No configuration names its path.
#
# Usage: lzlab_hotspare_chain.sh <directory with db2wormd and db2worm-restore>
# Needs docker, sudo, setpriv, python3, 7-Zip and a free port 445.
set -euo pipefail

BUILD_DIR="$(cd "$1" && pwd)"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MSSQL_IMAGE="${MSSQL_IMAGE:-mcr.microsoft.com/mssql/server:2022-CU16-ubuntu-22.04}"
export DB2WORM_MSSQL_PASSWORD="${DB2WORM_MSSQL_PASSWORD:-Db2Worm_Test!2026}"
export DB2WORM_SMB_PASSWORD="${DB2WORM_SMB_PASSWORD:-Chain-Share-Secret-2026}"
WORKDIR="$(mktemp -d)"
SHARE="${WORKDIR}/share"
TASK_DB="ChainDB"

cleanup() {
  sudo pkill -TERM -f "${WORKDIR}/bin/db2wormd serve " >/dev/null 2>&1 || true
  docker rm -f chain-primary chain-hotspare chain-samba >/dev/null 2>&1 || true
  sudo rm -rf "${WORKDIR}"
}
trap cleanup EXIT

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

# Same layout as packaging/linux/install.sh: bin/ and lib/db2worm/lzlab.
mkdir -p "${WORKDIR}/bin" "${WORKDIR}/lib/db2worm" "${SHARE}"
install -m 0755 "${BUILD_DIR}/db2wormd" "${BUILD_DIR}/db2worm-restore" "${WORKDIR}/bin/"
install -m 0755 "${REPO_DIR}/vendor/lzlab/linux-x64/lzlab" "${WORKDIR}/lib/db2worm/lzlab"
chmod 0755 "${WORKDIR}"

docker run -d --name chain-samba \
  -e NAME=sqlbackup -e USER=sqlbackup -e PASS="${DB2WORM_SMB_PASSWORD}" \
  -e UID=12345 -e GID=12345 \
  -p 127.0.0.1:445:445 \
  -v "${SHARE}:/storage" \
  -v "${REPO_DIR}/docker/samba-smb3.conf:/etc/samba/smb.conf:ro" \
  dockurr/samba:4.22.6 >/dev/null
sudo chown 12345:12345 "${SHARE}"

# Each server has its own data directory; only the share connects them.
start_server() {
  local role="$1" port="$2"
  mkdir -p "${WORKDIR}/${role}/staging"
  sudo chown -R 10001:0 "${WORKDIR}/${role}"
  docker run -d --name "chain-${role}" \
    -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e MSSQL_SA_PASSWORD="${DB2WORM_MSSQL_PASSWORD}" \
    -e MSSQL_MEMORY_LIMIT_MB=2048 \
    -p "127.0.0.1:${port}:1433" \
    -v "${WORKDIR}/${role}:${WORKDIR}/${role}" \
    "${MSSQL_IMAGE}" >/dev/null
}

sql() {
  local role="$1"
  shift
  local tool=(/opt/mssql-tools18/bin/sqlcmd -C)
  docker exec "chain-${role}" test -x /opt/mssql-tools18/bin/sqlcmd || tool=(/opt/mssql-tools/bin/sqlcmd)
  docker exec "chain-${role}" "${tool[@]}" -b -h -1 -W -S localhost -U sa -P "${DB2WORM_MSSQL_PASSWORD}" "$@"
}

as_service() {
  sudo setpriv --reuid=10001 --regid=0 --clear-groups env \
    HOME=/tmp PATH=/usr/bin:/bin \
    DB2WORM_MSSQL_PASSWORD="${DB2WORM_MSSQL_PASSWORD}" \
    DB2WORM_SMB_PASSWORD="${DB2WORM_SMB_PASSWORD}" \
    "$@"
}

write_config() {
  local role="$1" port="$2" login="$3"
  cat > "${WORKDIR}/${role}.toml" <<EOF
bind_addr = "127.0.0.1:8742"
locale = "en"
theme = "light"
data_dir = "${WORKDIR}/${role}"
mode = "production"
recovery_key_confirmed = true
encrypt_archives = false
network_profile = "offline_lan"

[server]
min_free_disk_gb = 1

[storage]
target_id = "chain-share"
vendor_profile = "generic_smb"
smb_unc = '\\\\127.0.0.1\\sqlbackup'
smb_username = "sqlbackup"
subdir = "DB2WORM"
quota_gb = 100
retention_days = 35
worm_lock_days = 0

[[connections]]
id = "sql"
name = "${role}"
engine = "mssql"
host = "127.0.0.1"
port = ${port}
username = "${login}"
password_env = "DB2WORM_MSSQL_PASSWORD"
trust_server_certificate = true
sql_server_staging_dir = "${WORKDIR}/${role}/staging"
enabled = true

[schedule]
full_hour_utc = 1
full_minute_utc = 5
diff_start_hour_utc = 5
diff_end_hour_utc = 21
diff_interval_hours = 4
diff_minute_utc = 5
log_interval_minutes = 10
log_offset_minute = 5
restore_test_weekday = 7
restore_test_hour_utc = 6
restore_test_minute_utc = 5

[notify]
reminder_hours = 6
EOF
}

start_server primary 14331
start_server hotspare 14332
write_config primary 14331 sa
write_config hotspare 14332 db2worm_standby
cat >> "${WORKDIR}/primary.toml" <<EOF

[[jobs]]
id = "lzl"
name = "LZL backup"
enabled = true
connection_id = "sql"
selection_mode = "selected"
selected_databases = ["${TASK_DB}"]

[jobs.compression]
format = "lz_lab"
encrypt = false
recovery_parity_k = 32
EOF
cat >> "${WORKDIR}/hotspare.toml" <<EOF

[[restore_tasks]]
id = "hotspare"
name = "Hotspare"
enabled = true
source_database = "${TASK_DB}"
source_worm_subdir = "DB2WORM"
target_connection_id = "sql"
restore_mode = "no_recovery"
poll_interval_minutes = 1
relocate_data_dir = "/var/opt/mssql/data"
verify_checkdb = true
EOF
chmod 0644 "${WORKDIR}"/*.toml

python3 - <<'PY'
import socket, time
for attempt in range(60):
    try:
        socket.create_connection(("127.0.0.1", 445), 1).close()
        break
    except OSError:
        time.sleep(1)
else:
    raise SystemExit("ERROR: the SMB3 share did not start")
PY
for role in primary hotspare; do
  for attempt in $(seq 1 60); do
    sql "${role}" -Q "SELECT 1" >/dev/null 2>&1 && break
    [[ "${attempt}" -lt 60 ]] || { docker logs "chain-${role}" | tail -40; fail "${role} SQL Server did not start"; }
    sleep 2
  done
done

echo "== Hotspare: login of the wizard instead of sa"
login_sql="$(<"${REPO_DIR}/crates/db2worm-db-mssql/src/standby_login.sql")"
login_sql="${login_sql//\{login\}/db2worm_standby}"
login_sql="${login_sql//\{password\}/${DB2WORM_MSSQL_PASSWORD}}"
# The script can run twice, from any database.
sql hotspare -d msdb -Q "${login_sql}"
sql hotspare -d msdb -Q "${login_sql}"

backup() {
  as_service "${WORKDIR}/bin/db2wormd" run-once --config "${WORKDIR}/primary.toml" --job lzl --action "$1"
}

# Fetches new backups, checks them with DBCC CHECKDB and compares the kind of sync with $1.
sync_hotspare() {
  as_service "${WORKDIR}/bin/db2wormd" run-standby --config "${WORKDIR}/hotspare.toml" --task hotspare --verify-now \
    > "${WORKDIR}/summary.txt"
  python3 - "${WORKDIR}/summary.txt" "$1" <<'PY'
import sys
text = open(sys.argv[1]).read()
print(text)
assert '"checkdb_passed": true' in text and f'"sync_action": "{sys.argv[2]}"' in text
PY
}

echo "== Primary: test database"
sql primary -Q "CREATE DATABASE ${TASK_DB}; ALTER DATABASE ${TASK_DB} SET RECOVERY FULL;"
sql primary -Q "
  CREATE TABLE ${TASK_DB}.dbo.Items (Id INT PRIMARY KEY, Val NVARCHAR(64));
  INSERT INTO ${TASK_DB}.dbo.Items VALUES (1, N'full');
  CREATE TABLE ${TASK_DB}.dbo.Payload (Id INT IDENTITY PRIMARY KEY, Data VARBINARY(8000) NOT NULL);
  INSERT INTO ${TASK_DB}.dbo.Payload (Data) SELECT TOP (2048) CRYPT_GEN_RANDOM(8000) FROM sys.all_columns a CROSS JOIN sys.all_columns b;"

echo "== Primary: FULL as .lzl"
backup full

echo "== Bundled LZLab is found without any setting"
as_service "${WORKDIR}/bin/db2wormd" doctor --config "${WORKDIR}/primary.toml" --json > "${WORKDIR}/doctor.json" \
  || { cat "${WORKDIR}/doctor.json"; fail "doctor failed"; }
python3 - "${WORKDIR}/doctor.json" <<'PY'
import json, sys
check = next(c for c in json.load(open(sys.argv[1]))["checks"] if c["name"] == "lzlab")
print(check)
# "warn" is right here: the job stores unencrypted .lzl archives on purpose.
assert check["status"] == "warn" and "LZLab v0.9.6" in check["detail"], check
PY


echo "== Primary: LOG as .lzl"
sql primary -Q "INSERT INTO ${TASK_DB}.dbo.Items VALUES (2, N'log 1');"
backup log

echo "== Share holds .lzl archives with repair data; one byte of the FULL gets damaged"
sudo python3 - "${SHARE}" <<'PY'
import json, pathlib, sys
share = pathlib.Path(sys.argv[1])
manifests = [json.loads(p.read_text()) for p in share.rglob("*.manifest.json")]
assert len(manifests) == 2, manifests
for m in manifests:
    assert m["archive_codec"] == "lz_lab_v1", m
    assert m["recovery_sidecar"]["format"].lower() == "lzlr01", m
archives = sorted(share.rglob("*.lzl"), key=lambda p: p.stat().st_size)
assert len(archives) == 2 and len(list(share.rglob("*.lzr"))) == 2, archives
full = archives[-1]
assert full.stat().st_size > 10 * 1024 * 1024, full
with full.open("r+b") as f:
    f.seek(full.stat().st_size // 2)
    byte = f.read(1)
    f.seek(-1, 1)
    f.write(bytes([byte[0] ^ 0xFF]))
print("damaged", full.name)
PY

echo "== Hotspare: fetch, repair, unpack, restore, DBCC CHECKDB"
sync_hotspare full_reseed
sudo python3 - "${WORKDIR}/hotspare/catalog.db" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
actions = [row[0] for row in con.execute("SELECT action FROM audit_events")]
print(sorted(set(actions)))
assert any("lzlab_repaired" in a for a in actions), actions
PY

echo "== A later LOG reaches the hotspare"
sql primary -Q "INSERT INTO ${TASK_DB}.dbo.Items VALUES (3, N'log 2');"
backup log
sync_hotspare incremental

echo "== The hotspare service fetches the next LOG on its own"
sql primary -Q "INSERT INTO ${TASK_DB}.dbo.Items VALUES (4, N'log 3');"
backup log
applied_lsn() {
  sudo python3 - "${WORKDIR}/hotspare/standby_state.json" <<'PY'
import json, sys
print(next(iter(json.load(open(sys.argv[1]))["entries"].values()))["applied_last_lsn"])
PY
}
before="$(applied_lsn)"
as_service "${WORKDIR}/bin/db2wormd" serve --config "${WORKDIR}/hotspare.toml" > "${WORKDIR}/service.log" 2>&1 &
service=$!
for attempt in $(seq 1 90); do
  [[ "$(applied_lsn)" != "${before}" ]] && break
  [[ "${attempt}" -lt 90 ]] || { tail -40 "${WORKDIR}/service.log"; fail "the hotspare service did not fetch the new LOG"; }
  sleep 2
done

echo "== The hotspare service runs the daily LZLab check and reports the damaged FULL"
for attempt in $(seq 1 60); do
  sudo python3 - "${WORKDIR}" <<'PY' && break
import json, pathlib, sqlite3, sys
work = pathlib.Path(sys.argv[1])
try:
    hotspare = json.loads((work / "hotspare/lzl_health.json").read_text())
    primary = json.loads((work / "primary/lzl_health.json").read_text())
except FileNotFoundError:
    sys.exit(1)
if not hotspare["last_passed_utc"] or not all(d["is_reported"] for d in hotspare["damages"]):
    sys.exit(1)
print(hotspare)
assert primary["packed"]["count"] == 4 and not primary["damages"], primary
assert hotspare["unpacked"]["count"] >= 4, hotspare
assert [(d["kind"], "_FULL_" in d["file_name"]) for d in hotspare["damages"]] == [("repaired", True)], hotspare
actions = {row[0] for row in sqlite3.connect(work / "hotspare/catalog.db").execute("SELECT action FROM audit_events")}
assert "lzlab.archive" in actions, actions
PY
  [[ "${attempt}" -lt 60 ]] || { tail -40 "${WORKDIR}/service.log"; fail "the daily LZLab check did not pass"; }
  sleep 3
done
sudo pkill -TERM -f "${WORKDIR}/bin/db2wormd serve "
wait "${service}" || true

echo "== Failover: the hotspare opens with all rows and passes DBCC CHECKDB"
sql hotspare -Q "RESTORE DATABASE ${TASK_DB} WITH RECOVERY;"
sql hotspare -Q "DBCC CHECKDB (${TASK_DB}) WITH NO_INFOMSGS, ALL_ERRORMSGS;"
rows="$(sql hotspare -Q "SET NOCOUNT ON; SELECT CONCAT((SELECT COUNT(*) FROM ${TASK_DB}.dbo.Items), '/', (SELECT COUNT(*) FROM ${TASK_DB}.dbo.Payload));" | tr -d '[:space:]')"
[[ "${rows}" == "4/2048" ]] || fail "expected 4/2048 rows on the hotspare, got ${rows}"

echo "== Recovery without the service: db2worm-restore unpacks the same .lzl files"
as_service "${WORKDIR}/bin/db2worm-restore" prepare \
  --smb-unc '\\127.0.0.1\sqlbackup' --smb-user sqlbackup --subdir DB2WORM \
  --database "${TASK_DB}" --target-db "${TASK_DB}_Manual" \
  --output-dir "${WORKDIR}/hotspare/manual" --relocate-data-dir /var/opt/mssql/data
sql hotspare -i "${WORKDIR}/hotspare/manual/restore.sql"
rows="$(sql hotspare -Q "SET NOCOUNT ON; SELECT COUNT(*) FROM ${TASK_DB}_Manual.dbo.Items;" | tr -d '[:space:]')"
[[ "${rows}" == "4" ]] || fail "expected 4 rows after the manual restore, got ${rows}"

echo "LZL HOTSPARE CHAIN PASSED on ${MSSQL_IMAGE}"
