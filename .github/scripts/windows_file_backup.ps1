# Files and folders on real Windows: the installed service backs up a file that another program
# locks and a SQLite database in use, and SQL Server does not notice the snapshot of the drive.
param([string]$SqlCmdTrust = "")
$ErrorActionPreference = "Stop"
$base = "http://127.0.0.1:8742"
$source = "C:\db2worm-files"
$copies = "C:\db2worm-copies"
$restored = "C:\ProgramData\DB2WORM\data\restored-files"
New-Item -ItemType Directory -Force -Path $source | Out-Null

function Get-SqlValue([string]$Query) {
  $trust = @($SqlCmdTrust -split " " | Where-Object { $_ })
  $out = & sqlcmd -S "127.0.0.1,1433" -U sa -P $env:DB2WORM_MSSQL_PASSWORD @trust -h -1 -W -b -Q "SET NOCOUNT ON; $Query"
  if ($LASTEXITCODE -ne 0) { throw "sqlcmd failed" }
  return ($out -join "`n").Trim()
}
function Get-Page { (Invoke-WebRequest -Uri "$base/files" -UseBasicParsing -TimeoutSec 20).Content }
function Send-Form([string]$Path, [hashtable]$Fields) {
  if ((Get-Page) -notmatch 'name="csrf_token" value="([^"]+)"') { throw "No CSRF token on the page" }
  $Fields["csrf_token"] = $Matches[1]
  Invoke-WebRequest -Uri "$base$Path" -Method Post -Body $Fields -Headers @{ Origin = $base } -UseBasicParsing | Out-Null
}
function Wait-Idle {
  Start-Sleep -Seconds 1
  for ($i = 0; $i -lt 120; $i++) {
    if ((Get-Page) -match 'data-running=""') { return }
    Start-Sleep -Seconds 1
  }
  throw "The run did not end"
}
function Get-ShadowCount { @(Get-CimInstance Win32_ShadowCopy).Count }

# Changes whenever SQL Server believes that somebody made a full backup.
$chain = "SELECT (SELECT COUNT(*) FROM msdb.dbo.backupset), MAX(differential_base_lsn) FROM sys.master_files WHERE database_id = DB_ID(N'WinIntegrationDB');"
$chainBefore = Get-SqlValue $chain
$shadowsBefore = Get-ShadowCount

Set-Content -Path "$source\app.py" -Value @'
import sqlite3, sys, time
con = sqlite3.connect(r"C:\db2worm-files\app.db")
con.execute("PRAGMA journal_mode = WAL")
con.execute("CREATE TABLE t (x)")
con.commit()
n = 0
while True:
    n += 1
    con.execute("INSERT INTO t VALUES (?)", (n,))
    con.commit()
    time.sleep(0.002)
'@
$app = Start-Process python -ArgumentList "$source\app.py" -PassThru -NoNewWindow
$locked = [IO.File]::Open("$source\locked.dat", "Create", "ReadWrite", "None")
try {
  $write = { param($text) $raw = [Text.Encoding]::ASCII.GetBytes($text); $locked.Position = 0; $locked.Write($raw, 0, $raw.Length); $locked.Flush() }
  & $write "first"
  Send-Form "/files/save" @{ name = "Files"; folders = $source; start_time = "03:00"; weekdays = "1"; full_every_days = "30"; format = "seven_zip"; enabled = "true"; local_copy_dir = $copies }
  Send-Form "/files/run" @{ id = "files" }
  Wait-Idle
  & $write "other"
  Send-Form "/files/run" @{ id = "files" }
  Wait-Idle

  $page = Get-Page
  if ($page -match "badge-err") { throw "The file backup reported a problem" }
  if ($page -notmatch '<option value="([^"]+)">') { throw "No file backup is listed" }
  Send-Form "/files/restore" @{ backup_id = $Matches[1] }
  Wait-Idle
  if ($app.HasExited) { throw "The backup disturbed the program that uses the SQLite database" }
} finally {
  $locked.Dispose()
  if (-not $app.HasExited) { $app.Kill() }
}

$target = Get-ChildItem $restored -Directory | Select-Object -First 1 -ExpandProperty FullName
$content = Get-Content "$target\C\db2worm-files\locked.dat" -Raw
if ($content -ne "other") { throw "The locked file has the content '$content'" }
& "C:\Program Files\DB2WORM\db2worm-restore.exe" --local-dir $copies --subdir "" files --job files --output-dir C:\db2worm-from-copy
if ($LASTEXITCODE -ne 0) { throw "The second copy cannot be restored" }
foreach ($folder in @($target, "C:\db2worm-from-copy")) {
  python -c "import sqlite3, sys; con = sqlite3.connect(sys.argv[1]); assert con.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'; n, top = con.execute('SELECT count(*), max(x) FROM t').fetchone(); assert n == top and n > 0, (n, top); print('SQLite rows:', n)" "$folder\C\db2worm-files\app.db"
  if ($LASTEXITCODE -ne 0) { throw "The SQLite database in $folder is damaged" }
}
if ((Get-ShadowCount) -ne $shadowsBefore) { throw "A snapshot of the drive was left behind" }
$chainAfter = Get-SqlValue $chain
if ($chainAfter -ne $chainBefore) { throw "The snapshot changed the backup chain of SQL Server: '$chainBefore' became '$chainAfter'" }
Write-Host "File backup of a locked file and a SQLite database in use passed; SQL Server chain: $chainAfter"
