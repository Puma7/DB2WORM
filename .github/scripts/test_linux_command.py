#!/usr/bin/env python3
"""Tests for packaging/linux/db2worm with stand-ins for sudo, runuser, systemctl and db2wormd."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "packaging" / "linux" / "db2worm"

STUBS = {
    "sudo": 'echo "sudo" >> "$CALLS"\nshift\nTEST_EUID=0 SUDO_USER=alice exec "$@"\n',
    # runuser -u <user> -- <command…>
    "runuser": 'echo "runuser $2" >> "$CALLS"\nshift 3\nexec "$@"\n',
    "id": 'if [[ "$1" == "-un" ]]; then echo "${TEST_USER:-root}"; else exec /usr/bin/id "$@"; fi\n',
    "visudo": 'cat "$2" >> "$CALLS"\n',
    # install -m 0440 -o root -g root <from> <to>
    "install": 'cp "$7" "$8"\n',
    "systemctl": 'echo "systemctl $*" >> "$CALLS"\n[[ "$1" != "${FAIL_SYSTEMCTL:-}" ]]\n',
    "journalctl": 'echo "journalctl $*" >> "$CALLS"\n',
    "db2wormd": 'echo "db2wormd $*" >> "$CALLS"\necho "secret=${DB2WORM_7Z_PASSWORD:-}" >> "$CALLS"\n'
    'echo "custom=${ERP_PASS_1:-}/${OTHER_PASS:-}" >> "$CALLS"\n'
    'if [[ "$1" == "archive-wal" ]]; then echo "wal=$(cat "$5")" >> "$CALLS"; fi\n'
    'if [[ "$1 $2" == "auth status" ]]; then\n'
    '  if [[ -n "${DB2WORM_ADMIN_TOKEN:-}" ]]; then s=env; else s=vault; fi\n'
    '  printf \'{\\n  "source": "%s"\\n}\\n\' "$s"\nelse\n  echo "output of $1"\nfi\n'
    '[[ -z "${FAIL_DAEMON:-}" || "$1 $2" != "${FAIL_DAEMON}"* ]]\n',
}


@unittest.skipUnless(os.name == "posix", "bash script for Linux servers")
class LinuxCommandTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bin = self.root / "bin"
        self.work = self.root / "work"
        self.bin.mkdir()
        self.work.mkdir()
        for name, body in STUBS.items():
            self.write_executable(self.bin / name, "#!/usr/bin/env bash\n" + body)
        self.config = self.root / "db2worm.toml"
        self.config.write_text('bind_addr = "127.0.0.1:8742"\nlocale = "en"\n')
        self.env_file = self.root / "db2worm.env"
        self.env_file.write_text("# comment\nDB2WORM_7Z_PASSWORD=\n")
        text = SCRIPT.read_text()
        for old, new in {
            "/etc/db2worm/db2worm.toml": self.config,
            "/etc/db2worm/db2worm.env": self.env_file,
            '"/usr/local/bin/db2wormd"': self.bin / "db2wormd",
            '"/etc/sudoers.d"': self.root,
            "${EUID}": "${TEST_EUID}",
        }.items():
            self.assertIn(old, text)
            text = text.replace(old, str(new))
        self.script = self.root / "db2worm"
        self.write_executable(self.script, text)
        self.calls = self.root / "calls"

    @staticmethod
    def write_executable(path, text):
        path.write_text(text)
        path.chmod(0o755)

    def run_command(self, *args, stdin="", euid="0", **env):
        self.calls.write_text("")
        result = subprocess.run(
            [str(self.script), *args],
            input=stdin,
            capture_output=True,
            text=True,
            cwd=self.work,
            env={
                "PATH": f"{self.bin}:{os.environ['PATH']}",
                "CALLS": str(self.calls),
                "TEST_EUID": euid,
                "LANG": "C.UTF-8",
                **env,
            },
            timeout=30,
        )
        return result, self.calls.read_text().splitlines()

    def test_daemon_runs_as_service_user_with_config_and_language(self):
        result, calls = self.run_command("status", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("runuser db2worm", calls)
        self.assertIn(f"db2wormd status --config {self.config} --lang en --json", calls)

    def test_plain_user_is_sent_through_sudo_and_keeps_the_language(self):
        _, calls = self.run_command("check", euid="1000", LANG="de_DE.UTF-8")
        self.assertEqual(calls[0], "sudo")
        self.assertIn(f"db2wormd doctor --config {self.config} --lang de", calls)

    def test_language_order_is_option_then_system_then_config(self):
        self.config.write_text("locale = 'de'\n")
        self.assertIn("Befehl", self.run_command("nope")[0].stderr)
        self.assertIn("command", self.run_command("--lang", "en", "nope")[0].stderr)
        self.assertEqual(self.run_command("--lang", "fr", "status")[0].returncode, 2)

    def test_secrets_file_is_read_as_data(self):
        marker = self.root / "executed"
        for line, expected in {
            f'DB2WORM_7Z_PASSWORD="a b$(touch {marker})#x"': f"a b$(touch {marker})#x",
            "DB2WORM_7Z_PASSWORD='it=1'": "it=1",
            "DB2WORM_7Z_PASSWORD=plain  ": "plain",
            # The rules of systemd for quotes and backslashes.
            r"DB2WORM_7Z_PASSWORD=a\\b\ c\d": r"a\b cd",
            r"DB2WORM_7Z_PASSWORD='a\b\\c\"d'": r"a\b\\c\"d'"[:-1],
            r'DB2WORM_7Z_PASSWORD="a\\b\"c\$d\e"': r'a\b"c$d\e',
            """DB2WORM_7Z_PASSWORD = 'a ' "b"c'd \r""": "a bc'd",
            "DB2WORM_7Z_PASSWORD=a\\\nb": "ab",
            "; DB2WORM_7Z_PASSWORD=no\n# DB2WORM_7Z_PASSWORD=no\nDB2WORM_7Z_PASSWORD=ümlaut€": "ümlaut€",
            "nonsense\nDB2WORM_7Z_PASSWORD='no\nDB2WORM_X=y'\nDB2WORM_7Z_PASSWORD=second": "second",
            "PATH=/nowhere\nDB2WORM_7Z_PASSWORD=last-line-without-newline": "last-line-without-newline",
        }.items():
            with self.subTest(line=line):
                self.env_file.write_text(line)
                result, calls = self.run_command("status")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"secret={expected}", calls)
        self.assertFalse(marker.exists())

    def test_postgresql_hands_over_wal_files_without_access_to_the_configuration(self):
        self.config.write_text(f'data_dir = "{self.root}"\n')
        self.env_file.write_text("DB2WORM_7Z_PASSWORD=x\n")
        wal = "0000000100000000000000AB"
        for name in (wal, f"{wal}.partial", f"{wal}.00000028.backup", "00000002.history"):
            with self.subTest(name=name):
                result, calls = self.run_command(
                    "archive-wal", name, "my cluster", stdin="wal-data", TEST_USER="db2worm"
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("wal=wal-data", calls)
                self.assertIn("secret=x", calls)
                call = next(c for c in calls if c.startswith("db2wormd archive-wal"))
                self.assertTrue(call.endswith(f"/{name} --wal-file {name} --database my cluster"))
        # PostgreSQL gives up on codes above 125; the copy never stays behind.
        failed, _ = self.run_command(
            "archive-wal", wal, "c", TEST_USER="db2worm", FAIL_DAEMON="archive-wal"
        )
        self.assertEqual(failed.returncode, 1)
        self.assertEqual(list(self.root.glob(".wal-in.*")), [])

        for args in (["../x", "c"], [wal], [wal, "--config"], [wal, ""], [wal, "c", "--json"], [f"{wal}/a", "c"]):
            with self.subTest(args=args):
                result, calls = self.run_command("archive-wal", *args, TEST_USER="db2worm")
                self.assertEqual(result.returncode, 1)
                self.assertEqual(calls, [])
        self.assertIn("wal-setup", self.run_command("archive-wal", wal, "c")[0].stderr)

    def test_wal_setup_allows_only_the_handover(self):
        user = self.current_user()
        rule = self.root / "db2worm-wal"
        self.run_command("wal-setup", user, stdin="n\n")
        self.assertFalse(rule.exists())
        self.assertEqual(self.run_command("wal-setup", "no-such-user")[0].returncode, 1)
        result, _ = self.run_command("wal-setup", user, stdin="y\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            rule.read_text().splitlines()[1],
            f"{user} ALL=(db2worm) NOPASSWD: /usr/local/bin/db2worm archive-wal *",
        )
        self.assertIn("archive_command = 'sudo -n -u db2worm", result.stdout)

    @staticmethod
    def current_user():
        return subprocess.run(["id", "-un"], capture_output=True, text=True, check=True).stdout.strip()

    def test_custom_password_names_come_from_the_config(self):
        self.config.write_text('[[connections]]\npassword_env = "ERP_PASS_1"\n')
        self.env_file.write_text("ERP_PASS_1=geheim\nOTHER_PASS=x\nPATH=/nowhere\n")
        result, calls = self.run_command("status")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("custom=geheim/", calls)

    def test_password_needs_a_yes_and_restarts_only_after_success(self):
        for answer in ("", "n\n", "\n"):
            _, calls = self.run_command("password", stdin=answer)
            self.assertFalse([c for c in calls if "auth set" in c or "restart" in c])
        _, calls = self.run_command("password", stdin="y\n")
        self.assertIn(f"db2wormd auth set --config {self.config} --generate", calls)
        self.assertEqual(calls[-1], "systemctl restart db2worm.service")
        result, calls = self.run_command("password", stdin="y\n", FAIL_DAEMON="auth set")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("systemctl restart db2worm.service", calls)

    def test_password_from_the_secrets_file_is_not_replaced_in_vain(self):
        self.env_file.write_text("DB2WORM_ADMIN_TOKEN=a-token-from-the-env-file\n")
        result, calls = self.run_command("password", stdin="y\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn(str(self.env_file), result.stderr)
        self.assertFalse([c for c in calls if "auth set" in c or "restart" in c])

    def test_support_bundle_belongs_to_the_caller_and_never_overwrites(self):
        result, calls = self.run_command("support", "bundle.json", SUDO_USER="alice")
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = self.work / "bundle.json"
        self.assertEqual(bundle.read_text(), "output of support-bundle\n")
        self.assertEqual(bundle.stat().st_mode & 0o777, 0o600)
        self.assertEqual(calls[-1], "runuser alice")

        bundle.write_text("mine")
        self.assertNotEqual(self.run_command("support", "bundle.json")[0].returncode, 0)
        self.assertEqual(bundle.read_text(), "mine")

        failed = self.run_command("sheet", "sheet.html", FAIL_DAEMON="recovery-sheet")[0]
        self.assertNotEqual(failed.returncode, 0)
        self.assertFalse((self.work / "sheet.html").exists())

    def test_status_warns_when_the_service_is_stopped(self):
        self.assertIn("not running", self.run_command("status", FAIL_SYSTEMCTL="is-active")[0].stderr)

    def test_advanced_commands_get_the_config_and_unknown_ones_are_refused(self):
        _, calls = self.run_command("config", "rollback")
        self.assertIn(f"db2wormd config rollback --config {self.config}", calls)
        result, calls = self.run_command("serve")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(calls, [])

    def test_web_explains_the_tunnel_only_for_local_addresses(self):
        self.assertIn("ssh -L 8742:127.0.0.1:8742", self.run_command("web")[0].stdout)
        self.config.write_text('bind_addr = "100.64.0.10:9000"\n')
        output = self.run_command("web")[0].stdout
        self.assertIn("http://100.64.0.10:9000", output)
        self.assertNotIn("ssh", output)

    def test_no_command_without_terminal_prints_help_and_missing_install_is_explained(self):
        self.assertIn("Usage:", self.run_command()[0].stdout)
        self.config.unlink()
        result, _ = self.run_command("status")
        self.assertEqual(result.returncode, 1)
        self.assertIn("install.sh", result.stderr)


if __name__ == "__main__":
    unittest.main()
