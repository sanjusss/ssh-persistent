"""`host edit` 与 `state` 的回归测试；只操作临时配置文件，不连接外部主机。"""

import configparser
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "ssh-mux.py"
SPEC = importlib.util.spec_from_file_location("ssh_mux_manage_tests", SCRIPT)
mux = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mux)

BASE_CONFIG = """[hop]
host=hop.invalid

[db]
host=db.invalid
port=22
user=alice
password=secret
via=hop
via_mode=shell
proxy=http
proxy_host=proxy.invalid
proxy_port=8080
proxy_user=pu
proxy_password=proxy-secret-9
"""


class ManageCommandTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ssh-mux-manage-")
        self.addCleanup(self.temp.cleanup)
        self.config = Path(self.temp.name) / "hosts.conf"
        self.config.write_text(BASE_CONFIG, encoding="utf-8")
        patcher = mock.patch.object(mux, "CONFIG_PATH", str(self.config))
        patcher.start()
        self.addCleanup(patcher.stop)

    def read(self):
        cp = configparser.ConfigParser(interpolation=None)
        cp.read(self.config, encoding="utf-8")
        return cp

    def invoke(self, *argv):
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["ssh-mux.py", *argv]):
            with contextlib.redirect_stdout(out):
                mux.main()
        return out.getvalue()

    def test_edit_changes_only_given_fields(self):
        self.invoke("host", "edit", "db", "--port", "2222", "--user", "bob")
        sec = self.read()["db"]
        self.assertEqual(sec["port"], "2222")
        self.assertEqual(sec["user"], "bob")
        self.assertEqual(sec["password"], "secret")
        self.assertEqual(sec["via"], "hop")
        self.assertEqual(sec["proxy_host"], "proxy.invalid")

    def test_edit_keeps_password_by_default_and_can_clear(self):
        self.invoke("host", "edit", "db", "--port", "2200")
        self.assertEqual(self.read()["db"]["password"], "secret")
        self.invoke("host", "edit", "db", "--clear-password")
        self.assertNotIn("password", self.read()["db"])

    def test_edit_removes_via_and_mode(self):
        self.invoke("host", "edit", "db", "--no-via")
        sec = self.read()["db"]
        self.assertNotIn("via", sec)
        self.assertNotIn("via_mode", sec)

    def test_edit_clears_proxy_fields(self):
        self.invoke("host", "edit", "db", "--clear-proxy")
        sec = self.read()["db"]
        for key in (
            "proxy",
            "proxy_host",
            "proxy_port",
            "proxy_user",
            "proxy_password",
        ):
            self.assertNotIn(key, sec)

    def test_edit_direct_clears_other_proxy_fields(self):
        self.invoke("host", "edit", "db", "--proxy", "direct")
        sec = self.read()["db"]
        self.assertEqual(sec["proxy"], "direct")
        for key in ("proxy_host", "proxy_port", "proxy_user", "proxy_password"):
            self.assertNotIn(key, sec)

    def test_edit_rejects_unknown_via_without_writing(self):
        before = self.config.read_text(encoding="utf-8")
        with self.assertRaises(SystemExit):
            self.invoke("host", "edit", "db", "--via", "missing")
        self.assertEqual(self.config.read_text(encoding="utf-8"), before)

    def test_edit_rejects_staging_on_registered_host(self):
        with self.assertRaises(SystemExit):
            self.invoke("host", "edit", "db", "--staging", "hop")

    def test_edit_rejects_unknown_alias(self):
        with self.assertRaises(SystemExit):
            self.invoke("host", "edit", "missing", "--port", "22")

    def test_edit_rejects_proxy_fields_without_type(self):
        self.invoke("host", "remove", "db")
        self.invoke("host", "add", "db", "--host", "db.invalid")
        with self.assertRaises(SystemExit):
            self.invoke("host", "edit", "db", "--proxy-host", "x.invalid")

    def test_edit_empty_host_is_rejected(self):
        with self.assertRaises(SystemExit):
            self.invoke("host", "edit", "db", "--host", "")

    def test_edit_no_port_and_no_user_restore_defaults(self):
        self.invoke("host", "edit", "db", "--no-port", "--no-user")
        sec = self.read()["db"]
        self.assertNotIn("port", sec)
        self.assertNotIn("user", sec)
        self.assertEqual(sec["host"], "db.invalid")
        self.assertEqual(sec["password"], "secret")

    def test_edit_rejects_port_with_no_port(self):
        before = self.config.read_text(encoding="utf-8")
        with self.assertRaises(SystemExit):
            self.invoke("host", "edit", "db", "--port", "22", "--no-port")
        self.assertEqual(self.config.read_text(encoding="utf-8"), before)

    def test_state_json_masks_passwords(self):
        with mock.patch.object(mux, "jump_check", return_value=False):
            with mock.patch.object(mux, "ping_session", return_value=False):
                data = json.loads(self.invoke("state"))
        self.assertTrue(data["config"]["exists"])
        self.assertEqual(data["config"]["path"], str(self.config))
        hosts = {item["alias"]: item for item in data["hosts"]}
        self.assertEqual(hosts["db"]["port"], 22)
        self.assertEqual(hosts["db"]["via"], "hop")
        self.assertTrue(hosts["db"]["hasPassword"])
        self.assertTrue(hosts["db"]["proxy"]["hasPassword"])
        self.assertNotIn("secret", json.dumps(data))
        self.assertNotIn("proxy-secret-9", json.dumps(data))
        self.assertIn("environment", data)

    def test_state_reports_missing_config(self):
        self.config.unlink()
        data = json.loads(self.invoke("state"))
        self.assertFalse(data["config"]["exists"])
        self.assertEqual(data["hosts"], [])
        self.assertEqual(data["config"]["error"], "配置文件不存在")

    def test_state_environment_reports_pip_and_venv(self):
        with mock.patch.object(mux, "jump_check", return_value=False):
            data = json.loads(self.invoke("state"))
        environment = data["environment"]
        self.assertIn("ok", environment["pip"])
        self.assertIsInstance(environment["venv"], bool)
        self.assertIn("paramiko", environment)

    def test_list_missing_config_guides_host_add(self):
        self.config.unlink()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit):
                self.invoke("list")
        message = err.getvalue()
        self.assertIn("配置文件不存在", message)
        self.assertIn("host add", message)

    def test_save_config_permission_error_reports_sandbox_hint(self):
        err = io.StringIO()
        with mock.patch.object(
            mux.os,
            "makedirs",
            side_effect=PermissionError(1, "Operation not permitted"),
        ):
            with contextlib.redirect_stderr(err):
                with self.assertRaises(SystemExit):
                    self.invoke("host", "add", "web", "--host", "web.invalid")
        message = err.getvalue()
        self.assertIn("无法写入配置文件", message)
        self.assertIn("Operation not permitted", message)
        self.assertIn("沙箱", message)


if __name__ == "__main__":
    unittest.main()
