"""Windows 原生后端的真机集成测试。

设置 SSH_MUX_IT_HOST、SSH_MUX_IT_PORT(可选,默认 22)、SSH_MUX_IT_USER、
SSH_MUX_IT_PASSWORD 后运行；缺任一变量时整组跳过。远端只会在
/tmp/sshmux-it-<随机>/ 下创建临时文件并在结束时删除。
"""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

if os.name != "nt":
    raise unittest.SkipTest("Windows 原生后端仅在 Windows 上运行")

try:
    import paramiko  # noqa: F401
except ImportError:
    raise unittest.SkipTest("测试环境缺少 Paramiko，无法验证 Windows 后端")

IT = {
    name: os.environ.get(name)
    for name in ("SSH_MUX_IT_HOST", "SSH_MUX_IT_USER", "SSH_MUX_IT_PASSWORD")
}
IT_PORT = os.environ.get("SSH_MUX_IT_PORT", "22")
if not all(IT.values()):
    raise unittest.SkipTest(
        "需要 SSH_MUX_IT_HOST/SSH_MUX_IT_USER/SSH_MUX_IT_PASSWORD 指定真实服务器"
    )

SCRIPT = Path(__file__).resolve().parents[1] / "ssh-mux.py"


class RealServerTests(unittest.TestCase):
    TIMEOUT = 180

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ssh-mux-it-")
        self.addCleanup(self._cleanup_temp)
        self.root = str(self.temp.name)
        self.remote_dir = "/tmp/sshmux-it-%d" % int(time.time() * 1000 % 10000000)
        self.env = dict(os.environ)
        self.env.update(
            {
                "SSH_MUX_CONFIG": os.path.join(self.root, "hosts.conf"),
                "SSH_MUX_SOCKET_DIR": os.path.join(self.root, "run"),
                "USERPROFILE": os.path.join(self.root, "home"),
                "SSH_MUX_PERSIST": "180",
                "PYTHONIOENCODING": "utf-8",
            }
        )
        os.makedirs(self.env["USERPROFILE"])
        host, user, password = IT["SSH_MUX_IT_HOST"], IT["SSH_MUX_IT_USER"], IT["SSH_MUX_IT_PASSWORD"]
        with open(self.env["SSH_MUX_CONFIG"], "w", encoding="utf-8") as f:
            f.write(
                "[A]\n"
                f"host = {host}\n"
                f"port = {IT_PORT}\n"
                f"user = {user}\n"
                f"password = {password}\n"
                "\n"
                "[B]\n"
                f"host = {host}\n"
                f"port = {IT_PORT}\n"
                f"user = {user}\n"
                f"password = {password}\n"
                "via = A\n"
                "via_mode = shell\n"
            )
        # 远端清理先于任何远端操作注册：setUp 中途失败也不会留下 /tmp 目录
        self.addCleanup(self.cleanup_remote)
        result = self.run_cli("exec", "A", "mkdir -p %s && echo ready" % self.remote_dir)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.run_cli("exit", "--all")  # 每个用例从干净状态开始

    def _cleanup_temp(self):
        """清理本地临时目录。

        杀毒/过滤驱动可能瞬态占用刚写完的守护进程日志（占用方不出现在
        进程列表里，0.1 秒左右自行放手）；这种环境瞬态不算产品缺陷，
        重试后仍失败才判定失败。
        """
        last = None
        for _ in range(10):
            try:
                self.temp.cleanup()
                return
            except PermissionError as exc:
                last = exc
                time.sleep(0.2)
        raise last

    def cleanup_remote(self):
        try:
            self.run_cli("exec", "A", "rm -rf -- " + self.remote_dir)
        except Exception:
            pass
        try:
            self.run_cli("exit", "--all")
        except Exception:
            pass

    def run_cli(self, *args, timeout=None):
        return subprocess.run(
            [sys.executable, str(SCRIPT)] + list(args),
            env=self.env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout or self.TIMEOUT,
        )

    def local_path(self, name):
        return os.path.join(self.root, name)

    def test_jump_exec_exit_code_and_utf8(self):
        result = self.run_cli("exec", "A", 'echo 中文; (exit 3)')
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertIn("中文", result.stdout)

    def test_jump_status_and_exit_lifecycle(self):
        result = self.run_cli("status")
        self.assertIn("未连接", result.stdout)
        result = self.run_cli("connect", "A")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_cli("status")
        self.assertIn("已连接", result.stdout)
        result = self.run_cli("exit", "A")
        self.assertIn("已断开: A", result.stdout)
        result = self.run_cli("status")
        self.assertIn("未连接", result.stdout)

    def test_jump_push_pull_roundtrip(self):
        data = bytes((i * 7919 + 13) % 256 for i in range(70000))
        source = self.local_path("blob.bin")
        with open(source, "wb") as f:
            f.write(data)
        remote = self.remote_dir + "/blob.bin"
        result = self.run_cli("push", "A", source, remote)
        self.assertEqual(result.returncode, 0, result.stderr)
        pulled = self.local_path("blob.out")
        result = self.run_cli("pull", "A", remote, pulled)
        self.assertEqual(result.returncode, 0, result.stderr)
        with open(pulled, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).digest(), hashlib.sha256(data).digest())
        # 目标目录不存在：明确报错而不是静默成功
        result = self.run_cli("push", "A", source, self.remote_dir + "/missing/x.bin")
        self.assertNotEqual(result.returncode, 0)

    def test_shell_exec_through_first_hop(self):
        result = self.run_cli("exec", "B", "whoami; hostname")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(IT["SSH_MUX_IT_USER"], result.stdout)
        # 会话状态：cd 保留在同一个 shell
        result = self.run_cli("exec", "B", "cd /tmp && pwd")
        self.assertEqual(result.stdout.strip(), "/tmp")
        result = self.run_cli("exit", "B")
        self.assertIn("已断开: B", result.stdout)

    def test_shell_timeout_then_recovers(self):
        result = self.run_cli("exec", "--timeout", "3", "B", "sleep 30")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("3 秒", result.stderr)
        result = self.run_cli("exec", "B", "echo alive")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "alive")

    def test_hybrid_transport_push(self):
        data = b"hybrid payload " * 5000
        source = self.local_path("hybrid.bin")
        with open(source, "wb") as f:
            f.write(data)
        remote = self.remote_dir + "/hybrid.bin"
        result = self.run_cli("push", "--transport", "hybrid", "A", source, remote)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_cli("exec", "A", "sha256sum %s" % remote)
        self.assertEqual(
            result.stdout.split()[0], hashlib.sha256(data).hexdigest()
        )


if __name__ == "__main__":
    unittest.main()
