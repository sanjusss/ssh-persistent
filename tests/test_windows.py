"""Windows 原生后端的回归测试：回环假 SSH 服务器，不连接外部主机。

纯单元部分覆盖帧协议、端点令牌、文件锁、运行目录和 ssh_config 解析；
连接部分用 tests/ssh_fake_server.py 在本进程内模拟 SSH 服务器，
验证 Paramiko 连接链（含 via 多级）、ChannelSession 和两种守护进程。
"""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

redirect_stderr = contextlib.redirect_stderr

if os.name != "nt":
    raise unittest.SkipTest("Windows 原生后端仅在 Windows 上运行")

try:
    import paramiko
except ImportError:
    raise unittest.SkipTest("测试环境缺少 Paramiko，无法验证 Windows 后端")

SCRIPT = Path(__file__).resolve().parents[1] / "ssh-mux.py"
SPEC = importlib.util.spec_from_file_location("ssh_mux_win_tests", SCRIPT)
mux = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mux)
win = mux._win

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ssh_fake_server import FakeHost  # noqa: E402
sys.path.pop(0)  # 用完即恢复，不污染后续模块的导入搜索路径


class _StringReader:
    def __init__(self, data):
        self.data = data

    def read(self, size):
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk


class WindowsBackendTest(unittest.TestCase):
    """公共环境：独立的配置、运行目录和 USERPROFILE。"""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ssh-mux-win-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = str(self.temp.name)
        self.config_path = os.path.join(self.root, "hosts.conf")
        self.saved_env = dict(os.environ)
        os.environ["SSH_MUX_SOCKET_DIR"] = os.path.join(self.root, "run")
        os.environ["USERPROFILE"] = os.path.join(self.root, "home")
        os.makedirs(os.path.join(self.root, "home"), exist_ok=True)
        self.patches = [
            mock.patch.object(mux, "CONFIG_PATH", self.config_path),
            mock.patch.object(mux, "PERSIST", 60),
        ]
        for patch in self.patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(self.restore_env)
        win._ssh_config = None

    def restore_env(self):
        os.environ.clear()
        os.environ.update(self.saved_env)

    def write_config(self, text):
        with open(self.config_path, "w", encoding="utf-8") as f:
            f.write(text)

    def home_file(self, name):
        return os.path.join(self.root, "home", name)

    # ---------- 纯单元 ----------

    def test_frame_roundtrip_over_socketpair(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        client = socket.create_connection(srv.getsockname(), timeout=5)
        server, _ = srv.accept()
        self.addCleanup(lambda: (client.close(), server.close(), srv.close()))
        client.settimeout(10)
        server.settimeout(10)
        reader = server.makefile("rb")
        # 60KB 以内：同线程先发后读时回环缓冲足以容纳，避免理论上的相互阻塞
        for kind, data in ((b"O", b"hello"), (b"E", b""), (b"D", b"x" * 60000), (b"Z", b"")):
            win.send_frame(client, kind, data)
            self.assertEqual(win.recv_frame(reader), (kind, data))

    def test_frame_rejects_bad_header(self):
        reader = _StringReader(b"XXXXXXXX\npayload")
        with self.assertRaises(ValueError):
            win.recv_frame(reader)

    def test_frame_rejects_oversized_payload(self):
        # 头部声明超过 MAX_FRAME 的负载：按损坏流拒绝，不做巨型分配
        reader = _StringReader(b"D10000000\npayload")
        with self.assertRaises(ValueError):
            win.recv_frame(reader)

    def test_frame_reports_closed_connection(self):
        reader = _StringReader(b"O00000004\nab")
        with self.assertRaises(ConnectionError):
            win.recv_frame(reader)

    def test_endpoint_greeting_and_token(self):
        path = os.path.join(self.root, "endpoint")
        secret = win.new_secret()
        srv = win.listen(path, secret)
        self.addCleanup(srv.close)
        accepted = []
        threading.Thread(
            target=lambda: accepted.append(win.accept(srv, secret)), daemon=True
        ).start()
        port, file_secret = win.read_endpoint(path)
        self.assertEqual(file_secret, secret)
        sock, reader, echoed = win.connect_endpoint(path, 5)
        self.addCleanup(sock.close)
        # 服务端 accept 返回的连接也要关闭，避免套接字泄漏
        deadline = time.time() + 2
        while not accepted and time.time() < deadline:
            time.sleep(0.02)
        self.addCleanup(lambda: accepted[0].close() if accepted else None)
        self.assertEqual(echoed, secret)
        # 问候与令牌不匹配时，伪造的请求一律被拒
        self.assertTrue(win.token_ok({"cmd": "ping", "token": secret}, secret))
        self.assertFalse(win.token_ok({"cmd": "ping", "token": "f" * 48}, secret))
        self.assertFalse(win.token_ok(None, secret))
        self.assertFalse(win.token_ok({"cmd": "ping"}, secret))

    def test_endpoint_greeting_mismatch_closes(self):
        # 端口被其他进程占用且问候不匹配：connect_endpoint 拒绝并返回 None
        other = socket.socket()
        other.bind(("127.0.0.1", 0))
        other.listen(1)
        self.addCleanup(other.close)
        path = os.path.join(self.root, "endpoint2")
        with open(path, "w", encoding="ascii") as f:
            f.write(f"{other.getsockname()[1]} {win.new_secret()}\n")
        # 另一个线程只接受连接不发送问候
        def serve():
            try:
                conn, _ = other.accept()
                conn.recv(256)
                conn.close()
            except OSError:
                pass

        threading.Thread(target=serve, daemon=True).start()
        self.assertIsNone(win.connect_endpoint(path, 5))

    def test_rpc_roundtrip_and_failure(self):
        path = os.path.join(self.root, "endpoint3")
        secret = win.new_secret()
        srv = win.listen(path, secret)
        self.addCleanup(srv.close)

        def serve():
            try:
                conn = win.accept(srv, secret)
            except OSError:
                return
            with conn:
                line = conn.makefile("rb").readline(1 << 20)
                req = json.loads(line.decode())
                if win.token_ok(req, secret):
                    conn.sendall(json.dumps({"status": "ok", "echo": req["cmd"]}).encode() + b"\n")

        threading.Thread(target=serve, daemon=True).start()
        self.assertEqual(win.rpc(path, {"cmd": "ping"}, 5), {"status": "ok", "echo": "ping"})
        self.assertIsNone(win.rpc(os.path.join(self.root, "missing"), 1))

    def test_lock_exclusive_and_release(self):
        path = os.path.join(self.root, "test.lock")
        with win.lock_open(path) as first:
            self.assertTrue(win.lock_exclusive(first))
            with win.lock_open(path) as second:
                self.assertFalse(win.lock_exclusive(second))
        with win.lock_open(path) as third:
            self.assertTrue(win.lock_exclusive(third))

    def test_unlink_quiet_retries_transient_permission_error(self):
        # 过滤驱动对刚写文件的瞬态占用表现为 PermissionError：有界重试后成功
        path = os.path.join(self.root, "fresh.log")
        with open(path, "wb") as f:
            f.write(b"x")
        real = os.unlink
        calls = []

        def flaky(p):
            calls.append(p)
            if len(calls) == 1:
                raise PermissionError(32, "另一个程序正在使用此文件", p)
            real(p)

        # 整体替换 win.os：win.os is os，逐属性 patch 会波及全局 os 模块
        with mock.patch.object(win, "os", types.SimpleNamespace(unlink=flaky)):
            self.assertTrue(win.unlink_quiet(path, timeout=2))
        self.assertFalse(os.path.exists(path))
        # 文件不存在视为已删除，不抛异常
        self.assertFalse(win.unlink_quiet(os.path.join(self.root, "missing")))

    def test_runtime_dir_under_socket_dir(self):
        base = os.path.join(self.root, "custom")
        os.environ["SSH_MUX_SOCKET_DIR"] = base
        self.assertEqual(win.runtime_dir(), os.path.join(base, "run"))
        self.assertTrue(os.path.isdir(win.runtime_dir()))
        # 符号链接被拒绝；本机没有符号链接权限时跳过该项
        target = os.path.join(self.root, "target")
        os.makedirs(target)
        try:
            os.symlink(target, base + "2", target_is_directory=True)
        except (OSError, NotImplementedError):
            return
        os.environ["SSH_MUX_SOCKET_DIR"] = base + "2"
        with self.assertRaises(SystemExit):
            win.runtime_dir()

    def test_ssh_config_resolves_alias_and_refuses_proxy(self):
        cfg = self.home_file(".ssh")
        os.makedirs(cfg, exist_ok=True)
        with open(os.path.join(cfg, "config"), "w", encoding="utf-8") as f:
            f.write(
                "Host myalias\n"
                "  HostName 10.1.2.3\n"
                "  IdentityFile ~/.ssh/id_rsa\n"
                "  User ignored\n"
                "Host proxied\n"
                "  HostName 10.0.0.9\n"
                "  ProxyCommand nc %h %p\n"
                "Host jumped\n"
                "  ProxyJump other\n"
            )
        win._ssh_config = None
        hostname, identities = win.ssh_config_for("myalias")
        self.assertEqual(hostname, "10.1.2.3")
        self.assertEqual(identities, [os.path.expanduser("~/.ssh/id_rsa")])
        for alias in ("proxied", "jumped"):
            with self.subTest(alias=alias), self.assertRaises(SystemExit):
                win.ssh_config_for(alias)

    def test_http_proxy_handshake_reused_in_process(self):
        # Windows 后端复用 ssh_proxy 的 HTTP CONNECT 握手；_Preloaded 把
        # 握手阶段多读到的字节交还给 Paramiko
        module = win.proxy_module()
        seen = []

        def handler(conn):
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(4096)
            seen.append(data)
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\nleftover")

        server = _LoopbackServer(handler)
        self.addCleanup(server.close)
        deadline = time.time() + 10
        channel = module.TcpChannel("127.0.0.1", server.port, deadline)
        rest = module.http_connect(
            channel,
            {"host": "127.0.0.1", "port": server.port, "user": None, "password": None},
            {"host": "target.invalid", "port": 22},
            deadline,
            lambda message: None,
        )
        self.assertEqual(rest, b"leftover")
        self.assertTrue(seen[0].startswith(b"CONNECT target.invalid:22 HTTP/1.1\r\n"))
        wrapped = win._Preloaded(channel.sock, rest)
        self.assertEqual(wrapped.recv(8), b"leftover")
        channel.close()


class _LoopbackServer:
    def __init__(self, handler):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.client = None

        def accept_and_serve():
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            self.client = conn
            handler(conn)

        threading.Thread(target=accept_and_serve, daemon=True).start()

    def close(self):
        for sock in (self.client, self.srv):
            try:
                if sock is not None:
                    sock.close()
            except OSError:
                pass


class FakeHostTest(WindowsBackendTest):
    """带假 SSH 服务器的测试：覆盖连接链、会话与守护进程。"""

    def setUp(self):
        super().setUp()
        hosts = os.path.join(self.root, "hosts")
        self.a = FakeHost({"alice": "pa"}, os.path.join(hosts, "a"), "hosta")
        self.b = FakeHost({"bob": "pb", "carol": "pc"}, os.path.join(hosts, "b"), "hostb")
        self.addCleanup(self.a.close)
        self.addCleanup(self.b.close)
        self.known_hosts = win.known_hosts_path()
        self.write_config(
            "[A]\n"
            "host = 127.0.0.1\n"
            f"port = {self.a.port}\n"
            "user = alice\n"
            "password = pa\n"
            "\n"
            "[B]\n"
            "host = 127.0.0.1\n"
            f"port = {self.b.port}\n"
            "user = bob\n"
            "password = pb\n"
            "via = A\n"
            "via_mode = jump\n"
            "\n"
            "[S]\n"
            "host = 127.0.0.1\n"
            f"port = {self.b.port}\n"
            "user = bob\n"
            "password = pb\n"
            "via = A\n"
            "via_mode = shell\n"
        )
        self.logs = []

    def log(self, message):
        self.logs.append(message)

    def cp(self):
        return mux.load_config()

    # ---------- 连接链 ----------

    def test_jump_connection_and_capture(self):
        cp = self.cp()
        conn = win.new_connection(mux._facade(), cp, "A", self.log)
        self.addCleanup(conn.close)
        client = conn.connect()
        code, out, err = _run_exec(client, "echo hello; (exit 3)")
        self.assertEqual((code, out, err), (3, b"hello\n", b""))

    def test_via_chain_connects_through_direct_tcpip(self):
        cp = self.cp()
        conn = win.new_connection(mux._facade(), cp, "B", self.log)
        self.addCleanup(conn.close)
        client = conn.connect()
        code, out, _ = _run_exec(client, "hostname; whoami")
        self.assertEqual(code, 0)
        self.assertEqual(out, b"hostb\nbob\n")
        self.assertEqual(self.b.username, "bob")  # B 是独立的 Paramiko 登录

    def test_wrong_password_is_rejected(self):
        self.write_config(
            "[A]\nhost = 127.0.0.1\n"
            f"port = {self.a.port}\n"
            "user = alice\n"
            "password = wrong\n"
        )
        conn = win.new_connection(mux._facade(), self.cp(), "A", self.log)
        with redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit):
                conn.connect()
        self.assertIn("认证失败", stderr.getvalue())
        self.assertIsNone(self.a.username)

    def test_changed_host_key_is_rejected(self):
        # 已记录的主机密钥与服务器不一致时拒绝连接
        conn = win.new_connection(mux._facade(), self.cp(), "A", self.log)
        conn.connect()
        conn.close()
        with open(self.known_hosts, encoding="utf-8") as f:
            lines = [l for l in f.read().splitlines() if l.strip()]
        self.assertTrue(lines)
        key = paramiko.RSAKey.generate(2048)
        with open(self.known_hosts, "w", encoding="utf-8") as f:
            for line in lines:
                parts = line.split()
                f.write("%s %s %s\n" % (parts[0], key.get_name(), key.get_base64()))
        conn = win.new_connection(mux._facade(), self.cp(), "A", self.log)
        with redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit):
                conn.connect()
        self.assertIn("known_hosts", stderr.getvalue())

    # ---------- 连接守护进程 ----------

    def daemon(self, alias, persist=60):
        cp = self.cp()
        host = mux.get_host(cp, alias)
        paths = win.jump_paths(mux._facade(), cp, host)
        facade = mux._facade()
        facade.PERSIST = persist

        def serve():
            win._jump_serve(
                facade, cp, alias, paths, connect=lambda: win.new_connection(facade, cp, alias, self.log)
            )

        threading.Thread(target=serve, daemon=True).start()

        def stop():
            # 让守护线程退出，日志文件句柄随之释放，临时目录才能删除
            try:
                win.rpc(paths["endpoint"], {"cmd": "stop"}, 5)
            except OSError:
                pass
            deadline = time.time() + 5
            while os.path.exists(paths["endpoint"]) and time.time() < deadline:
                time.sleep(0.05)

        self.addCleanup(stop)
        deadline = time.time() + 10
        while time.time() < deadline:
            if os.path.exists(paths["endpoint"]) and win.jump_ping(mux._facade(), cp, host):
                return cp, host, paths
            time.sleep(0.05)
        self.fail("连接守护进程未就绪: %s" % self.logs)

    def test_jump_daemon_exec_capture_and_stream(self):
        cp, host, paths = self.daemon("A")
        result = win.jump_capture(mux._facade(), cp, host, "echo capture; (exit 4)", 10)
        self.assertEqual(result["exit"], 4)
        self.assertEqual(result["output"], "capture\n")

        # push/pull 走 stream 通道
        data = bytes(range(256)) * 40
        source = os.path.join(self.root, "blob.bin")
        with open(source, "wb") as f:
            f.write(data)
        with open(source, "rb") as f:
            r = win.jump_stream(mux._facade(), cp, host, "push", "cat > /tmp/pushed.bin", f, 20)
        self.assertEqual(r["status"], "ok")
        target = os.path.join(self.root, "pulled.bin")
        with open(target, "wb") as f:
            r = win.jump_stream(mux._facade(), cp, host, "pull", "cat < /tmp/pushed.bin", f, 20)
        self.assertEqual(r["status"], "ok")
        with open(target, "rb") as f:
            self.assertEqual(f.read(), data)
        # 远端文件不存在：命令失败并带回 stderr
        with open(os.path.join(self.root, "none.out"), "wb") as f:
            r = win.jump_stream(mux._facade(), cp, host, "pull", "cat < /tmp/missing", f, 20)
        self.assertNotEqual(r["status"], "ok")

    def test_jump_daemon_exec_streaming(self):
        cp, host, paths = self.daemon("A")
        request = {
            "cmd": "exec",
            "command": "echo one; echo two",
        }
        s, reader = win._request(mux._facade(), cp, host, request, 10)
        kinds = []
        result = None
        while True:
            kind, data = win.recv_frame(reader)
            if kind == b"R":
                result = json.loads(data.decode())
                break
            kinds.append((kind, data))
        s.close()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(kinds, [(b"O", b"one\ntwo\n")])

    def test_jump_daemon_idle_exit(self):
        cp, host, paths = self.daemon("A", persist=0.2)
        deadline = time.time() + 15
        while time.time() < deadline and os.path.exists(paths["endpoint"]):
            time.sleep(0.05)
        self.assertFalse(os.path.exists(paths["endpoint"]), "空闲后应移除端点并退出")

    def test_jump_exit_stops_daemon(self):
        cp, host, paths = self.daemon("A")
        self.assertTrue(win.jump_exit(mux._facade(), cp, host))
        self.assertFalse(os.path.exists(paths["endpoint"]))

    # ---------- shell 会话 ----------

    def test_shell_session_two_hops_exec_and_state(self):
        cp = self.cp()
        plan = mux.build_shell_plan(cp, "S")
        session = mux.new_session(plan, self.log, cp, "S")
        self.addCleanup(session.close)
        session.start()
        out, code = session.exec("hostname; whoami", 20)
        self.assertEqual(code, 0)
        self.assertIn("hostb", out)
        self.assertIn("bob", out)
        out, code = session.exec("cd /tmp && pwd", 20)  # 状态保留在当前 shell
        self.assertEqual((code, out.strip()), (0, "/tmp"))
        out, code = session.exec("(exit 7)", 20)
        self.assertEqual(code, 7)
        out, _ = session.exec("echo alive", 20)  # 子 shell 退出不影响会话
        self.assertEqual(out.strip(), "alive")
        out, code = session.exec("printf '中文输出'", 20)
        self.assertEqual((code, out), (0, "中文输出"))

    def test_shell_session_timeout_recovers(self):
        cp = self.cp()
        plan = mux.build_shell_plan(cp, "S")
        session = mux.new_session(plan, self.log, cp, "S")
        self.addCleanup(session.close)
        session.start()
        with self.assertRaises(TimeoutError):
            session.exec("sleep 30", 2)
        out, code = session.exec("echo after-timeout", 20)
        self.assertEqual((code, out.strip()), (0, "after-timeout"))

    def test_shell_session_exit_logs_out_and_rebuild_reconnects(self):
        cp = self.cp()
        plan = mux.build_shell_plan(cp, "S")
        session = mux.new_session(plan, self.log, cp, "S")
        session.start()
        with self.assertRaises(ConnectionError):
            session.exec("exit 0", 20)  # 退出登录后终端链关闭
        session.rebuild()
        out, code = session.exec("whoami", 20)
        self.assertEqual((code, out.strip()), (0, "bob"))
        session.close()

    def test_shell_session_wrong_password_fails_login(self):
        self.write_config(
            "[A]\nhost = 127.0.0.1\n"
            f"port = {self.a.port}\n"
            "user = alice\n"
            "password = pa\n"
            "\n"
            "[S]\n"
            "host = 127.0.0.1\n"
            f"port = {self.b.port}\n"
            "user = bob\n"
            "password = wrong\n"
            "via = A\n"
            "via_mode = shell\n"
        )
        cp = self.cp()
        plan = mux.build_shell_plan(cp, "S")
        session = mux.new_session(plan, self.log, cp, "S")
        # 错误密码：FAIL_RX 或通道关闭（服务器断开）先到都会报 ConnectionError
        with self.assertRaises(ConnectionError) as raised:
            session.start()
        message = str(raised.exception)
        self.assertTrue("登录失败" in message or "Permission denied" in message, message)


def _run_exec(client, command):
    chan = client.get_transport().open_session()
    chan.exec_command(command)
    chan.shutdown_write()
    out = chan.makefile("rb").read()
    err = chan.makefile_stderr("rb").read()
    return chan.recv_exit_status(), out, err


if __name__ == "__main__":
    unittest.main()
