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
import subprocess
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
        win._checked_custom_dirs.clear()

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
        # 运行目录本身是符号链接时拒绝；本机没有符号链接权限时跳过该项
        target = os.path.join(self.root, "target")
        os.makedirs(target)
        os.makedirs(base + "2")
        try:
            os.symlink(target, os.path.join(base + "2", "run"), target_is_directory=True)
        except (OSError, NotImplementedError):
            return
        os.environ["SSH_MUX_SOCKET_DIR"] = base + "2"
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            win.runtime_dir()

    def test_custom_runtime_dir_requires_restricted_acl(self):
        # 自定义位置可能是共享目录：ACL 收紧失败时不留下 run 或临时目录并拒绝运行
        base = os.path.join(self.root, "shared")
        os.environ["SSH_MUX_SOCKET_DIR"] = base
        with mock.patch.object(win, "restrict_acl", return_value=False):
            with redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit):
                win.runtime_dir()
        self.assertIn("icacls", stderr.getvalue())
        self.assertFalse(os.path.exists(os.path.join(base, "run")))
        self.assertEqual(os.listdir(base), [])  # 临时目录也已清理

        # 已存在的自定义 run 目录若无法收紧 ACL，同样拒绝且不误删原目录
        existing_base = os.path.join(self.root, "existing_shared")
        existing_run = os.path.join(existing_base, "run")
        os.makedirs(existing_run)
        os.environ["SSH_MUX_SOCKET_DIR"] = existing_base
        with mock.patch.object(win, "restrict_acl", return_value=False):
            with redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit):
                win.runtime_dir()
        self.assertIn("icacls", stderr.getvalue())
        self.assertTrue(os.path.isdir(existing_run))

        # 默认位置在用户私有的 %LOCALAPPDATA% 下，收紧失败时沿用继承权限
        del os.environ["SSH_MUX_SOCKET_DIR"]
        os.environ["LOCALAPPDATA"] = os.path.join(self.root, "local")
        with mock.patch.object(win, "restrict_acl", return_value=False):
            self.assertEqual(
                win.runtime_dir(), os.path.join(self.root, "local", "ssh-mux", "run")
            )

    def test_restrict_acl_uses_system_icacls_and_handles_empty_domain(self):
        # USERDOMAIN 为空时不拼前导反斜杠，且使用 System32 下的绝对路径避免 CWD 劫持
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return subprocess.CompletedProcess(cmd, 0)

        os.environ["USERNAME"] = "alice"
        os.environ["USERDOMAIN"] = ""
        os.environ["SystemRoot"] = r"C:\WinTest"
        with mock.patch.object(win.subprocess, "run", fake_run):
            self.assertTrue(win.restrict_acl(r"C:\tmp\run"))
        self.assertEqual(len(calls), 1)
        cmd, kwargs = calls[0]
        self.assertEqual(cmd[0], os.path.join(r"C:\WinTest", "System32", "icacls.exe"))
        self.assertIn("alice:(OI)(CI)F", cmd)
        self.assertNotIn(r"\alice:(OI)(CI)F", cmd)
        self.assertIn("timeout", kwargs)

    def test_adopt_log_releases_inherited_handles(self):
        # sys.stdout.close() 不关闭 fd 1/2：adopt_log 必须释放继承的日志文件句柄，
        # 使子进程仍存活期间即可删除启动器打开的日志文件
        inherited = os.path.join(self.root, "inherited.log")
        adopted = os.path.join(self.root, "adopted.log")
        ready = os.path.join(self.root, "adopted.ready")
        code = (
            "import importlib.util, os, sys\n"
            "spec = importlib.util.spec_from_file_location('w', sys.argv[1])\n"
            "w = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(w)\n"
            "logf = open(sys.argv[2], 'a', encoding='utf-8')\n"
            "print('before', flush=True)\n"
            "w.adopt_log(logf)\n"
            "os.write(1, b'fd1-after\\n')\n"
            "os.write(2, b'fd2-after\\n')\n"
            "print('print-after', flush=True)\n"
            "open(sys.argv[3], 'w').close()\n"
            "sys.stdin.read()\n"
            "logf.close()\n"
        )
        with open(inherited, "wb") as out:
            proc = subprocess.Popen(
                [sys.executable, "-c", code, win.__file__, adopted, ready],
                stdin=subprocess.PIPE,
                stdout=out,
                stderr=subprocess.STDOUT,
            )
        try:
            deadline = time.time() + 15
            while not os.path.exists(ready) and time.time() < deadline:
                time.sleep(0.05)
            self.assertTrue(os.path.exists(ready), "子进程未完成 adopt_log")
            self.assertIsNone(proc.poll(), "子进程应仍处于运行状态")
            with open(inherited, encoding="utf-8") as f:
                self.assertEqual(f.read().split(), ["before"])
            self.assertTrue(win.unlink_quiet(inherited, timeout=2))
            self.assertFalse(os.path.exists(inherited))
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=15)
        self.assertEqual(proc.returncode, 0)
        with open(adopted, encoding="utf-8") as f:
            self.assertEqual(f.read().split(), ["print-after"])

    def test_ssh_config_resolves_alias_and_refuses_proxy(self):
        cfg = self.home_file(".ssh")
        os.makedirs(cfg, exist_ok=True)
        with open(os.path.join(cfg, "config"), "w", encoding="utf-8") as f:
            f.write(
                "Host myalias\n"
                "  HostName 10.1.2.3\n"
                "  IdentityFile ~/.ssh/id_rsa\n"
                "  User ignored\n"
                "Host direct\n"
                "  HostName 10.1.2.4\n"
                "  ProxyCommand none\n"
                "  ProxyJump none\n"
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
        # OpenSSH 显式禁用值 none 不被误拒
        self.assertEqual(win.ssh_config_for("direct"), ("10.1.2.4", None))
        for alias in ("proxied", "jumped"):
            with self.subTest(alias=alias), self.assertRaises(win.ConnectError):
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


def _bridge_sockets(a, b):
    def pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t1 = threading.Thread(target=pump, args=(a, b), daemon=True)
    t2 = threading.Thread(target=pump, args=(b, a), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    for sock in (a, b):
        try:
            sock.close()
        except OSError:
            pass


def _http_proxy_handler(seen):
    def handler(conn):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        head, rest = data.split(b"\r\n\r\n", 1)
        target = head.split(b"\r\n", 1)[0].split()[1].decode("ascii")
        host, port_text = target.rsplit(":", 1)
        port = int(port_text)
        seen.append((host, port))
        upstream = socket.create_connection((host, port), timeout=10)
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        if rest:
            upstream.sendall(rest)
        _bridge_sockets(conn, upstream)

    return handler


def _socks5_proxy_handler(seen):
    def recv_exact(conn, size):
        buf = b""
        while len(buf) < size:
            chunk = conn.recv(size - len(buf))
            if not chunk:
                raise EOFError
            buf += chunk
        return buf

    def handler(conn):
        ver, nmethods = recv_exact(conn, 2)
        if ver != 5:
            return
        recv_exact(conn, nmethods)
        conn.sendall(b"\x05\x00")
        head = recv_exact(conn, 4)
        atyp = head[3]
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET, recv_exact(conn, 4))
        elif atyp == 3:
            length = recv_exact(conn, 1)[0]
            host = recv_exact(conn, length).decode("ascii")
        else:
            return
        port = int.from_bytes(recv_exact(conn, 2), "big")
        seen.append((host, port))
        upstream = socket.create_connection((host, port), timeout=10)
        conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        _bridge_sockets(conn, upstream)

    return handler


class _LoopbackServer:
    def __init__(self, handler):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.port = self.srv.getsockname()[1]
        self.client = None

        def accept_and_serve():
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            self.client = conn
            try:
                handler(conn)
            except (OSError, EOFError):
                pass

        threading.Thread(target=accept_and_serve, daemon=True).start()

    def close(self):
        for sock in (self.client, self.srv):
            try:
                if sock is not None:
                    sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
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
        self.base_config = (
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
        self.write_config(self.base_config)
        self.logs = []
        self.connections = []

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
        with self.assertRaises(win.ConnectError) as raised:
            conn.connect()
        self.assertIn("认证失败", str(raised.exception))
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
        with self.assertRaises(win.ConnectError) as raised:
            conn.connect()
        self.assertIn("known_hosts", str(raised.exception))

    def test_known_hosts_is_appended_not_rewritten(self):
        # known_hosts 与 Win32-OpenSSH 共用：首次连接只追加一行，注释、标记行、
        # Paramiko 不支持或无法解析的行都原样保留
        other = paramiko.ECDSAKey.generate()
        original = (
            "# kept comment\n"
            f"@cert-authority *.example.com {other.get_name()} {other.get_base64()}\n"
            "sk.example.com sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t\n"
            "broken.example.com ssh-rsa AAAAB\n"
            f"other.example.com {other.get_name()} {other.get_base64()}"  # 末行没有换行
        )
        with open(self.known_hosts, "w", encoding="utf-8", newline="\n") as f:
            f.write(original)
        for _ in range(2):  # 第二次连接已有记录，不再追加
            conn = win.new_connection(mux._facade(), self.cp(), "A", self.log)
            conn.connect()
            conn.close()
        with open(self.known_hosts, encoding="utf-8", newline="") as f:
            content = f.read()
        self.assertTrue(content.startswith(original + "\n"), content)
        added = content[len(original) + 1 :].splitlines()
        self.assertEqual(len(added), 1, content)
        self.assertTrue(added[0].startswith(f"[127.0.0.1]:{self.a.port} "), added)

    def test_ssh_config_hostname_is_used_for_tcp(self):
        # hosts.conf 的 host 是 ~/.ssh/config 里的别名时，按 HostName 建立 TCP 连接
        os.makedirs(self.home_file(".ssh"), exist_ok=True)
        with open(os.path.join(self.home_file(".ssh"), "config"), "w", encoding="utf-8") as f:
            f.write("Host fake-a.invalid\n  HostName 127.0.0.1\n")
        win._ssh_config = None
        self.write_config(
            "[A]\nhost = fake-a.invalid\n"
            f"port = {self.a.port}\n"
            "user = alice\n"
            "password = pa\n"
        )
        conn = win.new_connection(mux._facade(), self.cp(), "A", self.log)
        self.addCleanup(conn.close)
        conn.connect()
        self.assertEqual(self.a.username, "alice")

    def test_connection_through_http_and_socks5_proxy(self):
        # 底层通道必须连接代理地址（而非目标主机），握手目标使用解析后的 HostName
        os.makedirs(self.home_file(".ssh"), exist_ok=True)
        with open(os.path.join(self.home_file(".ssh"), "config"), "w", encoding="utf-8") as f:
            f.write("Host fake-a.invalid\n  HostName 127.0.0.1\n")
        win._ssh_config = None

        # 1. 本机首段 HTTP CONNECT 代理 + ~/.ssh/config HostName
        http_seen = []
        http_proxy = _LoopbackServer(_http_proxy_handler(http_seen))
        self.addCleanup(http_proxy.close)
        self.write_config(
            "[A]\nhost = fake-a.invalid\n"
            f"port = {self.a.port}\n"
            "user = alice\npassword = pa\n"
            f"proxy = http\nproxy_host = 127.0.0.1\nproxy_port = {http_proxy.port}\n"
        )
        conn = win.new_connection(mux._facade(), self.cp(), "A", self.log)
        self.addCleanup(conn.close)
        client = conn.connect()
        self.assertEqual(http_seen, [("127.0.0.1", self.a.port)])
        self.assertEqual(_run_exec(client, "hostname")[:2], (0, b"hosta\n"))

        # 2. 本机首段 SOCKS5 代理
        socks_seen = []
        socks_proxy = _LoopbackServer(_socks5_proxy_handler(socks_seen))
        self.addCleanup(socks_proxy.close)
        self.write_config(
            "[A]\nhost = 127.0.0.1\n"
            f"port = {self.a.port}\n"
            "user = alice\npassword = pa\n"
            f"proxy = socks5\nproxy_host = 127.0.0.1\nproxy_port = {socks_proxy.port}\n"
        )
        conn2 = win.new_connection(mux._facade(), self.cp(), "A", self.log)
        self.addCleanup(conn2.close)
        client2 = conn2.connect()
        self.assertEqual(socks_seen, [("127.0.0.1", self.a.port)])
        self.assertEqual(_run_exec(client2, "whoami")[:2], (0, b"alice\n"))

        # 3. 跳板段代理：经 A 的 direct-tcpip 连接代理再握手到 B
        hop_seen = []
        hop_proxy = _LoopbackServer(_http_proxy_handler(hop_seen))
        self.addCleanup(hop_proxy.close)
        self.write_config(
            "[A]\nhost = 127.0.0.1\n"
            f"port = {self.a.port}\n"
            "user = alice\npassword = pa\n"
            "\n[B]\nhost = 127.0.0.1\n"
            f"port = {self.b.port}\n"
            "user = bob\npassword = pb\nvia = A\nvia_mode = jump\n"
            f"proxy = http\nproxy_host = 127.0.0.1\nproxy_port = {hop_proxy.port}\n"
        )
        conn3 = win.new_connection(mux._facade(), self.cp(), "B", self.log)
        self.addCleanup(conn3.close)
        client3 = conn3.connect()
        self.assertEqual(hop_seen, [("127.0.0.1", self.b.port)])
        self.assertEqual(_run_exec(client3, "hostname")[:2], (0, b"hostb\n"))

        # 4. 代理不可达时 fail-closed，不回退直连目标
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        dead_port = dead.getsockname()[1]
        dead.close()
        self.a.username = None
        self.write_config(
            "[A]\nhost = 127.0.0.1\n"
            f"port = {self.a.port}\n"
            "user = alice\npassword = pa\n"
            f"proxy = http\nproxy_host = 127.0.0.1\nproxy_port = {dead_port}\n"
        )
        conn4 = win.new_connection(mux._facade(), self.cp(), "A", self.log)
        with self.assertRaises(win.ConnectError) as raised:
            conn4.connect()
        self.assertIn("代理", str(raised.exception))
        self.assertIsNone(self.a.username)

    def test_jump_rejects_via_through_bastion(self):
        # 与 POSIX 的 jump_connect 一致：jump 模式不能经 shell 模式或用户名路由的堡垒机
        self.write_config(
            self.base_config
            + "\n[J]\nhost = 127.0.0.1\n"
            f"port = {self.b.port}\n"
            "user = carol\npassword = pc\nvia = S\nvia_mode = jump\n"
            "\n[G]\nhost = 127.0.0.1\n"
            f"port = {self.a.port}\n"
            "user = alice\npassword = pa\nrouting = username\n"
            "\n[T]\nhost = 10.0.0.1\nuser = bob\npassword = pb\nvia = G\nvia_mode = jump\n"
        )
        cp = self.cp()
        for alias in ("J", "T"):
            with self.subTest(alias=alias):
                with redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit):
                    win.ensure_jump(mux._facade(), cp, mux.get_host(cp, alias), quiet=True)
                self.assertIn("不能用 `via_mode=jump`", stderr.getvalue())

    # ---------- 连接守护进程 ----------

    def daemon(self, alias, persist=60):
        cp = self.cp()
        host = mux.get_host(cp, alias)
        paths = win.jump_paths(mux._facade(), cp, host)
        facade = mux._facade()
        facade.PERSIST = persist

        def serve():
            def connect():
                conn = win.new_connection(facade, cp, alias, self.log)
                self.connections.append(conn)
                return conn

            win._jump_serve(facade, cp, alias, paths, connect=connect)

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

    def test_jump_daemon_exits_when_ssh_connection_drops(self):
        # 无人 ping 时主循环也会检测到连接断开并退出
        cp, host, paths = self.daemon("A")
        self.connections[-1].client.get_transport().close()
        deadline = time.time() + 10
        while time.time() < deadline and os.path.exists(paths["endpoint"]):
            time.sleep(0.05)
        self.assertFalse(os.path.exists(paths["endpoint"]), "连接断开后主循环应自动移除端点并退出")

        # 刚断开即收到 ping 时应立即返回 False 并触发退出
        cp, host, paths = self.daemon("A")
        self.connections[-1].client.get_transport().close()
        self.assertFalse(win.jump_ping(mux._facade(), cp, host))
        deadline = time.time() + 10
        while time.time() < deadline and os.path.exists(paths["endpoint"]):
            time.sleep(0.05)
        self.assertFalse(os.path.exists(paths["endpoint"]), "ping 发现断线后应移除端点并退出")

    def test_jump_capture_reconnects_after_ssh_drop(self):
        # 远端断开后、旧守护进程尚未退出时直接调用 jump_capture：
        # 守护进程在打开通道前识别断线并返回 disconnected，客户端等旧实例退出后重连
        cp, host, paths = self.daemon("A")
        self.connections[-1].client.get_transport().close()

        def restart(*a, **kw):
            deadline = time.time() + 10
            while os.path.exists(paths["endpoint"]) and time.time() < deadline:
                time.sleep(0.05)
            self.assertFalse(os.path.exists(paths["endpoint"]), "旧守护进程应先退出再启动新实例")
            self.daemon("A")

        with mock.patch.object(win, "ensure_jump", side_effect=restart) as ensure:
            result = win.jump_capture(mux._facade(), cp, host, "echo recovered", 10)
        self.assertEqual(result, {"exit": 0, "output": "recovered\n"})
        ensure.assert_called_once()

    def test_jump_exec_and_capture_reject_missing_exit_status(self):
        # SSH 通道未返回 exit-status 就关闭时返回错误，不误报 status=ok/exit=-1
        cp, host, paths = self.daemon("A")
        with redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit):
            win.jump_capture(mux._facade(), cp, host, "__drop_no_exit__", 10)
        self.assertIn("退出码", stderr.getvalue())

        s, reader = win._request(
            mux._facade(), cp, host, {"cmd": "exec", "command": "__drop_no_exit__"}, 10
        )
        try:
            while True:
                kind, data = win.recv_frame(reader)
                if kind == b"R":
                    result = json.loads(data.decode())
                    break
        finally:
            reader.close()
            s.close()
        self.assertEqual(result["status"], "error")
        self.assertIn("退出码", result["error"])

    def test_jump_exec_keeps_output_sent_after_exit_status(self):
        # exit-status 先于剩余输出到达时，按 EOF 收尾，输出不丢失
        cp, host, paths = self.daemon("A")
        s, reader = win._request(
            mux._facade(), cp, host, {"cmd": "exec", "command": "__late_output__"}, 10
        )
        out = b""
        while True:
            kind, data = win.recv_frame(reader)
            if kind == b"R":
                result = json.loads(data.decode())
                break
            if kind == b"O":
                out += data
        s.close()
        self.assertEqual((result["status"], result["exit"], out), ("ok", 0, b"late\n"))

    def test_push_stream_reports_remote_failure(self):
        # 远端命令不读标准输入就退出：无论大文件（超过窗口触发 sendall 失败）还是
        # 小文件（进入缓冲后关闭通道），客户端都能拿到远端退出码与标准错误
        cp, host, paths = self.daemon("A")
        for name, size in (("big.bin", 4 << 20), ("small.bin", 16)):
            with self.subTest(name=name):
                source = os.path.join(self.root, name)
                with open(source, "wb") as f:
                    f.write(os.urandom(size))
                with open(source, "rb") as f:
                    r = win.jump_stream(mux._facade(), cp, host, "push", "nosuchcmd", f, 20)
                self.assertEqual(r["status"], "error")
                self.assertEqual(r["exit"], 127)
                self.assertIn("not found", r["error"])
        # 守护进程仍可继续服务
        self.assertEqual(win.jump_capture(mux._facade(), cp, host, "echo ok", 10)["output"], "ok\n")

    def test_capture_retries_only_when_request_was_not_sent(self):
        cp = self.cp()
        host = mux.get_host(cp, "A")
        calls = []

        def sent_but_lost(path, req, timeout):
            calls.append(req)
            return None, True

        with mock.patch.object(win, "rpc_sent", sent_but_lost):
            with redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit):
                win.jump_capture(mux._facade(), cp, host, "mv a b", 10)
        self.assertEqual(len(calls), 1)  # 命令可能已执行，不重试
        self.assertIn("未重试", stderr.getvalue())

        replies = [(None, False), ({"status": "ok", "exit": 0, "output": ""}, True)]
        with mock.patch.object(win, "rpc_sent", lambda *a: replies.pop(0)):
            with mock.patch.object(win, "ensure_jump") as ensure:
                result = win.jump_capture(mux._facade(), cp, host, "true", 10)
        self.assertEqual(result["exit"], 0)
        ensure.assert_called_once()  # 请求没发出去：启动守护进程后重试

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

    def test_shell_rebuild_failure_returns_error_without_exit(self):
        # 会话断开后重建也连不上：守护进程把错误回复给客户端，而不是因
        # SystemExit 直接退出
        cp = self.cp()
        plan = mux.build_shell_plan(cp, "S")
        session = mux.new_session(plan, self.log, cp, "S")
        self.addCleanup(session.close)
        session.start()
        self.a.close()  # 入口主机下线
        session.conn.client.get_transport().close()
        reply = mux.do_exec(session, {"command": "echo hi", "timeout": 10}, self.log)
        self.assertEqual(reply["status"], "error")
        self.assertIn("会话重建失败", reply["error"])
        self.assertIn("无法连接", reply["error"])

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
