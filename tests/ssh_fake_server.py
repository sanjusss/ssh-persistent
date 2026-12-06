"""Loopback SSH server built on Paramiko, standing in for real hosts in tests.

Each ``FakeHost`` listens on 127.0.0.1 and emulates just enough of a POSIX
machine for ssh-mux: password authentication, exec channels with a small
command set, a login shell for the pty session, and direct-tcpip forwarding so
``via`` chains can be exercised without any real network. Files named in
commands live under the host's ``root`` directory.
"""

import hashlib
import os
import posixpath
import queue
import re
import shlex
import socket
import threading
import time

import paramiko

HOSTS_BY_PORT = {}  # 模拟 `exec ssh -p PORT user@host` 时按端口查找目标主机
_HOST_KEY = None


def host_key():
    global _HOST_KEY
    if _HOST_KEY is None:
        _HOST_KEY = paramiko.ECDSAKey.generate()
    return _HOST_KEY


def printf(fmt, args):
    """实现会话用到的 printf 子集：%s、%d 与常见转义。"""

    def sub(match):
        if match.group(0) == "%%":
            return "%"
        return str(args.pop(0)) if args else ""

    text = re.sub(r"%[sd]|%%", sub, fmt)
    return (
        text.replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\t", "\t")
        .replace('\\"', '"')
        .replace("\\\\", "\\")
    )


def tokenize(statement):
    lexer = shlex.shlex(statement, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    return list(lexer)


class FakeMachine:
    """一台模拟主机上的命令解释器：exec 通道和登录 shell 共用。"""

    def __init__(self, host, user):
        self.host = host
        self.user = user
        self.cancel = threading.Event()  # 登录 shell 收到 Ctrl-C 时置位
        self.cwd = "/home/" + user

    # 绝对 POSIX 路径映射到主机根目录；相对路径按当前目录解析
    def resolve(self, path):
        path = path if path.startswith("/") else posixpath.join(self.cwd, path)
        return posixpath.normpath("/" + path.lstrip("/"))

    def vpath(self, path):
        return os.path.join(self.host.root, *self.resolve(path).split("/"))

    def run_line(self, line, stdin=None, shell=None):
        """执行一条 shell 语句（`;` 顺序、`&&` 短路、`>`/`<` 重定向）。

        返回 (code, stdout, stderr, close)；close 表示登录 shell 应当退出。
        """
        code, out, err, close = 0, b"", b"", False
        for group in self.split(tokenize(line), ";"):
            code, o, e, close = self.run_group(group, code, stdin, shell)
            out += o
            err += e
            if close:
                break
        return code, out, err, close

    @staticmethod
    def split(tokens, operator):
        groups, current = [], []
        for token in tokens:
            if token == operator:
                groups.append(current)
                current = []
            else:
                current.append(token)
        groups.append(current)
        return [g for g in groups if g]

    def run_group(self, tokens, last_code, stdin, shell):
        code, out, err, close = last_code, b"", b"", False
        for command in self.split(tokens, "&&"):
            command = [str(code) if t == "$?" else t for t in command]
            code, o, e, close = self.run_command(command, stdin, shell)
            out += o
            err += e
            if close or code != 0:
                break
        return code, out, err, close

    def run_command(self, tokens, stdin, shell):
        subshell = bool(tokens) and tokens[0] == "(" and tokens[-1] == ")"
        if subshell:
            tokens = tokens[1:-1]
        redirect_out = redirect_in = None
        args = []
        i = 0
        while i < len(tokens):
            if tokens[i] in (">", "<") and i + 1 < len(tokens):
                if tokens[i] == ">":
                    redirect_out = tokens[i + 1]
                else:
                    redirect_in = tokens[i + 1]
                i += 2
                continue
            args.append(tokens[i])
            i += 1
        if not args:
            return 0, b"", b"", False
        if redirect_in:
            try:
                with open(self.vpath(redirect_in), "rb") as f:
                    stdin = f.read()
            except OSError:
                return 1, b"", b"No such file\n", False
        code, text, error, close = self.dispatch(args, stdin, shell)
        out = text if isinstance(text, bytes) else text.encode()
        err = error if isinstance(error, bytes) else error.encode()
        if redirect_out:
            with open(self.vpath(redirect_out), "wb") as f:
                f.write(out)
            out = b""
        return code, out, err, close and not subshell

    def dispatch(self, argv, stdin, shell):
        """`stdin` 是字节串或按需读取的回调：只有真正读取标准输入的命令才调用它，
        `&&` 链里前面的命令才不会把通道输入读空。"""
        name = argv[0]

        def data():
            return b"" if stdin is None else (stdin() if callable(stdin) else stdin)

        if name == "exec":  # exec ssh ...：成功后当前 shell 即目标 shell
            return self.dispatch(argv[1:], stdin, shell)
        if name == "eval":
            code, out, err, close = self.run_line(argv[1], stdin=data, shell=shell)
            return code, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), close
        if name == "echo":
            return 0, " ".join(argv[1:]) + "\n", "", False
        if name == "printf":
            return 0, printf(argv[1], list(argv[2:])), "", False
        if name == "pwd":
            return 0, self.cwd + "\n", "", False
        if name == "cd":
            self.cwd = self.resolve(argv[1])
            return 0, "", "", False
        if name in ("exit", "logout"):
            return (int(argv[1]) if len(argv) > 1 and argv[1].isdigit() else 0), "", "", True
        if name == "hostname":
            return 0, self.host.hostname + "\n", "", False
        if name == "whoami" or argv == ["id", "-un"]:
            return 0, self.user + "\n", "", False
        if name == "tty":
            return 0, "/dev/pts/0\n", "", False
        if name == "uname":
            return 0, "Linux 6.8.0 x86_64\n", "", False
        if name == "stty":
            return 0, "50 220\n" if argv[1:] == ["size"] else "", "", False
        if name == "sleep":
            return (130 if self.cancel.wait(float(argv[1])) else 0), "", "", False
        if name == "test":
            return self.test(argv[1:])
        if name == "mkdir":
            os.makedirs(self.vpath(argv[-1]), exist_ok=True)
            return 0, "", "", False
        if name == "rm":
            for path in argv[1:]:
                if not path.startswith("-"):
                    try:
                        os.unlink(self.vpath(path))
                    except OSError:
                        pass
            return 0, "", "", False
        if name == "ls":
            path = argv[-1] if len(argv) > 1 else self.cwd
            names = sorted(os.listdir(self.vpath(path)))
            return 0, "\n".join(names) + ("\n" if names else ""), "", False
        if name == "cat":
            if not argv[1:] or argv[1] == "-":
                return 0, data(), "", False
            try:
                with open(self.vpath(argv[1]), "rb") as f:
                    return 0, f.read(), "", False
            except OSError:
                return 1, "", "cat: %s: No such file or directory\n" % argv[1], False
        if name == "sha256sum":
            try:
                with open(self.vpath(argv[1]), "rb") as f:
                    digest = hashlib.sha256(f.read()).hexdigest()
                return 0, "%s  %s\n" % (digest, argv[1]), "", False
            except OSError:
                return 1, "", "sha256sum: %s: No such file\n" % argv[1], False
        if name == "wc" and argv[1:2] == ["-c"]:
            try:
                size = len(data()) if len(argv) < 3 else os.path.getsize(self.vpath(argv[2]))
                label = "" if len(argv) < 3 else " " + argv[2]
                return 0, "%d%s\n" % (size, label), "", False
            except OSError:
                return 1, "", "wc: No such file\n", False
        if name == "ssh":
            return self.hop(argv, shell)
        return 127, "", "sh: 1: %s: not found\n" % name, False

    def test(self, args):
        negate = False
        args = list(args)
        while args and args[0] in ("!", "-"):
            negate = negate or args[0] == "!"
            args.pop(0)
        if args and args[0] in ("-f", "-L", "-d", "-e") and len(args) > 1:
            path = self.vpath(args[1])
            ok = {"-f": os.path.isfile, "-L": os.path.islink, "-d": os.path.isdir}.get(
                args[0], os.path.exists
            )(path)
            return (0 if ok != negate else 1), "", "", False
        return 1, "", "", False

    def hop(self, argv, shell):
        """模拟 `exec ssh -p PORT user@host`：先提示再读密码，成功后切换 shell。"""
        target = argv[-1]
        port = int(argv[argv.index("-p") + 1]) if "-p" in argv else 22
        user, _, _ = target.rpartition("@")
        remote = HOSTS_BY_PORT.get(port)
        if shell is None:
            return 255, "", "Permission denied\n", True
        shell.write("%s's password: " % target)
        password = shell.read_line()
        if remote is None or remote.accounts.get(user) != password:
            return 255, "", "Permission denied, please try again.\n", True
        self.host, self.user, self.cwd = remote, user, "/home/" + user
        remote.username = user
        return 0, "\r\n", "", False


class FakeHost:
    """一台模拟主机：账号、主机名和各自独立的文件根目录。"""

    def __init__(self, accounts, root, hostname):
        self.accounts = accounts
        self.root = root
        self.hostname = hostname
        self.user = next(iter(accounts))
        self.username = None  # 最近一次登录的账号，供测试断言
        for user in accounts:  # 每个账号的 home 目录与 /tmp 常备
            os.makedirs(os.path.join(root, "home", user), exist_ok=True)
        os.makedirs(os.path.join(root, "tmp"), exist_ok=True)
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        HOSTS_BY_PORT[self.port] = self
        threading.Thread(target=self.accept_loop, daemon=True).start()

    def banner(self, user):
        return "Welcome to %s (fake)\r\n%s@%s:~$ " % (self.hostname, user, self.hostname)

    def close(self):
        HOSTS_BY_PORT.pop(self.port, None)
        # Linux 上仅 close 不会唤醒阻塞在 accept 的线程，监听仍然有效；先 shutdown
        try:
            self.listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.listener.close()

    def accept_loop(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            transport = paramiko.Transport(client)
            transport.add_server_key(host_key())
            server = FakeServer(self, transport)
            try:
                transport.start_server(server=server)
            except Exception:
                transport.close()
                continue
            # 每个 transport 都要排空队列取出 channel；direct-tcpip 的转发
            # 在这里启动，会话 channel 交给各自的请求处理
            threading.Thread(target=self.drain, args=(transport, server), daemon=True).start()

    def drain(self, transport, server):
        while True:
            chan = transport.accept(timeout=10)
            if chan is None:
                if not transport.is_active():
                    return
                continue
            destination = server.directs.pop(chan.chanid, None)
            if destination is not None:
                threading.Thread(
                    target=self.serve_direct, args=(chan, destination), daemon=True
                ).start()

    def serve_exec(self, channel, command):
        # 线程在 exec 应答发出前就可能结束并关闭 channel，客户端的
        # exec_command 会因此报错；先让应报文先行
        time.sleep(0.05)
        if command == "__late_output__":
            # 模拟 OpenSSH 的时序：先发 exit-status，管道里剩余的输出随后才到
            try:
                channel.send_exit_status(0)
                time.sleep(0.3)
                channel.sendall(b"late\n")
                channel.close()
            except (OSError, EOFError):
                pass
            return
        if command == "__drop_no_exit__":
            # 模拟通道未返回 exit-status 即异常关闭，客户端不应误判为成功
            try:
                channel.sendall(b"partial\n")
                channel.close()
            except (OSError, EOFError):
                pass
            return
        machine = FakeMachine(self, channel.get_transport().get_username() or self.user)
        try:
            code, out, err, _ = machine.run_line(command, stdin=lambda: channel.makefile("rb").read())
            if out:
                channel.sendall(out)
            if err:
                channel.sendall_stderr(err)
            channel.send_exit_status(code)
            channel.close()
        except (OSError, EOFError):
            return

    def serve_direct(self, channel, destination):
        try:
            upstream = socket.create_connection(destination, timeout=10)
        except OSError:
            channel.close()
            return
        channel.settimeout(0.05)
        upstream.settimeout(0.05)
        try:
            while True:
                moved = False
                if channel.recv_ready():
                    data = channel.recv(65536)
                    if not data:
                        break
                    upstream.sendall(data)
                    moved = True
                try:
                    data = upstream.recv(65536)
                    if not data:
                        break
                    channel.sendall(data)
                    moved = True
                except socket.timeout:
                    pass
                if not moved:
                    time.sleep(0.01)
        except (OSError, EOFError):
            pass
        finally:
            channel.close()
            upstream.close()


class FakeServer(paramiko.ServerInterface):
    def __init__(self, host, transport):
        self.host = host
        self.transport = transport
        self.directs = {}  # direct-tcpip 通道号 -> 目标地址

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        if self.host.accounts.get(username) == password:
            self.host.username = username
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind in ("session", "direct-tcpip"):
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        threading.Thread(target=self.serve_shell, args=(channel,), daemon=True).start()
        return True

    def check_channel_exec_request(self, channel, command):
        threading.Thread(
            target=self.host.serve_exec,
            args=(channel, command.decode("utf-8", "replace")),
            daemon=True,
        ).start()
        return True

    def check_channel_direct_tcpip_request(self, chanid, origin, destination):
        self.directs[chanid] = destination
        return paramiko.OPEN_SUCCEEDED

    def serve_shell(self, channel):
        machine = FakeMachine(self.host, self.transport.get_username() or self.host.user)
        lines = queue.Queue()
        channel.sendall(self.host.banner(machine.user).encode())

        def reader():
            buf = b""
            while True:
                try:
                    data = channel.recv(4096)
                except Exception:
                    data = b""
                if not data:
                    lines.put(None)
                    return
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if b"\x03" in line:
                        machine.cancel.set()
                        line = line.replace(b"\x03", b"")
                    if line.strip():
                        lines.put(line)

        threading.Thread(target=reader, daemon=True).start()

        class ShellIO:
            """hop 提示密码并读取回答所需的交互接口。"""

            def read_line(inner):
                return (lines.get() or b"").decode("utf-8", "replace").rstrip("\r\n")

            def write(inner, text):
                channel.sendall(text.encode("utf-8"))

        try:
            while True:
                line = lines.get()
                if line is None:
                    return
                _, out, err, close = machine.run_line(
                    line.decode("utf-8", "replace"), shell=ShellIO()
                )
                if out or err:
                    channel.sendall(out + err)
                if close:
                    channel.close()
                    return
                channel.sendall(("%s@%s:~$ " % (machine.user, machine.host.hostname)).encode())
        except (OSError, EOFError):
            return
