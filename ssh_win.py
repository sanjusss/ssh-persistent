"""Windows 原生后端：在进程内完成 SSH 连接，不调用 ssh.exe、sshpass 或 scp。

Linux/macOS 继续交给 OpenSSH 客户端；本模块只在 Windows 上由 ssh-mux.py 加载，
不随混合传输的执行器部署到远端。SSH 协议由 Paramiko 实现（仅 Windows 需要安装）。

- 连接：按 `via` 链逐跳建立 Transport，上一跳经 `direct-tcpip` 通道连接下一跳。
  各段的 HTTP/SOCKS5 代理握手复用 ssh_proxy.py 的代码：在进程内完成握手后，把
  字节通道直接交给 Paramiko，不经过 ProxyCommand 子进程，代理凭据也不落盘。
- shell 模式：在首跳 Transport 上申请 pty 并打开 shell，PtySession 的终端协议引擎
  原样复用，只是把伪终端换成 channel 加读线程。
- jump 模式：由连接守护进程持有 Transport，每条命令新建 channel，实现连接复用。
- 守护进程 IPC：CPython 在 Windows 上没有 AF_UNIX，改用回环 TCP。端点文件保存
  端口和令牌；服务端先发由令牌派生的问候，客户端核对后再发送令牌，双向确认身份。
"""

import contextlib
import hashlib
import hmac
import importlib.util
import json
import os
import queue
import select
import socket
import subprocess
import sys
import threading
import time

# 只在 Windows 上实际使用；用 getattr 取值，模块在其他平台也能导入（便于测试）
DAEMON_FLAGS = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
    subprocess, "CREATE_NEW_PROCESS_GROUP", 0
)
CONNECT_TIMEOUT = 20  # TCP 连接与 SSH 握手的期限（秒）
HANDSHAKE_TIMEOUT = 10  # 代理连接和握手共用的期限（秒）
IPC_AUTH_TIMEOUT = 10  # 守护进程等待客户端完成令牌认证的期限（秒）
TERM_WIDTH, TERM_HEIGHT = 220, 50  # 远端终端窗口，与 POSIX 后端的 TIOCSWINSZ 一致
FRAME_HEADER = 10  # 帧头：1 字节类型 + 8 位十六进制长度 + 换行


def die(msg):
    print(f"ssh-mux: {msg}", file=sys.stderr)
    sys.exit(1)


class ConnectError(ConnectionError):
    """建立 SSH 连接失败。

    连接在守护进程里建立（含会话重建），这里抛普通异常而不是 `die()`：
    `SystemExit` 会越过守护进程的 `except Exception`，让进程不回复就退出。
    """


_paramiko = None


def load_paramiko():
    """首次需要连接时再导入；只管理配置的命令不要求安装 Paramiko。"""
    global _paramiko
    if _paramiko is None:
        try:
            import paramiko
        except ImportError:
            die(
                "Windows 原生模式需要 Paramiko,请先执行:\n"
                f'  "{sys.executable}" -m pip install paramiko'
            )
        _paramiko = paramiko
    return _paramiko


_proxy_module = None


def proxy_module():
    """按文件位置加载 ssh_proxy.py，复用 HTTP/SOCKS5 握手。"""
    global _proxy_module
    if _proxy_module is None:
        spec = importlib.util.spec_from_file_location(
            "ssh_mux_proxy_win", os.path.join(os.path.dirname(os.path.abspath(__file__)), "ssh_proxy.py")
        )
        _proxy_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(_proxy_module)
    return _proxy_module


# ---------- 运行目录与文件锁 ----------


_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_IO_REPARSE_TAG_SYMLINK = 0xA000000C
_checked_custom_dirs = set()  # 本进程已确认收紧 ACL 的自定义运行目录


def _is_reparse_or_link(path):
    """拒绝符号链接及 Windows NTFS 目录联接点（Junction）。"""
    if os.path.islink(path):
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is not None:
        try:
            if isjunction(path):
                return True
        except OSError:
            pass
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return getattr(st, "st_reparse_tag", 0) in (
        _IO_REPARSE_TAG_MOUNT_POINT,
        _IO_REPARSE_TAG_SYMLINK,
    )


def _icacls_exe():
    """使用系统目录下的 icacls 绝对路径，避免 Windows 从当前工作目录劫持。"""
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return os.path.join(root, "System32", "icacls.exe")


def runtime_dir():
    """运行目录：`SSH_MUX_SOCKET_DIR`\\run 或 %LOCALAPPDATA%\\ssh-mux\\run。

    Windows 没有 uid 与 mode 位，目录私有性由 ACL 保证：新建时先在同级临时目录
    用 icacls 收紧到当前用户、SYSTEM 与 Administrators，再原子重命名为 run，
    避免收紧前的竞态窗口。
    默认位置在用户私有的 %LOCALAPPDATA% 下，收紧失败时沿用继承权限；
    自定义位置可能是共享目录，无论新建还是已存在，无法收紧权限就拒绝运行：
    端点文件里的令牌可以控制远程会话，不能让其他用户读到。
    """
    custom = os.environ.get("SSH_MUX_SOCKET_DIR")
    base = custom or os.path.join(
        os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "ssh-mux"
    )
    os.makedirs(base, exist_ok=True)
    path = os.path.join(base, "run")
    key = os.path.normcase(os.path.abspath(path))
    if not os.path.lexists(path):
        tmp = os.path.join(base, f".run.tmp.{os.getpid()}.{os.urandom(4).hex()}")
        os.mkdir(tmp, 0o700)
        renamed = False
        try:
            ok = restrict_acl(tmp)
            if not ok and custom:
                die(
                    f"无法用 icacls 把运行目录限制为当前用户私有: {path}；"
                    "请取消 SSH_MUX_SOCKET_DIR 使用默认位置，或指定只有当前用户可访问的目录"
                )
            try:
                os.rename(tmp, path)
                renamed = True
            except OSError:
                if not os.path.lexists(path):
                    raise
            else:
                if ok and custom:
                    _checked_custom_dirs.add(key)
        finally:
            if not renamed:
                try:
                    os.rmdir(tmp)
                except OSError:
                    pass
    if _is_reparse_or_link(path) or not os.path.isdir(path):
        die(f"运行目录必须是普通目录且不能是符号链接: {path}")
    if custom and key not in _checked_custom_dirs:
        if not restrict_acl(path):
            die(
                f"无法用 icacls 把运行目录限制为当前用户私有: {path}；"
                "请取消 SSH_MUX_SOCKET_DIR 使用默认位置，或指定只有当前用户可访问的目录"
            )
        _checked_custom_dirs.add(key)
    return path


def restrict_acl(path):
    """把目录的 ACL 收紧到当前用户、SYSTEM 和 Administrators，返回是否成功。"""
    username = os.environ.get("USERNAME")
    if not username:
        return False
    domain = os.environ.get("USERDOMAIN")
    user = f"{domain}\\{username}" if domain else username
    try:
        result = subprocess.run(
            [
                _icacls_exe(),
                path,
                "/inheritance:r",
                "/grant:r",
                f"{user}:(OI)(CI)F",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "/grant:r",
                "*S-1-5-32-544:(OI)(CI)F",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def lock_exclusive(fileobj):
    """排他字节锁，进程退出时由内核释放；语义同 flock(LOCK_EX | LOCK_NB)。"""
    import msvcrt

    fileobj.seek(0)
    try:
        msvcrt.locking(fileobj.fileno(), msvcrt.LK_NBLCK, 1)
        return True
    except OSError:
        return False


def unlock(fileobj):
    import msvcrt

    fileobj.seek(0)
    try:
        msvcrt.locking(fileobj.fileno(), msvcrt.LK_UNLCK, 1)
    except OSError:
        pass


def lock_open(path):
    """锁文件以二进制更新模式打开，msvcrt.locking 要求可寻址的句柄。"""
    return open(path, "a+b")


@contextlib.contextmanager
def locked(path, timeout=10):
    """在限定时间内等待并持有排他锁，退出时显式解锁。"""
    with lock_open(path) as f:
        deadline = time.time() + timeout
        while not lock_exclusive(f):
            if time.time() >= deadline:
                raise ConnectError(f"等待文件锁超时: {path}")
            time.sleep(0.05)
        try:
            yield
        finally:
            unlock(f)


def unlink_quiet(path, timeout=1.0):
    """删除文件并返回是否成功；文件不存在视为已删除。

    杀毒/过滤驱动可能瞬态占用刚写完的文件（占用方不出现在进程列表里），
    短暂重试即可等到它放手；超时放弃，由残留清理兜底。
    """
    deadline = time.time() + timeout
    while True:
        try:
            os.unlink(path)
            return True
        except FileNotFoundError:
            return False
        except PermissionError:
            if time.time() >= deadline:
                return False
            time.sleep(0.05)


# ---------- 守护进程 IPC：回环 TCP + 令牌 ----------


def new_secret():
    return os.urandom(24).hex()


def greeting(secret):
    """服务端身份：由端点文件中的令牌派生，端口被其他进程复用时核对失败。"""
    return b"ssh-mux " + hashlib.sha256(b"greet" + secret.encode()).hexdigest()[:32].encode() + b"\n"


def listen(path, secret):
    """在回环地址监听，再把端口和令牌写入端点文件；调用方先移除旧文件。

    先 listen 再写文件：写失败时关闭监听并上抛，不留下指向未监听端口的残端点。
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    try:
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        with open(path, "w", encoding="ascii") as f:
            f.write(f"{srv.getsockname()[1]} {secret}\n")
    except OSError:
        srv.close()
        raise
    return srv


def accept(srv, secret):
    """接受连接并立即发送问候；客户端核对身份后才发送令牌和请求。

    回环端口可能被本机其他进程连上：建立即断开或问候发送失败时关闭该
    连接并返回 None，监听不受影响；监听器本身的错误仍向上抛出。
    """
    conn, _ = srv.accept()
    try:
        conn.sendall(greeting(secret))
    except OSError:
        conn.close()
        return None
    return conn


def read_endpoint(path):
    try:
        with open(path, encoding="ascii") as f:
            port, secret = f.read().split()
        return int(port), secret
    except (OSError, ValueError):
        return None


def connect_endpoint(path, timeout):
    """连接端点并核对问候；返回 (套接字, 读取文件对象, 令牌)，失败返回 None。"""
    info = read_endpoint(path)
    if info is None:
        return None
    port, secret = info
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    reader = None
    try:
        s.connect(("127.0.0.1", port))
        reader = s.makefile("rb")
        if reader.readline(256) != greeting(secret):
            raise OSError("端点问候不匹配")
    except OSError:
        if reader is not None:
            try:
                reader.close()
            except OSError:
                pass
        s.close()
        return None
    return s, reader, secret


def token_ok(req, secret):
    token = req.get("token") if isinstance(req, dict) else None
    # compare_digest 只接受 ASCII 字符串；类型或内容异常一律按令牌无效处理
    return isinstance(token, str) and token.isascii() and hmac.compare_digest(token, secret)


def rpc(path, req, timeout=30):
    """向守护进程发一条 JSON 请求；连不上、问候不符或无响应返回 None。"""
    return rpc_sent(path, req, timeout)[0]


def rpc_sent(path, req, timeout=30):
    """同 `rpc`，另返回请求是否已发出：(响应或 None, sent)。

    sent 为真而响应为 None 时，守护进程可能已执行请求，调用方不应重试。
    """
    opened = connect_endpoint(path, timeout)
    if opened is None:
        return None, False
    s, reader, secret = opened
    req = dict(req)
    req["token"] = secret
    try:
        s.sendall(json.dumps(req, ensure_ascii=False).encode() + b"\n")
    except OSError:
        reader.close()
        s.close()
        return None, False
    try:
        data = reader.read()
    except OSError:
        return None, True
    finally:
        reader.close()
        s.close()
    try:
        return json.loads(data.decode()), True
    except (ValueError, UnicodeDecodeError):
        return {"status": "error", "error": "守护进程返回了无法解析的响应(可能已异常退出)"}, True


class _PrefixedReader:
    """把已预读的剩余字节与底层 reader 接成一个只读流。"""

    def __init__(self, prefix, reader):
        self.prefix = prefix or b""
        self.reader = reader

    def read(self, size=-1):
        if size == 0:
            return b""
        if self.prefix:
            if size is None or size < 0:
                data, self.prefix = self.prefix, b""
                return data + self.reader.read()
            data, self.prefix = self.prefix[:size], self.prefix[size:]
            return data
        return self.reader.read(size)

    def close(self):
        try:
            self.reader.close()
        except OSError:
            pass


def _read_request_line(sock, timeout, limit=4_000_000):
    """在总时限 timeout 内读取一行请求，返回 (行字节, 后续流读取器)。"""
    deadline = time.time() + timeout
    buf = b""
    while b"\n" not in buf and len(buf) < limit:
        remain = deadline - time.time()
        if remain <= 0:
            raise socket.timeout("等待请求超时")
        sock.settimeout(remain)
        chunk = sock.recv(65536)
        if not chunk:
            break
        buf += chunk
    if b"\n" in buf:
        line, rest = buf.split(b"\n", 1)
        line += b"\n"
    else:
        line, rest = buf, b""
    return line, _PrefixedReader(rest, sock.makefile("rb"))


def send_frame(sock, kind, data=b""):
    sock.sendall(kind + b"%08x\n" % len(data) + data)


MAX_FRAME = 1 << 20  # 帧负载上限；正常数据块 64KB，超限按损坏流处理


def recv_frame(reader):
    head = _read_exact(reader, FRAME_HEADER)
    kind = head[:1]
    size = int(head[1:9], 16)
    if size > MAX_FRAME:
        raise ValueError(f"帧长度超限: {size}")
    return kind, _read_exact(reader, size) if size else b""


def _read_exact(reader, size):
    data = b""
    while len(data) < size:
        chunk = reader.read(size - len(data))
        if not chunk:
            raise ConnectionError("连接守护进程关闭了连接")
        data += chunk
    return data


def spawn(args, log_path, env):
    """启动无控制台的后台进程；本后端的守护进程不派生任何子进程。"""
    with open(log_path, "ab") as logf:
        subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=logf,
            stderr=subprocess.STDOUT,
            creationflags=DAEMON_FLAGS,
            close_fds=True,
            env=env,
        )


def reconfigure_stdio():
    """远端输出按 UTF-8 写出：控制台本身支持 Unicode，重定向到管道时避免代码页编码失败。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(
                encoding=None if stream.isatty() else "utf-8", errors="backslashreplace"
            )
        except (AttributeError, ValueError, OSError):
            pass


def adopt_log(logf):
    """守护进程的标准输出、标准错误改写到 logf，并释放启动器传入的日志句柄。

    启动器把标准输出重定向到日志文件，继承的句柄不带 FILE_SHARE_DELETE，
    活着时日志文件无法删除。`sys.stdout.close()` 不会关闭底层 fd 1/2
    （标准流以 closefd=False 打开），这里把 fd 1/2 重定向到 NUL，
    旧句柄随之关闭，同时 fd 1/2 保持有效，不会被后续打开的文件复用。
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
            stream.close()
        except (OSError, ValueError, AttributeError):
            pass
    try:
        null = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null, 1)
            os.dup2(null, 2)
        finally:
            os.close(null)
    except OSError:
        pass
    sys.stdout = sys.stderr = logf


# ---------- 用户 SSH 配置与主机密钥 ----------


_ssh_config = None


def _has_proxy_option(options, key):
    val = options.get(key)
    return bool(val) and str(val).strip().lower() != "none"


def ssh_config_for(host):
    """读取 ~/.ssh/config 中该主机的 hostname 与 identityfile。

    只取连接目标与私钥路径；ProxyCommand/ProxyJump 不会被执行，配置了就拒绝连接，
    提示改用 hosts.conf 的 via/proxy 字段（OpenSSH 显式禁用值 none 除外）。
    """
    global _ssh_config
    path = os.path.expanduser("~/.ssh/config")
    if _ssh_config is None:
        _ssh_config = {}
        if os.path.isfile(path):
            try:
                cfg = load_paramiko().SSHConfig()
                with open(path, encoding="utf-8") as f:
                    cfg.parse(f)
                _ssh_config = cfg
            except Exception:
                _ssh_config = {}
    if not _ssh_config:
        return host, None
    try:
        options = _ssh_config.lookup(host)
    except Exception:
        return host, None
    if _has_proxy_option(options, "proxycommand") or _has_proxy_option(options, "proxyjump"):
        raise ConnectError(
            f"~/.ssh/config 为 {host} 指定了 ProxyCommand/ProxyJump，Windows 后端不会执行；"
            "请改用 hosts.conf 的 via/proxy 字段"
        )
    identities = [os.path.expanduser(p) for p in options.get("identityfile", [])]
    return options.get("hostname", host), identities or None


def known_hosts_path():
    """与 Win32-OpenSSH 共用 ~/.ssh/known_hosts；首次使用时创建空文件。"""
    directory = os.path.join(os.path.expanduser("~"), ".ssh")
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, "known_hosts")
    if not os.path.exists(path):
        with open(path, "ab"):
            pass
    return path


def load_known_hosts(keys, path):
    """逐行读入 known_hosts，跳过无法解析的行（同 OpenSSH）。

    Paramiko 的 `HostKeys.load` 遇到 base64 损坏的行会抛 InvalidHostKey 并中止，
    一行坏记录就会让所有连接失败。
    """
    entry_class = importlib.import_module("paramiko.hostkeys").HostKeyEntry
    with open(path, encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                entry = entry_class.from_line(line, lineno)
            except Exception:
                continue
            if entry is None or entry.key is None:
                continue
            for name in entry.hostnames:
                keys.add(name, entry.key.get_name(), entry.key)


def record_host_key(hostname, key):
    """首次连接时把主机密钥追加到 known_hosts，效果同 `StrictHostKeyChecking=accept-new`。

    只追加一行，不重写文件：Paramiko 的 `save_host_keys` 会整体重写，丢掉注释、
    `@cert-authority`/`@revoked` 标记和它不支持的密钥类型，而该文件与
    Win32-OpenSSH 共用。追加前在文件锁内重新读取，其他进程刚记录了同一主机时
    按已有记录核对，密钥不同则拒绝。
    """
    paramiko = load_paramiko()
    path = known_hosts_path()
    with locked(os.path.join(runtime_dir(), "known_hosts.lock")):
        current = paramiko.HostKeys()
        load_known_hosts(current, path)
        existing = current.lookup(hostname)
        if existing:
            recorded = existing.get(key.get_name())
            if recorded == key:
                return
            raise paramiko.BadHostKeyException(
                hostname, key, recorded or list(existing.values())[0]
            )
        if any(c in " \t\r\n\x00" for c in hostname):
            raise ConnectError(f"主机名含非法空白或控制字符，拒绝写入 known_hosts: {hostname!r}")
        line = f"{hostname} {key.get_name()} {key.get_base64()}\n".encode("utf-8")
        with open(path, "a+b") as f:
            f.seek(0, os.SEEK_END)
            if f.tell():
                f.seek(-1, os.SEEK_END)
                if f.read(1) not in (b"\n", b"\r"):
                    line = b"\n" + line  # 原文件末行没有换行时先补上
            f.seek(0, os.SEEK_END)
            f.write(line)


def accept_new_policy():
    paramiko = load_paramiko()

    class _AcceptNew(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client, hostname, key):
            record_host_key(hostname, key)
            client.get_host_keys().add(hostname, key.get_name(), key)

    return _AcceptNew()


# ---------- 字节通道适配 ----------


class _SocketChannel:
    """把已连接的套接字交给 ssh_proxy 的握手代码（select 只支持套接字）。"""

    def __init__(self, sock):
        self.sock = sock
        self.module = proxy_module()

    def read(self, size, deadline):
        r, _, _ = select.select([self.sock], [], [], max(0.0, deadline - time.time()))
        if not r:
            raise self.module.ProxyError("代理握手超时")
        try:
            return self.sock.recv(size)
        except OSError:
            raise self.module.ProxyError("代理连接中断")

    def write(self, data, deadline):
        while data:
            _, w, _ = select.select([], [self.sock], [], max(0.0, deadline - time.time()))
            if not w:
                raise self.module.ProxyError("代理握手超时")
            try:
                sent = self.sock.send(data)
            except OSError:
                raise self.module.ProxyError("代理连接中断")
            data = data[sent:]

    def shutdown_write(self):
        try:
            self.sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class _TransportChannel:
    """把上一跳打开的 direct-tcpip 通道交给握手代码：代理只能经上一跳访问时使用。"""

    def __init__(self, chan):
        self.chan = chan
        self.module = proxy_module()

    def _timeout(self, deadline):
        self.chan.settimeout(max(0.01, deadline - time.time()))

    def read(self, size, deadline):
        self._timeout(deadline)
        try:
            return self.chan.recv(size)
        except socket.timeout:
            raise self.module.ProxyError("代理握手超时")
        except OSError:
            raise self.module.ProxyError("代理连接中断")

    def write(self, data, deadline):
        self._timeout(deadline)
        try:
            self.chan.sendall(data)
        except socket.timeout:
            raise self.module.ProxyError("代理握手超时")
        except OSError:
            raise self.module.ProxyError("代理连接中断")

    def shutdown_write(self):
        try:
            self.chan.shutdown_write()
        except Exception:
            pass

    def close(self):
        try:
            self.chan.close()
        except Exception:
            pass


class _Preloaded:
    """先交出握手阶段多读到的字节，其余交给底层套接字或通道。"""

    def __init__(self, sock, prefix):
        self.sock = sock
        self.prefix = prefix or b""

    def recv(self, size, *args):
        if self.prefix:
            data, self.prefix = self.prefix[:size], self.prefix[size:]
            return data
        return self.sock.recv(size, *args)

    def __getattr__(self, name):
        return getattr(self.sock, name)


# ---------- 连接：via 链 + 代理握手 + 认证 ----------


class Connection:
    """按 via 链建立的 Transport 序列；关闭时整条链一起释放。"""

    def __init__(self, mux, cp, alias, log):
        self.mux, self.cp, self.alias, self.log = mux, cp, alias, log
        self.clients = []
        self.client = None

    def connect(self):
        paramiko = load_paramiko()
        try:
            segments = self.mux.plan_segments(self.cp, self.alias)  # 配置错误时直接拒绝
        except SystemExit:
            # 具体原因已由 die() 写到标准错误（守护进程里即日志）
            raise ConnectError(f"[{self.alias}] 连接配置无效(详见日志)") from None
        clients = []
        sock = None
        try:
            for seg in segments:
                # ~/.ssh/config 的 HostName 同时用于 TCP 连接、转发目标、代理目标和
                # 主机密钥记录，与 OpenSSH 一致
                hostname, identities = ssh_config_for(seg.entry.host)
                sock = self._underlying(seg, hostname, clients)
                if seg.proxy:
                    sock = self._proxy(seg, hostname, sock)
                client = self._auth(paramiko, seg, hostname, identities, sock)
                sock = None  # 已交由 client 的 Transport 持有
                clients.append(client)
        except BaseException:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            for c in clients:
                try:
                    c.close()
                except Exception:
                    pass
            raise
        self.clients = clients
        self.client = clients[-1]
        return self.client

    def alive(self):
        """整条链的 Transport 是否都还在；远端重启或网络中断后变为 False。"""
        if not self.clients:
            return False
        for c in self.clients:
            transport = c.get_transport()
            if transport is None or not transport.is_active():
                return False
        return True

    def close(self):
        for c in reversed(self.clients):
            try:
                c.close()
            except Exception:
                pass
        self.clients, self.client = [], None

    def _underlying(self, seg, host, clients):
        # 配置代理时底层通道连接代理地址，随后由 _proxy 在通道上发握手请求；
        # 无代理时直接连接目标主机地址
        if seg.proxy:
            dst_host, dst_port = seg.proxy.host, seg.proxy.port
            timeout = HANDSHAKE_TIMEOUT
            label = f"代理 {dst_host}:{dst_port}（{seg.origin} → {seg.entry.alias}）"
        else:
            dst_host, dst_port = host, seg.entry.port
            timeout = CONNECT_TIMEOUT
            label = f"{seg.entry.alias} ({dst_host}:{dst_port})"
        if seg.origin == "@local":
            try:
                return socket.create_connection((dst_host, dst_port), timeout=timeout)
            except OSError as exc:
                raise ConnectError(f"无法连接 {label}: {exc}") from None
        try:
            return clients[-1].get_transport().open_channel(
                "direct-tcpip", (dst_host, dst_port), ("127.0.0.1", 0), timeout=timeout
            )
        except Exception as exc:
            raise ConnectError(f"经 {seg.origin} 转发到 {label} 失败: {exc}") from None

    def _proxy(self, seg, host, sock):
        module = proxy_module()
        kind = seg.proxy.kind
        channel = _SocketChannel(sock) if isinstance(sock, socket.socket) else _TransportChannel(sock)
        deadline = time.time() + HANDSHAKE_TIMEOUT
        proxy, target = seg.proxy.to_dict(), {"host": host, "port": seg.entry.port}
        handshake = module.http_connect if kind == "http" else module.socks5_connect
        try:
            module.check_address(host, "目标")
            rest = handshake(channel, proxy, target, deadline, self.log)
        except (module.ProxyError, module.ProxyConfigError) as exc:
            channel.close()
            raise ConnectError(f"代理连接失败（{seg.origin} → {seg.entry.alias}）: {exc}") from None
        except BaseException:
            channel.close()
            raise
        self.log(f"{seg.origin} → {seg.entry.alias} 经 {kind} 代理 {proxy['host']}:{proxy['port']} 握手成功")
        return _Preloaded(sock, rest)

    def _auth(self, paramiko, seg, hostname, identities, sock):
        entry, target = seg.entry, seg.target
        routed = entry is not target  # 用户名路由：登录名为 <账号>/<目标IP>/any
        username = f"{entry.user}/{target.host}/any" if routed else entry.user
        password = entry.password or None
        client = paramiko.SSHClient()
        # 只读入记录、不登记文件名：Paramiko 不会再整体重写 known_hosts，
        # 新主机由 accept_new_policy 追加一行
        load_known_hosts(client.get_host_keys(), known_hosts_path())
        client.set_missing_host_key_policy(accept_new_policy())
        try:
            client.connect(
                hostname=hostname,
                port=entry.port,
                username=username,
                password=password,
                key_filename=identities,
                allow_agent=not password,
                look_for_keys=True,
                sock=sock,
                timeout=CONNECT_TIMEOUT,
                banner_timeout=30,
                auth_timeout=30,
            )
        except ConnectError:
            client.close()
            raise
        except paramiko.BadHostKeyException:
            client.close()
            raise ConnectError(
                f"[{entry.alias}] 主机密钥与 known_hosts 记录不一致，拒绝连接: {known_hosts_path()}"
            ) from None
        except paramiko.AuthenticationException as exc:
            client.close()
            hint = (
                "请检查密码"
                if password
                else "未找到可用密钥：请配置 password，或在 ~/.ssh 放置默认私钥、使用 ssh-agent"
            )
            raise ConnectError(f"[{entry.alias}] 认证失败（用户 {username}）: {exc}；{hint}") from None
        except paramiko.SSHException as exc:
            client.close()
            raise ConnectError(f"[{entry.alias}] SSH 协商失败: {exc}") from None
        except OSError as exc:
            client.close()
            raise ConnectError(f"[{entry.alias}] 连接中断: {exc}") from None
        except BaseException:
            client.close()
            raise
        client.get_transport().set_keepalive(30)
        self.log(f"已连接 {entry.addr()}" + ("（用户名路由）" if routed else ""))
        return client


def new_connection(mux, cp, alias, log):
    """shell 守护进程每次启动或重建会话时调用，返回尚未连接的 Connection。"""
    return Connection(mux, cp, alias, log)


# ---------- shell 模式：channel 上的 PtySession ----------


_session_classes = {}


def session_class(pty_module):
    """返回基于该 PtySession 实现的 Windows 会话类，按模块实例缓存。"""
    cls = _session_classes.get(id(pty_module))
    if cls is not None:
        return cls

    class _ChannelSession(pty_module.PtySession):
        """首跳 ssh 由 Paramiko 代替：远端 pty 是 channel，数据由读线程送入队列。

        本机 ssh 自己的口令提示不再出现，认证在连接阶段完成；用户名路由时堡垒机
        之后弹出的登录名和密码提示仍是远端提示，照常由正则引擎应答。
        """

        def __init__(self, plan, log, connect):
            super().__init__(plan, log)
            self.connect = connect  # 返回已连接的 Connection，供重建时重新调用
            self.conn = None
            self.chan = None
            self.chunks = None
            self.reader = None

        def _local_auth(self, auth):
            # 比较 pattern 而不是对象同一性：两处的正则来自不同 compile 调用，
            # 依赖 re 的进程级缓存恰好复用对象过于脆弱
            if auth and auth[0][0].pattern == pty_module.PW_RX.pattern:
                return auth[1:]
            return auth

        def _spawn(self, args):
            self.conn = self.connect()
            try:
                chan = self.conn.client.get_transport().open_session(timeout=CONNECT_TIMEOUT)
                chan.get_pty(term="dumb", width=TERM_WIDTH, height=TERM_HEIGHT)
                chan.invoke_shell()
            except Exception as exc:
                # start() 在 _spawn 之后才进入 try，这里自己释放刚建立的连接链
                self.conn.close()
                self.conn = None
                raise ConnectError(f"无法在入口主机打开终端: {exc}") from None
            self.chan = chan
            self.chunks = queue.Queue()
            # 读线程只持有本次 channel 和队列的局部引用，旧线程晚到时不会写进新会话
            self.reader = threading.Thread(
                target=self._read_loop, args=(chan, self.chunks), daemon=True
            )
            self.reader.start()

        def _connected(self):
            return self.chan is not None

        def _debug(self, msg):
            if pty_module.DEBUG_PTY:
                self.log("win: " + msg)

        def _read_loop(self, chan, chunks):
            try:
                while True:
                    data = chan.recv(65536)
                    if not data:
                        self._debug("channel 读线程收到 EOF")
                        break
                    chunks.put(data)
            except Exception as exc:
                self._debug("channel 读线程异常退出: %r" % (exc,))
            chunks.put(None)  # EOF 标记，主线程据此抛出 ConnectionError

        def _write(self, data):
            try:
                self.chan.sendall(data)
            except (OSError, EOFError) as exc:
                self._debug("channel 写入失败: %r" % (exc,))
                raise ConnectionError("通道已关闭(对端退出或网络断开)") from exc

        def _pump(self, timeout):
            # 控制接口是套接字，可以直接 select；终端数据来自读线程队列
            if self.control_socket is not None:
                r, _, _ = select.select([self.control_socket], [], [], 0)
                if r:
                    self.on_control()
            try:
                data = self.chunks.get(timeout=min(timeout, 0.25))
            except queue.Empty:
                return
            while data is not None:
                self._feed(data)
                try:
                    data = self.chunks.get_nowait()
                except queue.Empty:
                    return
            self._debug("channel 队列收到 EOF 标记")
            raise ConnectionError("通道已关闭(对端退出或网络断开)")

        def _release(self):
            if self.chan is not None:
                try:
                    self.chan.close()
                except Exception:
                    pass
            if self.reader is not None:
                self.reader.join(timeout=2)
                if self.reader.is_alive():
                    self._debug("旧 channel 读线程 2 秒内未退出")
            self.chan = self.reader = None
            self.chunks = None
            if self.conn is not None:
                self.conn.close()
                self.conn = None

    _session_classes[id(pty_module)] = _ChannelSession
    return _ChannelSession


# ---------- jump 模式：连接守护进程 ----------


def jump_paths(mux, cp, h):
    endpoint = mux.jump_sock_file(cp, h)
    return {
        "endpoint": endpoint,
        "lock": endpoint + ".lock",
        "log": endpoint + ".log",
        "err": endpoint + ".err",
    }


def jump_alive(paths):
    with lock_open(paths["lock"]) as lock:
        return not lock_exclusive(lock)


def jump_ping(mux, cp, h, timeout=5):
    r = rpc(mux.jump_sock_file(cp, h), {"cmd": "ping"}, timeout)
    return r is not None and r.get("status") == "ok"


def ensure_jump(mux, cp, h, quiet=False):
    """确保连接守护进程已建立到 h 的连接；复用已有连接时不重复提示。"""
    load_paramiko()
    # 与 POSIX 的 jump_connect 相同：先校验 via 链与代理配置再谈复用，
    # 配置改坏时已有连接也拒绝
    mux.jump_validate(cp, h)
    paths = jump_paths(mux, cp, h)
    if jump_ping(mux, cp, h):
        if not quiet:
            print(f"已连接: {h.alias} ({h.addr()})")
        return
    unlink_quiet(paths["err"])
    timeout = mux.daemon_boot_timeout(cp, h.alias)
    deadline = time.time() + timeout
    last_spawn = 0.0
    while True:
        if os.path.isfile(paths["err"]):
            with open(paths["err"], encoding="utf-8", errors="replace") as f:
                die(f"建立连接失败: {f.read().strip()}(日志 {paths['log']})")
        if jump_ping(mux, cp, h):
            if not quiet:
                print(f"已建立长连接: {h.alias} ({h.addr()}),空闲 {mux.PERSIST} 秒自动关闭")
            return
        if time.time() >= deadline:
            die(f"连接守护进程在 {timeout} 秒内不可用,日志: {paths['log']}")
        # 旧实例退出后重新拉起；锁已释放但端点残留说明进程已死，清掉残端点
        # （正常退出按“日志→端点→锁”的顺序收尾，这里只是兜底）
        if time.time() - last_spawn > 3 and not jump_alive(paths):
            if os.path.exists(paths["endpoint"]):
                unlink_quiet(paths["endpoint"])
            spawn(
                [sys.executable, os.path.abspath(mux.__file__), "_jdaemon", h.alias],
                paths["log"],
                mux.ssh_env(),
            )
            last_spawn = time.time()
        time.sleep(0.5)


def jump_exit(mux, cp, h):
    """停止连接守护进程；只清理已退出实例的残留文件。"""
    paths = jump_paths(mux, cp, h)
    if not os.path.exists(paths["endpoint"]):
        return False
    r = rpc(paths["endpoint"], {"cmd": "stop"}, 5)
    if r is not None and r.get("status") == "ok":
        # 等守护进程释放文件句柄（锁最后关闭）：客户端随后即可删除运行目录。
        # 期限放宽：守护进程收尾还包含关闭 SSH 连接等耗时步骤
        deadline = time.time() + 15
        while (os.path.exists(paths["endpoint"]) or jump_alive(paths)) and time.time() < deadline:
            time.sleep(0.1)
        return True
    if jump_alive(paths):
        die(f"{h.alias} 的连接守护进程仍持有锁，但控制接口无响应；未清理活动连接")
    for key in ("endpoint", "err"):
        unlink_quiet(paths[key])
    return False


def _request(mux, cp, h, req, timeout, quiet=True):
    ensure_jump(mux, cp, h, quiet=quiet)
    opened = connect_endpoint(mux.jump_sock_file(cp, h), timeout)
    if opened is None:
        die("无法连接连接守护进程")
    s, reader, secret = opened
    req = dict(req)
    req["token"] = secret
    try:
        s.sendall(json.dumps(req, ensure_ascii=False).encode() + b"\n")
    except OSError:
        reader.close()
        s.close()
        die("无法向连接守护进程发送请求")
    return s, reader


def jump_capture(mux, cp, h, command, timeout):
    """执行命令并收集输出，返回 {"exit", "output"}；输出合并 stdout 与 stderr。

    先直接请求，省去一次 ping；只有请求没发出去（守护进程未运行）或守护进程
    在打开通道前就确认 SSH 已断开（命令尚未执行）时才重连后重试。
    请求已发出却没有收到结果时命令可能已经执行，不再重试，避免把 `mv`、`rm`
    之类的命令执行两次。
    """
    mux.jump_validate(cp, h)
    path = mux.jump_sock_file(cp, h)
    req = {"cmd": "exec_capture", "command": command, "timeout": timeout}
    r, sent = rpc_sent(path, req, timeout + 30)
    if (r is None and not sent) or (r is not None and r.get("status") == "disconnected"):
        ensure_jump(mux, cp, h, quiet=True)
        r, sent = rpc_sent(path, req, timeout + 30)
    if r is None:
        die(
            "连接守护进程在执行期间无响应，命令可能已执行，未重试"
            if sent
            else "无法连接连接守护进程"
        )
    if r.get("status") != "ok":
        die(r.get("error", "未知错误"))
    return {"exit": r["exit"], "output": r["output"]}


def jump_exec(mux, cp, h, command):
    """执行命令，stdout/stderr 边收边写到本机，返回退出码。"""
    s, reader = _request(mux, cp, h, {"cmd": "exec", "command": command}, IPC_AUTH_TIMEOUT)
    # 连接与问候有期限；命令本身不限时，恢复阻塞读写
    s.settimeout(None)
    try:
        while True:
            kind, data = recv_frame(reader)
            if kind == b"O":
                sys.stdout.buffer.write(data)
            elif kind == b"E":
                sys.stderr.buffer.write(data)
            elif kind == b"R":
                sys.stdout.buffer.flush()
                sys.stderr.buffer.flush()
                result = json.loads(data.decode())
                if result.get("status") != "ok":
                    die(result.get("error", "未知错误"))
                return result["exit"]
    except (OSError, ValueError) as exc:
        # 守护进程中途退出：输出已写出的部分无法回收，明确报错而不是露 traceback
        sys.stdout.buffer.flush()
        sys.stderr.buffer.flush()
        die(f"连接守护进程无响应，命令结果不完整: {exc}")
    finally:
        reader.close()
        s.close()


def jump_stream(mux, cp, h, action, command, file, timeout):
    """用 channel 标准输入输出传输文件字节，返回 {"status", "exit", "error"}。"""
    s, reader = _request(
        mux, cp, h, {"cmd": "stream", "action": action, "command": command, "timeout": timeout}, timeout
    )
    try:
        if action == "push":
            for chunk in iter(lambda: file.read(65536), b""):
                send_frame(s, b"D", chunk)
            send_frame(s, b"Z")
        while True:
            kind, data = recv_frame(reader)
            if kind == b"D" and action == "pull":
                file.write(data)
            elif kind == b"R":
                return json.loads(data.decode())
    except (OSError, ValueError) as exc:
        # 守护进程中途退出：按失败返回，上层会给出传输失败信息并保留原文件
        return {"status": "error", "exit": None, "error": f"连接守护进程无响应: {exc}"}
    finally:
        reader.close()
        s.close()


_transfer_module = None


def transfer_module():
    global _transfer_module
    if _transfer_module is None:
        spec = importlib.util.spec_from_file_location(
            "ssh_mux_transfer_win",
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "ssh_transfer.py"),
        )
        _transfer_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(_transfer_module)
    return _transfer_module


def jump_scp(mux, cp, h, direction, src, dst, capture=False):
    """`scp` 的 Windows 等价物：经 channel 文件流传输，并校验长度与 SHA-256。"""
    import shlex

    module = transfer_module()

    def execute(command, limit):
        return jump_capture(mux, cp, h, command, limit)

    def stream(action, path, file, limit):
        quoted = shlex.quote(path)
        if action == "push":
            command = f"umask 077; cat > {quoted}"
        else:
            command = f"test -f {quoted} && test ! -L {quoted} && cat < {quoted}"
        result = jump_stream(mux, cp, h, action, command, file, limit)
        if result.get("status") != "ok":
            detail = str(result.get("error", "")).strip()[-300:]
            raise module.TransferError(
                f"SSH 文件流传输失败（退出码 {result.get('exit')}）: {detail}"
            )

    try:
        worker = module.Transfer(execute, stream, mux.XFER_TIMEOUT)
        method = worker.push if direction == "push" else worker.pull
        path = method(src, dst, "stream")
    except (module.TransferError, OSError, socket.timeout) as exc:
        die(str(exc))
    if capture:
        return subprocess.CompletedProcess([], 0, f"已传输: {path}\n", "")
    return 0


def jump_daemon_main(mux, alias):
    """连接守护进程入口：建立到 alias 的连接，按请求打开 channel。"""
    cp = mux.load_config()
    h = mux.get_host(cp, alias)
    paths = jump_paths(mux, cp, h)
    os.makedirs(os.path.dirname(paths["endpoint"]), exist_ok=True)
    with lock_open(paths["lock"]) as lock:
        if not lock_exclusive(lock):
            return 0
        # 启动器把本进程标准输出重定向到日志，该句柄活到进程退出，Windows 上
        # 期间日志文件无法删除。换成独立句柄交给 _jump_serve 在端点移除前关闭。
        redirect = open(paths["log"], "a", buffering=1, encoding="utf-8")
        adopt_log(redirect)
        return _jump_serve(mux, cp, alias, paths, redirect=redirect)


def _jump_serve(mux, cp, alias, paths, connect=None, redirect=None):
    """`redirect` 是进程入口为替代继承句柄而打开的日志句柄，退出时先关闭再移除端点。"""
    logf = open(paths["log"], "a", buffering=1, encoding="utf-8")
    guard = threading.Lock()
    log_closed = False

    def log(msg):
        with guard:
            if log_closed:
                return
            try:
                logf.write(time.strftime("[%H:%M:%S] ") + msg + "\n")
            except (OSError, ValueError):
                pass

    def close_logs():
        nonlocal log_closed
        with guard:
            log_closed = True
            try:
                logf.close()
            except OSError:
                pass
            if redirect is not None:
                try:
                    redirect.close()
                except OSError:
                    pass

    unlink_quiet(paths["err"])
    conn = None
    srv = None
    try:
        try:
            load_paramiko()
            conn = connect() if connect is not None else new_connection(mux, cp, alias, log)
            conn.connect()
        except (Exception, SystemExit) as exc:
            detail = "启动中断(详见日志)" if isinstance(exc, SystemExit) else str(exc)
            with open(paths["err"], "w", encoding="utf-8") as f:
                f.write(detail)
            log(f"建立连接失败: {detail}")
            return 1
        secret = new_secret()
        try:
            srv = listen(paths["endpoint"], secret)
        except OSError as exc:
            log(f"监听创建失败: {exc}")
            return 1
        srv.settimeout(1.0)
        state = {"last": time.time(), "active": 0, "stop": False}
        log(f"连接守护进程就绪，端点 {paths['endpoint']}")
        while True:
            with guard:
                if state["stop"]:
                    break
                idle = state["active"] == 0 and time.time() - state["last"] > mux.PERSIST
            if idle:
                log(f"空闲超过 {mux.PERSIST} 秒,退出")
                break
            if not conn.alive():
                # 远端重启或网络中断：守护进程退出，下一条命令由 ensure_jump 重新连接。
                # 否则 ping 仍然成功，失败的请求还会刷新空闲计时，连接一直无法恢复
                log("SSH 连接已断开,退出")
                break
            try:
                client_sock = accept(srv, secret)
            except socket.timeout:
                continue
            except OSError:
                break
            if client_sock is None:
                continue  # 连接建立即断开或问候发送失败，不影响监听
            with guard:
                state["last"] = time.time()
                state["active"] += 1
            threading.Thread(
                target=_jump_handle,
                args=(mux, alias, conn, client_sock, secret, state, guard, log),
                daemon=True,
            ).start()
    finally:
        if srv is not None:
            srv.close()
        if conn is not None:
            conn.close()
        if srv is not None:
            log("连接守护进程退出")
        close_logs()
        if srv is not None:
            # 端点最后移除：客户端等它消失时，日志等文件句柄已全部释放；
            # 删除带重试，失败时残留由 ensure_jump 的重新拉起兜底
            unlink_quiet(paths["endpoint"])
    return 0


class _ClientDisconnected(Exception):
    """本机 IPC 客户端断开连接。"""


def _jump_handle(mux, alias, conn, sock, secret, state, guard, log):
    reader = None
    try:
        # 认证前用总时限约束整行读取：慢速分片发送也不能长期占住线程、阻止空闲退出；
        # 认证后恢复阻塞模式，按各请求自身的期限控制
        line, reader = _read_request_line(sock, IPC_AUTH_TIMEOUT)
        try:
            req = json.loads(line.decode())
        except (ValueError, UnicodeDecodeError):
            req = None
        if not token_ok(req, secret):
            send_frame(sock, b"R", json.dumps({"status": "error", "error": "令牌无效"}).encode())
            return
        sock.settimeout(None)
        cmd = req.get("cmd")
        if cmd == "ping":
            if conn.alive():
                sock.sendall(json.dumps({"status": "ok", "alias": alias}).encode() + b"\n")
            else:
                # 主循环最多 1 秒后发现并退出；这里先拒绝复用，客户端等待后重新启动
                sock.sendall(
                    json.dumps({"status": "error", "error": "SSH 连接已断开"}, ensure_ascii=False).encode()
                    + b"\n"
                )
                with guard:
                    state["stop"] = True
        elif cmd == "stop":
            sock.sendall(b'{"status":"ok"}\n')
            with guard:
                state["stop"] = True
        elif cmd == "exec_capture":
            if not conn.alive():
                # 尚未打开命令通道，命令确定未执行，通知客户端安全触发重连
                sock.sendall(
                    json.dumps(
                        {"status": "disconnected", "error": "SSH 连接已断开"}, ensure_ascii=False
                    ).encode()
                    + b"\n"
                )
                with guard:
                    state["stop"] = True
                return
            result = _capture(conn, req["command"], req.get("timeout", 120))
            sock.sendall(json.dumps(result, ensure_ascii=False).encode() + b"\n")
        elif cmd == "exec":
            _exec_stream(conn, sock, req["command"])
        elif cmd == "stream":
            _stream(conn, sock, reader, req)
        else:
            sock.sendall(
                json.dumps({"status": "error", "error": f"未知请求 {cmd}"}).encode() + b"\n"
            )
    except OSError:
        pass  # 客户端断开或认证超时（socket.timeout 是 OSError 的子类）
    except Exception as exc:
        log(f"处理请求出错: {type(exc).__name__}: {exc}")
    finally:
        if reader is not None:
            reader.close()
        try:
            sock.close()
        except OSError:
            pass
        with guard:
            state["last"] = time.time()
            state["active"] -= 1


def _open_channel(conn, command, timeout):
    # 不传超时会落入 paramiko 默认的 3600 秒：显式限定打开期限
    chan = conn.client.get_transport().open_session(timeout=CONNECT_TIMEOUT)
    chan.settimeout(timeout)
    chan.exec_command(command)
    chan.shutdown_write()
    return chan


def _capture(conn, command, timeout):
    try:
        chan = _open_channel(conn, command, timeout)
    except Exception as exc:
        return {"status": "error", "error": f"无法打开命令通道: {exc}"}
    stderr = []

    def drain():
        try:
            stderr.append(chan.makefile_stderr("rb").read())
        except (socket.timeout, OSError, EOFError):
            pass  # 超时或中断由主线程统一报告

    # stderr 与 stdout 并发读取：命令先写满 stderr 窗口（约 2MB）时，
    # 顺序读取会在 stdout 关闭前死锁
    worker = threading.Thread(target=drain, daemon=True)
    worker.start()
    try:
        output = chan.makefile("rb").read()
        code = chan.recv_exit_status()
    except socket.timeout:
        chan.close()
        worker.join(5)
        return {"status": "error", "error": f"命令超过 {timeout} 秒未结束,已关闭通道"}
    except Exception as exc:
        chan.close()
        worker.join(5)
        return {"status": "error", "error": f"命令通道中断: {exc}"}
    chan.close()
    worker.join(5)
    if code < 0:
        return {"status": "error", "error": "命令通道在返回退出码前中断"}
    return {
        "status": "ok",
        "exit": code,
        "output": (output + (stderr[0] if stderr else b"")).decode("utf-8", "replace").replace("\r", ""),
    }


def _exec_stream(conn, sock, command):
    try:
        chan = _open_channel(conn, command, None)
    except Exception as exc:
        send_frame(sock, b"R", json.dumps({"status": "error", "error": f"无法打开命令通道: {exc}"}).encode())
        return
    try:
        while True:
            moved = False
            if chan.recv_ready():
                data = chan.recv(65536)
                if data:
                    try:
                        send_frame(sock, b"O", data)
                    except OSError:
                        raise _ClientDisconnected
                    moved = True
            if chan.recv_stderr_ready():
                data = chan.recv_stderr(65536)
                if data:
                    try:
                        send_frame(sock, b"E", data)
                    except OSError:
                        raise _ClientDisconnected
                    moved = True
            if (chan.eof_received or chan.closed) and not chan.recv_ready() and not chan.recv_stderr_ready():
                # 以 EOF 为准：OpenSSH 可能先发 exit-status，管道里剩余的输出随后才到。
                # EOF 之前的数据包按顺序处理，收到 EOF 时已全部进入缓冲
                break
            if not moved:
                time.sleep(0.005)
        code = chan.recv_exit_status()
    except _ClientDisconnected:
        chan.close()  # 客户端已断开，关闭通道让远端命令收到挂断
        return
    except Exception as exc:
        chan.close()
        send_frame(
            sock, b"R", json.dumps({"status": "error", "error": f"命令通道中断: {exc}"}, ensure_ascii=False).encode()
        )
        return
    chan.close()
    if code < 0:
        send_frame(
            sock,
            b"R",
            json.dumps({"status": "error", "error": "命令通道在返回退出码前中断"}, ensure_ascii=False).encode(),
        )
        return
    send_frame(sock, b"R", json.dumps({"status": "ok", "exit": code}).encode())


def _stream(conn, sock, reader, req):
    action, command = req["action"], req["command"]
    timeout = req.get("timeout") or 3600
    try:
        chan = conn.client.get_transport().open_session(timeout=CONNECT_TIMEOUT)
        chan.settimeout(timeout)
        chan.exec_command(command)
    except Exception as exc:
        send_frame(sock, b"R", json.dumps({"status": "error", "error": f"无法打开文件流通道: {exc}"}).encode())
        return
    sock.settimeout(timeout)
    try:
        if action == "push":
            # 远端命令可能不读标准输入就先退出（如目标目录不可写）。此时继续
            # 读完客户端的数据帧并丢弃，再把远端的退出码和标准错误交回去；
            # 直接断开会让客户端只看到“守护进程无响应”
            broken = False
            while True:
                try:
                    kind, data = recv_frame(reader)
                except socket.timeout:
                    raise
                except (ConnectionError, OSError):
                    raise _ClientDisconnected
                if kind == b"D":
                    if broken:
                        continue
                    try:
                        chan.sendall(data)
                    except socket.timeout:
                        raise
                    except (OSError, EOFError):
                        broken = True
                elif kind == b"Z":
                    break
            if not broken:
                try:
                    chan.shutdown_write()
                except (OSError, EOFError):
                    pass  # 小文件写入缓冲后远端提前关闭通道时，仍继续读取退出码与 stderr
            chan.makefile("rb").read()  # 丢弃远端标准输出
            error = chan.makefile_stderr("rb").read().decode("utf-8", "replace").strip()
        else:
            while True:
                data = chan.recv(65536)
                if not data:
                    break
                try:
                    send_frame(sock, b"D", data)
                except socket.timeout:
                    raise
                except OSError:
                    raise _ClientDisconnected
            error = chan.makefile_stderr("rb").read().decode("utf-8", "replace").strip()
        code = chan.recv_exit_status()
    except socket.timeout:
        chan.close()
        send_frame(
            sock, b"R", json.dumps({"status": "error", "error": f"文件流超过 {timeout} 秒未完成"}, ensure_ascii=False).encode()
        )
        return
    except _ClientDisconnected:
        chan.close()
        return  # 客户端断开
    except Exception as exc:
        chan.close()
        send_frame(
            sock, b"R", json.dumps({"status": "error", "error": f"文件流通道中断: {exc}"}, ensure_ascii=False).encode()
        )
        return
    chan.close()
    if code < 0:
        result = {"status": "error", "exit": None, "error": error[-300:] or "文件流通道在返回退出码前中断"}
    elif code:
        result = {"status": "error", "exit": code}
    else:
        result = {"status": "ok", "exit": code}
    if code > 0 or (code == 0 and error):
        result["error"] = error[-300:]
    send_frame(sock, b"R", json.dumps(result, ensure_ascii=False).encode())
