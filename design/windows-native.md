# Windows 原生后端设计

本页记录 Windows 原生模式（不依赖 `WSL`）的设计决策与验证结果。实际使用方式以 [Windows 运行说明](../references/windows.md) 为准。

## 目标与约束

- 不使用 `WSL`：`Windows` 上的配置、路径和密钥与 `Linux` 版保持同一约定（`~/.config`、`~/.ssh` 按 `%USERPROFILE%` 解析），不做旧配置迁移。
- 不依赖 `ssh.exe`、`sshpass` 或 `scp`：`Windows` 版 `OpenSSH` 不支持本项目依赖的 `ControlMaster` 连接复用；交互式密码输入也没有可靠的非窗口化方案（隐藏控制台、`ssh-askpass` 等均不可行）。
- `Linux`/`macOS` 兼容性不变：入口 `ssh-mux.py` 保持 Python 3.7 语法，远端部署模块（`ssh_pty`/`ssh_proxy`/`ssh_transfer`/`ssh_worker`）保持 3.4 语法，只用标准库。
- `Windows` 允许更高版本与第三方依赖：`ssh_win.py` 仅在本机 `Windows` 上加载，要求 Python 3.10+ 和 `Paramiko`（进程内 SSH 实现）。

## 架构

| 层 | 做法 |
| --- | --- |
| SSH 连接 | `Paramiko` 的 `SSHClient`：密码或密钥认证、`ssh-agent`、`known_hosts`（首次连接在文件锁内追加一行，不用 `AutoAddPolicy`：它会整体重写文件，丢掉注释、`@cert-authority`/`@revoked` 和 `Paramiko` 不支持的密钥行；密钥变化拒绝；与 `Win32-OpenSSH` 共用文件，无法解析的行跳过）、`~/.ssh/config` 的 `HostName`/`IdentityFile`（`HostName` 同时用于 TCP 连接、转发与代理目标；`ProxyCommand`/`ProxyJump` 拒绝执行，显式 `none` 除外）。连接失败抛 `ConnectError`（`ConnectionError` 子类），不调用 `die()`：连接在守护进程里建立，`SystemExit` 会越过 `except Exception` 让守护进程不回复就退出。 |
| `via` 链 | 进程内 `direct-tcpip` 通道逐段转发，效果同 `ssh -J`。每个 `jump` 目标的守护进程各自建立整条链：A 与“经 A 到 B”同时使用时，A 会被认证两次（POSIX 复用 A 的 `ControlMaster`）。`via` 链由 `jump_validate` 校验，规则与 POSIX 的 `jump_connect` 相同：不能经 `shell` 模式或用户名路由的堡垒机。 |
| 本机代理 | 配置代理时底层 TCP 或 `direct-tcpip` 通道先连接代理地址，`HTTP CONNECT`/`SOCKS5` 握手在进程内完成，产出的通道作为 `connect(sock=…)` 传入 `Paramiko`。 |
| `jump` 模式 | 连接守护进程（`ssh-mux.py _jdaemon <别名>`）持有 `Connection`，每 30 秒保活，空闲 `SSH_MUX_PERSIST` 秒退出；请求线程各自开 channel 执行 `exec_capture`/`exec` 流/文件流。链上任一 `Transport` 失效（远端重启、网络中断）时 `ping` 报错、守护进程 1 秒内退出，下一条命令由 `ensure_jump` 重新连接（`exec_capture` 在打开通道前即发现断线时返回 `disconnected` 触发重连）。`exec` 流以 EOF 收尾（`OpenSSH` 可能先发 `exit-status` 再发剩余输出），未收到退出码即断开时按错误报告；`exec_capture` 请求已发出但没有结果时不重试，避免命令执行两次。 |
| `shell` 模式 | 复用 `PtySession` 流程，`ssh_pty.py` 抽出 `_connected/_spawn/_pump/_write/_release/_feed` 钩子；Windows 用 `open_session`+`get_pty`+`invoke_shell` 的 `_ChannelSession` 实现，登录脚本、编码传输、断线重建逻辑与 POSIX 共享。 |
| IPC | `AF_UNIX` 不可用，改为回环 TCP：端点文件沿用 `.sock`/`.ctl` 名字，内容为 `端口 令牌`；连接先核对 `sha256(greet+令牌)` 的问候串，请求携带 `hmac.compare_digest` 校验的令牌，帧协议与 POSIX 相同。回环端口对本机所有进程开放，单线程的 shell 守护进程与 jump 守护进程在核对令牌前均按 10 秒总时限读取请求行。 |
| 进程互斥 | `msvcrt.locking` 字节锁代替 `flock`，进程退出由内核释放；运行目录私有性由 `ACL` 保证（经 `%SystemRoot%\System32\icacls.exe` 绝对路径执行，并拒绝符号链接与 NTFS Junction）。新建运行目录先在临时目录收紧权限再原子重命名；`SSH_MUX_SOCKET_DIR` 指定的位置无论新建还是已存在，无法收紧权限就拒绝运行；默认位置在用户私有的 `%LOCALAPPDATA%` 下，失败时沿用继承权限。 |

守护进程收尾顺序统一为“日志句柄 → 端点文件 → 锁”：客户端等待端点消失且锁释放后即可安全删除运行目录。进程入口用 `adopt_log` 把标准输出换成独立日志句柄，并把 fd 1/2 重定向到 `NUL`：标准流以 `closefd=False` 打开，只调用 `sys.stdout.close()` 时继承的启动器句柄会活到进程退出。删除刚写完的文件可能被杀毒/过滤驱动瞬态占用（占用方不在进程列表，约 0.1 秒自行释放），删除统一走 `unlink_quiet` 有界重试。

## 启动器

- `ssh-mux.bat`（`ASCII`/`CRLF`）：优先 `PATH` 上的 `python`（虚拟环境优先），否则 `py -3`；校验版本 3.10+ 后运行 `ssh-mux.py`。
- `ssh-mux.sh` 的 `MINGW`/`MSYS`/`Cygwin` 分支：同规则选择原生 Python（拒绝商店占位程序和 MSYS 的 POSIX Python），本地路径经 `cygpath -am` 转换（拒绝 `UNC` 路径），远程路径原样传递。

## 测试

- `tests/ssh_fake_server.py`：回环 `Paramiko` 假服务器，提供密码认证、shell 会话、`exec`、`direct-tcpip`、`hop` 登录模拟。
- `tests/test_windows.py`：单元部分覆盖帧协议、端点令牌、RPC、锁、运行目录（含新建与已存在目录 ACL 失败处理、`icacls` 参数拼装）、标准句柄释放、`ssh_config_for`（含 `ProxyCommand`/`ProxyJump none`）和 HTTP 握手。假服务器部分覆盖连接链（含 `HostName` 用于 TCP、HTTP/SOCKS5 本机与跳板段代理及 fail-closed）、`known_hosts` 只追加和 `via` 校验。守护进程部分覆盖空闲退出、无 `ping` 自动退出、断线后 `jump_capture` 重连、`exit` 清理、迟到输出、缺退出码报错、大小文件远端提前失败上传和不重复执行。会话部分覆盖 `_ChannelSession` 两跳会话与重建失败。
- `tests/test_integration_windows.py`：由 `SSH_MUX_IT_HOST/USER/PASSWORD` 环境变量驱动的真机集成测试，远端只在 `/tmp` 建临时目录。
- 依赖 POSIX 模拟程序（`pty`/`ssh`/`scp`/`sshpass`）的测试在 `Windows` 上模块级跳过；兼容守卫（`tests/test_compat.py`）用 `ast` 的 `feature_version` 校验各文件的语法下限，并检查 `ssh_win.py` 不进远端执行器包、不在 POSIX 上导入。
- 已验证：`Windows` 3.10.11 与 3.14.10 全套通过；真机集成 6/6 两次；`WSL` Linux 回归 219 项通过。
