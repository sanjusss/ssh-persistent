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
| SSH 连接 | `Paramiko` 的 `SSHClient`：密码或密钥认证、`ssh-agent`、`known_hosts`（首次自动记录，密钥变化拒绝；与 `Win32-OpenSSH` 共用文件）、`~/.ssh/config` 的 `HostName`/`IdentityFile`（`ProxyCommand`/`ProxyJump` 拒绝执行）。 |
| `via` 链 | 进程内 `direct-tcpip` 通道逐段转发，等价于 `ssh -J`。 |
| 本机代理 | `HTTP CONNECT`/`SOCKS5` 握手在本机完成，产出的 socket 作为 `connect(sock=…)` 传入 `Paramiko`。 |
| `jump` 模式 | 连接守护进程（`ssh-mux.py _jdaemon <别名>`）持有 `Connection`，每 30 秒保活，空闲 `SSH_MUX_PERSIST` 秒退出；请求线程各自开 channel 执行 `exec_capture`/`exec` 流/文件流。 |
| `shell` 模式 | 复用 `PtySession` 流程，`ssh_pty.py` 抽出 `_connected/_spawn/_pump/_write/_release/_feed` 钩子；Windows 用 `open_session`+`get_pty`+`invoke_shell` 的 `_ChannelSession` 实现，登录脚本、编码传输、断线重建逻辑与 POSIX 共享。 |
| IPC | `AF_UNIX` 不可用，改为回环 TCP：端点文件沿用 `.sock`/`.ctl` 名字，内容为 `端口 令牌`；连接先核对 `sha256(greet+令牌)` 的问候串，请求携带 `hmac.compare_digest` 校验的令牌，帧协议与 POSIX 相同。 |
| 进程互斥 | `msvcrt.locking` 字节锁代替 `flock`，进程退出由内核释放；运行目录私有性由 `ACL` 保证。 |

守护进程收尾顺序统一为“日志句柄 → 端点文件 → 锁”：客户端等待端点消失且锁释放后即可安全删除运行目录。继承的启动器标准输出句柄在进程入口立即换成独立日志句柄，避免活到进程退出。删除刚写完的文件可能被杀毒/过滤驱动瞬态占用（占用方不在进程列表，约 0.1 秒自行释放），删除统一走 `unlink_quiet` 有界重试。

## 启动器

- `ssh-mux.bat`（`ASCII`/`CRLF`）：优先 `PATH` 上的 `python`（虚拟环境优先），否则 `py -3`；校验版本 3.10+ 后运行 `ssh-mux.py`。
- `ssh-mux.sh` 的 `MINGW`/`MSYS`/`Cygwin` 分支：同规则选择原生 Python（拒绝商店占位程序和 MSYS 的 POSIX Python），本地路径经 `cygpath -am` 转换（拒绝 `UNC` 路径），远程路径原样传递。

## 测试

- `tests/ssh_fake_server.py`：回环 `Paramiko` 假服务器，提供密码认证、shell 会话、`exec`、`direct-tcpip`、`hop` 登录模拟。
- `tests/test_windows.py`：帧协议、端点令牌、RPC、锁、运行目录、`ssh_config_for`、HTTP 握手、连接链、守护进程（含空闲退出与 `exit` 清理）、`_ChannelSession` 两跳会话。
- `tests/test_integration_windows.py`：由 `SSH_MUX_IT_HOST/USER/PASSWORD` 环境变量驱动的真机集成测试，远端只在 `/tmp` 建临时目录。
- 依赖 POSIX 模拟程序（`pty`/`ssh`/`scp`/`sshpass`）的测试在 `Windows` 上模块级跳过；兼容守卫（`tests/test_compat.py`）用 `ast` 的 `feature_version` 校验各文件的语法下限，并检查 `ssh_win.py` 不进远端执行器包、不在 POSIX 上导入。
- 已验证：`Windows` 3.10.11 与 3.14.10 全套通过；真机集成 6/6 两次；`WSL` Linux 回归 219 项通过。
