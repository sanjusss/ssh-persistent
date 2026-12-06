# Windows 原生运行

在 `Windows` 上使用本技能、安装依赖或处理本地路径时读取。

`Windows` 无需 `WSL`，以原生方式运行：由 `Python`（3.10 或更新版本）加载 `Paramiko` 库直接建立 SSH 连接，不调用 `ssh.exe`，也不需要 `sshpass` 或 `scp`。`Linux` 与 `macOS` 的运行方式不受影响，仍按各自的文档说明使用。

## 准备环境

安装 `Python 3.10+`（python.org 安装包、`Microsoft Store` 版本或虚拟环境均可），然后安装依赖：

```powershell
# PowerShell / cmd；已激活虚拟环境时命令相同
python -m pip install paramiko
```

启动器会自行查找解释器：优先使用 `PATH` 上的 `python`（激活的虚拟环境优先），其次用 `py -3` 启动器。两者都不可用或版本低于 3.10 时会报错并给出提示，不会误用商店占位程序或 `MSYS` 自带的 POSIX 版 `Python`。缺少 `Paramiko` 时报错信息包含实际使用的解释器路径和安装命令，按提示执行即可。

## 调用方式

在当前工作目录直接用绝对路径调用脚本，确保本地相对路径按工作目录解析。下文的 `<技能目录>` 指代本技能目录的实际绝对路径。

`PowerShell` 和 `cmd` 使用 `ssh-mux.bat`：

```powershell
# PowerShell：用 & 调用带引号的绝对路径；不支持 < 输入重定向，改用管道
& "<技能目录>\ssh-mux.bat" exec db "hostname && uptime"
Get-Content -Raw ./check.sh | & "<技能目录>\ssh-mux.bat" exec db --file -
```

```bat
rem cmd：用双引号包裹脚本路径和参数，不用单引号
"<技能目录>\ssh-mux.bat" exec db "hostname && uptime"
"<技能目录>\ssh-mux.bat" exec db --file - < .\check.sh
```

`Git Bash`、`MSYS2`、`Cygwin` 等 `bash` 环境使用 `ssh-mux.sh`，命令写法与 `Linux` 一致。它会自动选择本机的原生 `Python` 运行，并把本地路径参数转换为 `Windows` 路径（相对路径、`C:\...`、`/tmp/...` 形式均可）：

```bash
"<技能目录>/ssh-mux.sh" exec db "hostname && uptime"
"<技能目录>/ssh-mux.sh" push db ./app.tar.gz /tmp/
```

其他文档中的命令示例按 `bash` 语法编写。在 `cmd` 中执行时，用双引号代替单引号包裹命令、密码和 `--leg` 参数（`cmd` 不识别单引号，且会把未加双引号的 `=` 当作分隔符）。在 `PowerShell` 中通过标准输入传入本地文件时，用管道代替 `<` 重定向；复杂命令优先直接传 `--file ./check.sh`。

## 路径与配置

| 项目 | 位置 |
| --- | --- |
| 主机配置 | `%USERPROFILE%\.config\ssh-mux\hosts.conf`（与 `Linux` 的 `~/.config` 同一约定），可用 `SSH_MUX_CONFIG` 更改 |
| 运行目录 | `%LOCALAPPDATA%\ssh-mux\run`，可用 `SSH_MUX_SOCKET_DIR` 指定父目录 |
| 主机密钥记录 | `%USERPROFILE%\.ssh\known_hosts`，与 `Win32-OpenSSH` 共用 |
| `ssh` 客户端配置 | `%USERPROFILE%\.ssh\config`，只读取 `HostName` 与 `IdentityFile` |

首次连接一台主机时自动记录其主机密钥（与 `ssh` 的 `accept-new` 策略一致），只在 `known_hosts` 末尾追加一行，原有内容保持不变；之后密钥发生变化则拒绝连接并报出 `known_hosts` 路径。`~/.ssh/config` 里为该主机配置的 `HostName` 用于实际连接，`ProxyCommand` 或 `ProxyJump` 不会被解释执行，配置了会直接拒绝连接——跳板和代理请改用 `hosts.conf` 的 `via` 和 `proxy` 字段。

远程路径原样传递；本地相对路径基于当前目录解析。经 `ssh-mux.sh`（`bash` 环境）调用时，`UNC` 网络共享路径（`\\服务器\共享名`）会被直接拒绝；经 `ssh-mux.bat` 或 `Python` 调用时不做该检查，同样建议改用本地路径。环境变量 `SSH_MUX_CONFIG`、`SSH_MUX_SOCKET_DIR`、`SSH_MUX_PERSIST`、`SSH_MUX_PROXY`、`SSH_MUX_DEBUG` 由 `Windows` 环境直接读取，含义与 `Linux` 相同，见[连接排查与运行机制](troubleshooting.md#环境变量)。

## 与 `Linux` 的行为差异

- **`jump` 模式**：不使用 `ssh` 的 `ControlMaster` 和 `sshpass`。连接由独立的连接守护进程（后台进程）持有，每 30 秒发送一次保活请求，空闲超时自动退出；远端重启或网络中断后守护进程也会退出，下一条命令自动重新连接。`via` 链的各跳在进程内通过 SSH 通道转发，每个目标各自建立整条链，跳板机会被每个目标单独认证一次。对命令行使用来说与 `Linux` 一致：`connect`/`exec`/`push`/`pull` 复用同一条连接。
- **密钥登录**：省略 `password` 时依次尝试 `~/.ssh/config` 里该主机的 `IdentityFile`、`ssh-agent` 中的密钥（`Windows` 的 `OpenSSH Authentication Agent` 服务）和 `~/.ssh` 下的默认私钥；配置了 `password` 时不查询 `ssh-agent`，密码也会作为私钥口令尝试。带口令的私钥推荐先放入 `ssh-agent`，脚本不会询问口令。
- **文件传输**：`push`、`pull` 默认使用 `auto`，在 `jump` 模式走 SSH 文件流，在 `shell` 模式自动选择编码，都校验文件长度与 `SHA-256`。`jump` 模式显式指定 `--transport scp` 时也由 SSH 文件流代替，本机无需 `scp`；`shell` 模式的传统 `scp` 链路依赖 `[local]` 反向登录，未在 `Windows` 上验证，请使用 `auto`。`hybrid` 及 `--leg` 分段方式可用，远端执行器仍要求对应主机有 `Python 3.4+`。
- **代理**：本机出发第一段的 `HTTP`/`SOCKS5` 握手在本机 `Python` 内完成，`127.0.0.1` 就指向 `Windows` 本机，没有 `WSL` 网络隔离问题。跳板段经跳板连接转发；远端终端段仍在段起点主机运行代理程序（`Python 3.4+`）。配置字段和优先级见[主机与连接配置](connections.md#逐段代理)。
- **运行目录私有性**：`Windows` 没有 `uid` 与权限位，目录私有性由 `ACL` 保证，新建时收紧到当前用户、`SYSTEM` 与 `Administrators`。用 `SSH_MUX_SOCKET_DIR` 指定的位置如果无法收紧权限，脚本拒绝运行。

`shell` 模式的会话、超时、断线重建与 `Linux` 行为一致，见[技能入口](../SKILL.md#使用限制与断线处理)。

## 故障排查

| 现象 | 含义与处理 |
| --- | --- |
| 提示安装 `Paramiko` | 报错中给出了解释器路径。用同一解释器执行 `python -m pip install paramiko`；虚拟环境里安装的要先激活环境。 |
| 提示需要 `Python 3.10+` | 启动器找到的解释器版本过低。安装新版后重试，或在激活的虚拟环境中运行。 |
| 拒绝连接并提示密钥不一致 | 目标主机密钥与 `known_hosts` 记录不同。确认主机重装或地址复用后，删除对应记录重连。 |
| 拒绝连接并提示 `ProxyCommand/ProxyJump` | `~/.ssh/config` 为该主机配置了代理指令。改用 `hosts.conf` 的 `via`/`proxy` 字段。 |
| 删除运行目录下文件偶发“正在使用” | 杀毒或过滤驱动瞬态扫描刚写入的文件，占用方不在进程列表。稍候片刻或重试即可，属环境现象。 |
