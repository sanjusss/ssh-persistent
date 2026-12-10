---
name: ssh-persistent
description: 通过 SSH 长连接排查远程服务器，适合需要多次执行命令或传输文件的任务。统一经 `ssh-mux.sh` 管理直连、标准跳板机和仅允许交互式登录的堡垒机（内部调用 `ssh-mux.py`），各连接段可分别使用 `HTTP` 或 `SOCKS5` 代理。支持 Linux 和 `macOS`；`Windows` 原生运行（Python 3.10+ 与 Paramiko），无需 `WSL`。
---

# SSH 长连接管理

通过本目录的 `ssh-mux.sh` 连接服务器、执行命令和传输文件，内部调用 `ssh-mux.py`。执行时使用配置中的主机别名，后续操作继续使用已建立的连接。

适用于需要多次操作的远程排查、巡检和日志收集。只执行一次命令时无需使用本工具，目标主机必须能通过 SSH 访问。

## 运行环境与连接方式

Linux 和 `macOS` 需要 Python 3.7 或更新版本，以及 `ssh`；默认文件传输需要 `scp`，使用 `--transport auto` 等方式时可省略。脚本只使用 Python 标准库。`jump` 模式使用密码认证时，本机还需要 `sshpass`；使用密钥时省略密码配置。

`Windows` 原生运行：需要 Python 3.10 或更新版本和 `Paramiko`（`python -m pip install paramiko`），不需要 `WSL`、`ssh`、`sshpass` 或 `scp`。有 `bash`（`Git Bash` 等）时使用 `ssh-mux.sh`，否则使用 `ssh-mux.bat`，命令参数相同（`cmd`/`PowerShell` 的引号写法差异见 Windows 运行说明）。在 `Windows` 上操作前，先读 [Windows 运行说明](references/windows.md)。

运行本工具需要三项工作区外的权限：出站网络、读写默认配置目录（`~/.config/ssh-mux/`，`Windows` 为 `%USERPROFILE%\.config\ssh-mux\`），以及读写运行目录（`/tmp/ssh-mux-<uid>/`，`Windows` 为 `%LOCALAPPDATA%\ssh-mux\run`）并保留后台守护进程。

执行 `host add`、`connect` 或 `exec` 遇到 `Operation not permitted` 等沙箱拦截时，客户端支持提权审批的直接申请在沙箱外运行。无法放行网络或目录权限时，一次性说明这些限制并交由用户在本机终端处理，禁止将含明文密码的配置改写到当前项目目录。

| 模式 | 使用场景 |
| --- | --- |
| `jump` | 直连，或支持 `ssh -J` 的标准跳板机；通过 SSH 连接复用保持连接。 |
| `shell` | 禁用了端口转发的跳板机或堡垒机；后台进程保持终端，并逐层登录目标主机。 |

没有 `via` 时使用 `jump`；配置 `via` 后由 `via_mode` 指定，默认仍为 `jump`。

`shell` 模式不会操作堡垒机的交互式菜单：

- 登录后直接提供普通 shell 的中转机，只配置 `--via` 和 `--via-mode shell`。
- 直接登录会弹出交互式菜单、且支持 `<账号>/<目标IP>/any` 登录名路由的堡垒机，必须在堡垒机节点配置 `--routing username`，让脚本绕过菜单直达目标主机。运行 `list` 时，已启用该选项的堡垒机会显示 `routing=username`。
- 仅提供交互式菜单、不支持 `<账号>/<目标IP>/any` 路由的堡垒机，本工具无法自动登录。

每台主机可配置 `proxy` 系列字段，让“上一节点 → 该主机”这一段经 `HTTP` 或 `SOCKS5` 代理连接，各段互不继承。配置字段、优先级和依赖要求见[主机与连接配置](references/connections.md#逐段代理)；远端终端段需要在起点主机运行代理程序（Python 3.4 或更新版本）。

## 按需读取引用文档

仅在任务涉及对应场景时读取，不必预先加载全部文档。

| 何时读取 | 文档 |
| --- | --- |
| 在 `Windows` 上运行、安装依赖或处理本地路径 | [Windows 运行说明](references/windows.md) |
| 新增、修改或删除主机、配置跳板机、堡垒机或逐段代理 | [主机与连接配置](references/connections.md) |
| 上传、下载文件或配置暂存主机 | [文件传输](references/transfers.md) |
| 连接或代理失败、沙箱权限拦截、堡垒机超时、会话无响应，或调整环境变量 | [连接排查与运行机制](references/troubleshooting.md) |
| 手动编辑配置、查询字段含义 | [hosts.conf.example](hosts.conf.example) |

配置默认位于 `~/.config/ssh-mux/hosts.conf`。除非用户明确说明，否则使用该默认路径，禁止把配置改写到项目目录或临时目录。配置文件尚不存在时，执行 `host add` 会自动创建目录和文件。对话中给出主机或堡垒机的连接信息时，直接通过 `host add` 写入配置，再用 `connect` 或 `exec` 验证，不要绕开工具单独探测端口。添加主机时，别名推荐使用完整 IP；修改已有主机用 `host edit`，只传要改的字段。跳板机、堡垒机、密钥登录与逐段代理的配置步骤见[主机与连接配置](references/connections.md)。密码以明文保存，请勿把真实配置提交到公开仓库。

## 执行命令

每次在当前工作目录直接用绝对路径调用本技能目录中的 `ssh-mux.sh`，路径含空格时加双引号。保持当前工作目录不变，让 `--file`、`push` 和 `pull` 正确解析本地相对路径。各次命令调用在独立 shell 中运行，直接写完整路径，避免依赖跨命令变量。下文的 `<技能目录>` 指代本 `SKILL.md` 所在目录，`A`、`B` 是已配置的主机别名：

```bash
"<技能目录>/ssh-mux.sh" list                              # 查看已配置主机
"<技能目录>/ssh-mux.sh" host add A --host 3.3.3.3 --user root --password 'xxx'  # 首次使用自动创建配置
"<技能目录>/ssh-mux.sh" connect A                         # 提前连接，已有连接时跳过
"<技能目录>/ssh-mux.sh" exec A 'uptime'                   # 未连接时自动登录
"<技能目录>/ssh-mux.sh" exec A --timeout 300 'some-command'
"<技能目录>/ssh-mux.sh" status
"<技能目录>/ssh-mux.sh" push A ./app.tar.gz /tmp/         # 先读文件传输说明
"<技能目录>/ssh-mux.sh" pull B /var/log/app.log ./
```

`exec` 返回远程命令的输出和退出码。`shell` 模式会去除终端回显和颜色控制码。

`--session`、`--timeout`、`--file` 放在别名前后均可，但必须位于命令文本之前。命令一旦开始，后续参数全部按远程命令处理。

将完整命令文本作为一个参数传入。直接写 `exec A awk '{print $1}' 文件` 会在本地丢失程序外层引号；复杂命令优先使用下面的 `--file`。需要直接传入 `awk` 命令时，见[命令引号](references/troubleshooting.md#命令引号)。

`shell` 模式执行命令默认超时为 120 秒，上限为 7200 秒，超过上限会被截断。`jump` 模式执行命令时忽略 `--session` 和 `--timeout`；传输超时的含义见[文件传输](references/transfers.md)。

### 从本地文件执行复杂命令

将以下内容保存为本地 `check.sh`，`$1`、`$2` 和引号按正常脚本语法书写：

```bash
printf 'alice 10\nbob 20\n' | awk '
    { total += $2 }
    END { printf "total=%d\n", total }
'
```

```bash
"<技能目录>/ssh-mux.sh" exec A --file ./check.sh
"<技能目录>/ssh-mux.sh" exec A --session case-1234 --timeout 300 -f ./check.sh
"<技能目录>/ssh-mux.sh" exec A --file - < ./check.sh       # 从标准输入读取
```

`-f` 与 `--file` 同义，也支持 `--file=路径`；不能同时提供文件和命令文本。相对文件路径按本地当前目录解析。文件需为 `UTF-8`，支持文件开头的字节顺序标记和 `Windows` 换行。空文件、读取失败或编码错误会在连接前报错。

文件内容不会经过本地 shell 展开，按远端登录 shell 的语法在独立子 shell 内执行。`#!` 不会自动选择解释器；目录和变量修改只影响本次执行，`exit` 返回退出码并保留持久连接。`shell` 模式分段传输与执行共用 `--timeout`，文件较大或网络较慢时可增加该值。

### 多个任务使用独立会话

`shell` 模式的命令文本会保留当前目录和环境变量。同一任务可共用会话；多个助手并行工作时，必须使用不同的 `--session`。同一任务的 `connect`、`exec`、`push`、`pull` 使用同一会话名即可共用连接。

```bash
"<技能目录>/ssh-mux.sh" connect A --session case-1234
"<技能目录>/ssh-mux.sh" exec A --session case-1234 'uptime'
"<技能目录>/ssh-mux.sh" exec A --session case-5678 'df -h'
"<技能目录>/ssh-mux.sh" exit A --session case-1234        # 只关闭该任务的会话
```

未指定时使用 `default`。每个独立会话都要重新登录，堡垒机可能限制同一账号的并发会话数。

## 使用限制与断线处理

- `shell` 模式不要运行需要手动交互的命令，如 `vi`、前台 `top` 或 `read`。长任务可增加超时，或用 `nohup ... &` 在后台运行。
- **`shell` 模式断线后会尝试重建一次并重试命令，原命令可能已经执行。** 使用前确认重复执行不会产生额外影响。
- `shell` 模式命令执行超时会发送 `Ctrl-C` 尝试恢复会话，不会自动重试命令。
- 排查结束后关闭本任务的连接；默认空闲 600 秒也会自动断开。调整空闲时间或排查失败时读[连接排查说明](references/troubleshooting.md)。

```bash
"<技能目录>/ssh-mux.sh" exit A                           # shell 模式关闭 A 的所有会话
"<技能目录>/ssh-mux.sh" exit --all                       # 关闭所有主机的连接
```
