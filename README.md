# ssh-persistent

用 `ssh-mux.sh` 调用（内部执行 `ssh-mux.py`；`Windows` 没有 `bash` 时用 `ssh-mux.bat`），保持 SSH 长连接，方便反复排查同一台服务器。首次登录后，后续命令和文件传输继续使用已有连接。支持直接连接、标准跳板机，以及只允许交互式登录的堡垒机。各连接段可分别配置 `HTTP` 或 `SOCKS5` 代理，见[主机与连接配置](references/connections.md#逐段代理)。

脚本可以手动运行，也可以供人工智能助手调用。

## 安装与快速开始

`Linux` 和 `macOS` 需要 Python 3.7 或更新版本，以及 `ssh` 命令；默认文件传输还需要 `scp`，使用 `--transport auto` 等新方式时可省略，脚本只使用 Python 标准库。`Windows` 无需 `WSL`，原生运行：需要 Python 3.10 或更新版本和 `Paramiko` 依赖（`python -m pip install paramiko`），不需要本机 `ssh`、`sshpass` 或 `scp`。所有系统都可以通过 `ssh-mux.sh` 调用（`Windows` 的 `Git Bash` 等环境会自动选择原生 Python）；`Windows` 没有 `bash` 时（`PowerShell`/`cmd`）改用 `ssh-mux.bat`，准备步骤见 [Windows 运行说明](references/windows.md)。

下面演示直接连接服务器。`jump` 模式使用密码登录时，本机还需要 `sshpass`，用于自动填写密码；使用密钥登录时，省略 `--password`。

```bash
git clone https://github.com/sanjusss/ssh-persistent.git
cd ssh-persistent

# 将地址、用户名和密码替换为实际信息，db 是自己起的主机别名
./ssh-mux.sh host add db --host 7.7.7.7 --user root --password 'xxx'

# 首次执行时自动登录，之后继续使用已有连接
./ssh-mux.sh exec db 'uptime'
./ssh-mux.sh exec db 'df -h'

# 排查结束后断开连接
./ssh-mux.sh exit db
```

配置默认保存在 `~/.config/ssh-mux/hosts.conf`，其中的密码以明文保存。修改主机用 `./ssh-mux.sh host edit db --port 2222`，只改传入的字段。请勿把真实配置提交到公开仓库。

复杂命令可先保存为本地 `UTF-8` 文件，再运行 `./ssh-mux.sh exec db --file ./check.sh`，减少调用时的引号和转义。示例见 [从本地文件执行复杂命令](SKILL.md#从本地文件执行复杂命令)。

`push`、`pull` 默认仍使用 `scp`。显式指定 `--transport auto` 后，直连使用 SSH 二进制流，堡垒机使用分块编码，并校验文件长度与 `SHA-256`。也可用 `--transport base64`、`--transport octal` 指定编码，详见[文件传输](references/transfers.md)。

多级跳板可以显式使用 `--transport hybrid`，并用 `--leg A:B=scp` 等参数指定各段方式。工具在内网主机上部署临时执行器，让文件直接传到下一跳，详见[混合传输](references/hybrid-transfers.md)。

## 作为技能安装

把整个目录放到 `~/.agents/skills/ssh-persistent/`，或项目的 `.agents/skills/ssh-persistent/` 下，供支持此技能目录的助手使用。技能入口为 [SKILL.md](SKILL.md)。

## 按任务查阅

| 要做的事 | 查看位置 |
| --- | --- |
| 在 `Windows` 上运行、安装依赖或转换本地路径 | [Windows 运行说明](references/windows.md) |
| 新增、修改主机，配置直连、跳板机、堡垒机或逐段代理 | [主机与连接配置](references/connections.md) |
| 执行命令、设置超时、使用独立会话 | [执行命令](SKILL.md#执行命令) |
| 上传、下载文件，配置暂存主机 | [文件传输](references/transfers.md) |
| 了解命令限制和断线重试 | [使用限制与断线处理](SKILL.md#使用限制与断线处理) |
| 查找日志、排查代理失败、修改配置路径和空闲超时 | [连接排查与运行机制](references/troubleshooting.md) |
| 手动编辑配置文件 | [hosts.conf.example](hosts.conf.example) |

## 文件说明

`SKILL.md` 保存常用操作和关键约束，`references/` 保存按场景读取的详细说明，`hosts.conf.example` 说明配置字段。`ssh-mux.py` 管理连接与命令，`ssh_transfer.py` 实现无需 `scp` 的文件传输。`ssh_hybrid.py` 和 `ssh_worker.py` 分别负责混合传输调度与远端执行，`ssh_pty.py` 提供共用终端控制，`ssh_proxy.py` 提供共用的 `HTTP`/`SOCKS5` 代理握手，`ssh_win.py` 是 Windows 原生后端（仅 Windows 本机加载，不部署到远端）。`ssh-mux.sh` 和 `ssh-mux.bat` 负责环境检查和路径转换。运行脚本位于技能根目录，回归测试放在 `tests/` 中。

## 本地测试

运行 `python3 -m unittest discover -s tests -v`。测试使用临时目录、本地 shell 和模拟连接；旧传输测试使用本机 `scp`，新传输测试使用不含 `scp` 的工具路径。测试不读取真实主机配置或连接远程服务器。依赖 POSIX 模拟程序的测试在 Windows 上自动跳过，Windows 原生后端由 `tests/test_windows.py`（内置假 SSH 服务器）覆盖。设置 `SSH_MUX_IT_HOST`、`SSH_MUX_IT_USER`、`SSH_MUX_IT_PASSWORD`（可选 `SSH_MUX_IT_PORT`）后，`tests/test_integration_windows.py` 会对真实服务器做集成验证，远端只在 `/tmp` 下建临时目录。

## 支持的 DeepSeek Harness 版本

作为 DeepSeek Harness 插件安装时，支持的 `dsh` 版本是 `>=0.2.2-rc.1 <0.3.0-0 || >=0.3.0-rc.1 <0.4.0-0 || >=0.4.0-rc.1 <0.5.0-0`。该范围写在 `package.json` 的两处，内容一致，因为读取方不同：

- `engines.dsh`：Harness 在加载插件前读取。有这一项时以它为准，宿主会忽略 `peerDependencies` 里的要求；插件市场也优先读它。
- `peerDependencies["@deepseek-ai/dsh"]`：没有 `engines.dsh` 时的回退依据，安装阶段的 peer 检查也看它。同时用 `peerDependenciesMeta` 把它标为可选，安装时不会去 registry 拉取宿主包。

当前在 `0.3.0-rc.4` 上确认插件可以加载并处于活动状态；`0.4.0` 线按 `0.4.0-rc.1` 的官方升级指南和源码核对，尚未在 `0.4.0` 宿主中实际运行，正式版发布后需要复验。`0.2.2` 线验证到 `0.2.2-rc.5`，`0.3` 线此前验证到 `0.3.0-rc.1`。更早的版本线没有验证，因此没有写进范围；要支持新的发布线时，同时修改这两处。

只把本目录当技能复制到 `~/.agents/skills/` 使用，不受这个范围限制：技能本身只依赖 Python 和系统 `ssh`，见上文运行环境说明。

## 许可证

采用 `MIT` 许可证，见 [LICENSE](LICENSE)。
