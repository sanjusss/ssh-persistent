# 主机与连接配置

新增、修改或删除主机、配置跳板机和堡垒机时读取。连接模式选择见[技能入口](../SKILL.md#运行环境与连接方式)。

## 添加主机

配置文件默认位于 `~/.config/ssh-mux/hosts.conf`（`Windows` 为 `%USERPROFILE%\.config\ssh-mux\hosts.conf`，路径与依赖说明见 [Windows 说明](windows.md)），可通过环境变量 `SSH_MUX_CONFIG` 更改。配置文件不存在时，执行 `host add` 会自动创建目录和文件。优先使用 `host add`、`host edit` 和 `host remove` 管理主机，也可以手动编辑文件。

下面的地址和登录信息都是示例，`<技能目录>` 指代本技能目录的实际绝对路径；`Windows` 没有 `bash` 时改用 `ssh-mux.bat`（写法见 [Windows 说明](windows.md)）：

```bash
# 直接连接，db 是主机别名
"<技能目录>/ssh-mux.sh" host add db --host 7.7.7.7 --user root --password 'xxx'

# 标准跳板机：先添加 jump，再添加通过 jump 访问的 web
"<技能目录>/ssh-mux.sh" host add jump --host 5.5.5.5 --port 2222 --user jump --password 'xxx'
"<技能目录>/ssh-mux.sh" host add web --host 6.6.6.6 --user root --password 'xxx' \
        --via jump --via-mode jump

# 堡垒机：通过登录名指定目标 IP，绕过交互式菜单
"<技能目录>/ssh-mux.sh" host add bastion --host 2.2.2.2 --user T123456 \
        --password 'xxx' --routing username
"<技能目录>/ssh-mux.sh" host add A --host 3.3.3.3 --user root --password 'xxx' \
        --via bastion --via-mode shell

# 从 A 继续登录 B（A 登录后是普通 shell，不加 --routing）
"<技能目录>/ssh-mux.sh" host add B --host 4.4.4.4 --user root --password 'xxx' \
        --via A --via-mode shell

"<技能目录>/ssh-mux.sh" list
"<技能目录>/ssh-mux.sh" host remove B
```

`routing=username` 仅适用于支持 `<账号>/<目标IP>/any` 登录名路由的堡垒机。未配置 `--routing username` 时，`shell` 模式要求中转机登录后直接进入可用 shell，脚本不会操作交互式菜单。

对话只给出堡垒机和目标机的地址与凭据、未说明登录界面时，按以下顺序处理：

1. 先按普通 `shell` 链路执行 `host add` 添加堡垒机（不加 `--routing`）和目标主机（`--via <堡垒机> --via-mode shell`），再执行 `connect` 验证。`host add` 只保存配置，不发起登录。
2. 若登录超时或输出尾部出现资产菜单，执行 `host edit <堡垒机> --routing username` 后重试 `connect`。
3. 若用户已说明该堡垒机登录后显示交互式菜单，直接启用 `--routing username` 试连（或请用户验证 `ssh '<堡垒机账号>/<目标IP>/any'@<堡垒机地址>` 能否直达目标机）。该格式仍无法登录时，说明该堡垒机不支持本工具的用户名路由，直接告知限制并停止继续配置。

### 密钥登录

登录不需要密码时，`host add` 省略 `--password`。手动编辑配置时不要写 `password`。脚本不会填写密码，认证由这一段实际执行的 `ssh` 完成。

```bash
# 直连，使用密钥
"<技能目录>/ssh-mux.sh" host add db --host 7.7.7.7 --user root
```

配置里没有密钥路径字段。本机发起的连接使用本机 `ssh` 的默认密钥，来源有三处：

- `~/.ssh/` 里的默认私钥
- 已经用 `ssh-add` 放进 `ssh-agent`（记住已解锁私钥的程序）的密钥
- `~/.ssh/config` 里为该主机写的 `IdentityFile`

`Windows` 原生后端（见 [Windows 说明](windows.md)）的尝试顺序是 `~/.ssh/config` 的 `IdentityFile`、`ssh-agent`、`~/.ssh` 默认私钥，配置了 `password` 时不查询 `ssh-agent`；`~/.ssh/config` 只读取 `HostName` 和 `IdentityFile`，`ProxyCommand`/`ProxyJump` 不会执行。

`jump` 模式每一跳都由本机发起认证。`shell` 模式只有第一跳在本机发起。后面每一跳在上一台主机上执行 `ssh`，使用那台主机自己的密钥和配置（`Windows` 上同样由远端主机执行 `ssh`）。脚本不转发 `ssh-agent`。下一台主机不能使用本机已经加载的密钥。脚本也不会把本机私钥复制过去。

带口令的私钥要先放进 `ssh-agent`。脚本不会询问密钥口令。

用传统 `scp` 经堡垒机传文件时，暂存主机和 `[local]` 仍要配置 `password`。说明见[使用 `scp`](transfers.md#使用-scp)。

`host add` 只保存配置，不连接主机。别名已存在时，用 [`host edit`](#修改主机) 修改，不必先删除。如果其他主机的 `via` 引用了某个别名，脚本会拒绝删除该别名。删除配置不会断开已经建立的会话。

脚本保存配置时会将权限设为 `600`，即只有文件所有者可以读写。保存时会重写整个配置文件，原有注释会丢失。密码以明文保存，请勿把真实配置提交到公开仓库。

### 修改主机

`host edit` 只更新传入的字段，其余保持不变；校验失败时不写文件。密码不传则保留原值。

```bash
# 改端口和用户名
"<技能目录>/ssh-mux.sh" host edit db --port 2222 --user root

# 换密码；清除密码改用密钥认证
"<技能目录>/ssh-mux.sh" host edit db --password 'new'
"<技能目录>/ssh-mux.sh" host edit db --clear-password

# 移除跳板、暂存主机、用户名路由；恢复默认端口和本机用户名
"<技能目录>/ssh-mux.sh" host edit db --no-via
"<技能目录>/ssh-mux.sh" host edit local --no-staging
"<技能目录>/ssh-mux.sh" host edit db --no-routing
"<技能目录>/ssh-mux.sh" host edit db --no-port --no-user

# 代理：改为直连会同时清掉其余代理字段；--clear-proxy 清除全部代理字段
"<技能目录>/ssh-mux.sh" host edit db --proxy direct
"<技能目录>/ssh-mux.sh" host edit db --clear-proxy
"<技能目录>/ssh-mux.sh" host edit db --proxy socks5 --proxy-host 127.0.0.1 --proxy-port 1080
```

只传 `--via` 不传 `--via-mode` 时沿用原来的模式（没有原值时为 `jump`）。从堡垒机换成标准跳板机时，要同时传 `--via-mode jump`。

`state` 子命令输出 JSON，列出配置文件、主机和本机依赖，密码只报告是否已设置。DSH 设置页用它读取状态，命令行排查时也可以使用。

### 手动编辑配置

配置采用 `INI` 格式：每台主机占一个 `[别名]` 段，下面填写 `字段=值`。各字段的含义、默认值和完整示例统一放在 [hosts.conf.example](../hosts.conf.example) 中，手动编辑时查阅该文件。

`routing=username` 适用于支持 `<账号>/<目标IP>/any` 登录名路由的堡垒机。脚本用该格式绕过堡垒机的交互式菜单直达目标主机，先填写堡垒机密码，再根据目标机的提示填写用户名和密码。未配置 `routing=username` 时，`shell` 模式要求中转机登录后直接进入可用 shell，脚本不会操作交互式菜单。

密码中的 `%` 等特殊字符无需转义。手动编辑配置时，不要在密码后面添加行内注释，以免注释被当作密码的一部分。

## 逐段代理

每台主机的 `proxy` 系列字段控制“上一节点 → 该主机”这一段连接，支持 `http`（HTTP `CONNECT`）和 `socks5`。代理不会沿登录链继承或串联，各段可以使用不同类型的代理。

```bash
# db 经 HTTP 代理直连；proxy_user/proxy_password 可省略
"<技能目录>/ssh-mux.sh" host add db --host 7.7.7.7 --user root --password 'xxx' \
        --proxy http --proxy-host proxy.corp.example --proxy-port 8080 \
        --proxy-user 'account' --proxy-password 'xxx'

# web 经标准跳板 jump 登录，jump 到 web 这一段走 SOCKS5 代理
"<技能目录>/ssh-mux.sh" host add web --host 6.6.6.6 --user root --password 'xxx' \
        --via jump --via-mode jump \
        --proxy socks5 --proxy-host 10.2.2.2 --proxy-port 1080
```

每段的代理按以下顺序决定：

1. `proxy=direct`：显式直连，忽略同主机其余 `proxy_*` 字段和环境变量。
2. `proxy=http` 或 `proxy=socks5`：使用完整的显式配置。
3. 完全没有代理字段时，只有从本机出发的第一段读取环境变量 `SSH_MUX_PROXY`，格式为 `http://主机:端口` 或 `socks5://主机:端口`，不能包含用户名和密码。后续各段默认直连，不读取该变量。

只写 `proxy_*` 字段而没有 `proxy`、端口超出 1-65535、类型未知或写成代理链表达式，都会被拒绝；配置错误时不会改成直连。地址中的空白、回车、换行和 `%` 等字符同样被拒绝，因为地址要作为字面量拼进连接命令。

### 执行位置与 Python 要求

同一段代理由哪一方执行握手，取决于该段的实际执行位置，而不是 `via_mode`：

- 本机出发的第一段：握手程序在本机运行，直接连接代理。`Linux`/`macOS` 由辅助程序完成；`Windows` 原生后端在进程内握手，凭据不落盘。
- 标准跳板段（`via_mode=jump`）：本机握手程序经 `ssh -W 代理地址:端口` 复用跳板的连接访问代理（`Windows` 原生后端改为在 Paramiko 的跳板转发通道内握手）。跳板只需转发字节，无需安装 Python。
- 远端终端段（堡垒机链路）：握手程序部署到该段起点主机，该主机需要 Python 3.4 或更新版本及标准库；不满足时报出节点和原因，不会自动安装软件。普通无代理登录不增加这项要求。

混合链示例：`A → B` 是带代理的 `jump`、`B → C` 是 `shell` 时，本机先建立到 `B` 的连接（`A` 无需 Python），再在 `B` 的终端里登录 `C`；只有 `B → C` 使用代理时才在 `B` 上准备远端程序。

### 凭据保存与生命周期

代理用户名和密码只写入私有文件，不进入任何 `ssh`、`sshpass` 或终端命令的参数和环境：

- 本机：运行目录下的 `px_<连接实例>/config.json`，目录权限 `700`，文件权限 `600`。每个连接实例一份，连接停止、建立失败或确认失效后删除；文件丢失时按当前配置重新生成。查看（`status`）和断开（`exit`）不读取凭据文件，也不执行代理握手。`Windows` 原生后端没有这一层：本机段代理在进程内握手，凭据只存在内存中。
- 远端：段起点主机上的 `/tmp/.ssh_mux_px_*/`，目录权限 `700`，程序和配置权限 `600`。登录会话准备的资源随会话关闭清理；文件传输准备的资源在传输结束（含失败和中断）时清理。清理失败会报告节点和残留路径，请恢复连接后手动删除。

远端资源有两处准备入口：终端登录到下一跳之前，以及传统 `scp` 传输在已有会话中启动复制之前。两处使用同一个准备接口，都只依赖到段起点的现有连接，不需要反向连接。

更改某台主机的代理配置会改变它和依赖它的所有连接的标识。请先 `exit` 断开相关连接再修改，否则新连接与旧连接并存，旧连接仍按各自的空闲超时退出。

### 用户名路由与 `[local]` 的特殊规则

用户名路由堡垒机没有独立终端，本机实际连接的是堡垒机地址。入口段使用堡垒机的代理配置；目标主机上配置的 `http` 或 `socks5` 代理对这段不生效，`list` 和首次建连会提示实际入口别名。目标主机登录下一台时，那段连接按普通远端段处理。

`[local]` 段的代理字段不控制本机出站，只作为说明保留。本机主动连接暂存机时，按暂存机自己的登录链应用代理。
