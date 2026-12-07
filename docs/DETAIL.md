# SSH 长连接

这个插件把 [ssh-persistent](https://github.com/sanjusss/ssh-persistent) 技能和它的主机配置管理页一起装进 DSH。

## 功能

- **内置技能**：插件把仓库根目录注册为 `ssh-persistent` 技能。模型加载技能后，仍通过 Bash 执行 `ssh-mux.sh`，与手动使用命令行完全一致。
- **主机管理页**：在“设置 → Plugins → SSH 长连接”和顶层设置页的“SSH 长连接”中提供同一份面板，可以查看主机列表、连接状态、本机依赖，并新增、编辑、删除主机，测试连接。
- **侧边栏入口**：侧边栏顶部也会出现“SSH 长连接”一项，点击后在中间区域打开同一份页面，不必先进入设置。

## 使用

1. 打开设置页的“SSH 长连接”，确认页面顶部显示的配置文件路径。
2. 点击“新增主机”，填写别名、地址、用户名；需要跳板机时填 `via` 并选择 `jump` 或 `shell`。
3. 保存后点“测试连接”验证；失败时页面显示 `ssh-mux` 的原始错误。
4. 回到对话，让模型加载 `ssh-persistent` 技能后执行远程命令。

页面写入的配置与 `ssh-mux.sh host add/edit/remove` 完全一致，两种方式可以混用。

## 配置

配置文件默认是 `~/.config/ssh-mux/hosts.conf`，可用环境变量 `SSH_MUX_CONFIG` 指定其他位置。页面只读写这个文件，不保存额外的插件配置。

密码以明文写入配置文件，文件权限由 `ssh-mux.py` 在保存时收紧到 `0600`。页面读取时只显示“是否已设置”，不回显密码。

## 依赖

- 所有平台需要 Python 3.7 或更新版本；Windows 需要 3.10 或更新版本。
- Windows 原生模式需要 Paramiko：`python -m pip install paramiko`。
- Linux 和 macOS 的 `jump` 模式需要 `ssh`；密码登录还需要 `sshpass`；默认文件传输需要 `scp`。

依赖缺失时页面顶部会列出缺失项，配置本身仍可查看和编辑。

缺少 Paramiko 时，这一行右侧会出现“安装 Paramiko”按钮。点击后由 Host 用同一个 Python 执行 `python -m pip install paramiko`；如果当前 Python 没有 pip，先执行 `python -m ensurepip --upgrade`；系统目录不可写或发行版标记为 externally-managed 时改用 `--user` 重试。安装过程和输出直接显示在页面上，失败时保留 pip 的原始错误。

## 限制

- 一键安装只覆盖 Paramiko。`ssh`、`sshpass`、`scp` 属于系统包，页面只提示缺失，不执行系统包管理器。
- 页面保存主机配置时使用 Python 的 `configparser` 重写整个文件，手写的注释会丢失。
- 页面只提供配置管理与连接测试，不提供终端；远程命令仍由模型通过 Bash 执行。
- 连接测试会在本机启动 SSH 客户端或 Paramiko 连接，耗时会受网络和跳板机影响。
