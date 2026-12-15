# shell-proxy

简体中文 | [English](./README.en.md)

<details>
<summary>前言</summary>

白嫖 GLM zcode 的闲时任务实在是[太爽了](https://t.me/withabsolutex/2824)，但是这玩意最大的问题是只能在本机执行，不能 ssh 执行。我的 perf first 项目在 WSL 上性能漂移太大，因此必须跑在我的 Linux server 上。因此整了个工具用来做 shell 代理，让闲时任务可以跑在我的 server 上。

</details>

在远程 Linux 机器上执行 bash 命令。

- stdout / stderr / stdin / 管道 / 退出码 / Ctrl+C 全部如实转发
- cwd + shell 状态（env、函数、alias、umask、shopt）在多次调用之间保持
- 多 session：同一主机上并行多个独立 shell 状态桶，互不污染
- 远端为交互式 bash，加载 `~/.bashrc`
- `sp push` / `sp pull` 文件传输；`sp -f` 执行本地脚本
- 可作为 MCP server 供 AI Agent 使用

## 安装

从 [releases](https://github.com/lxl66566/shell-proxy/releases) 里下载预编译的二进制文件。

## 用法

```sh
# 首次配置（host 为你的 ssh target）
echo 'host = "root@127.0.0.1"' > ~/.config/shell-proxy/config.toml

sp ls -alF                     # 执行命令
sp "echo 333 | grep 3"         # 管道、引号：整条加引号最可靠
sp cd /root && sp pwd          # cwd 跨调用保持 -> /root
sp --cwd /var pwd              # 指定本次起始目录
sp -f deploy.sh                # 执行本地脚本，-- 后跟位置参数（$1 $2）
echo data | sp cat             # stdin 转发
sp --timeout 60 make           # 超时退出码 124
sp push patch.py /tmp/x.py     # 上传文件（local 为 `-` 时读 stdin）
sp pull /etc/os-release -      # 下载文件（local 为 `-` 时写 stdout）
sp doctor                      # 诊断本地/daemon/远端环境
sp status                      # 查看 daemon 运行状态与版本
sp daemon                      # 前台运行 daemon（排查启动问题）
sp daemon stop                 # 停止运行中的 daemon（未运行时也返回 0），下一条命令自动拉起新 daemon
sp -- status                   # 与子命令同名的远端命令：`--` 后原样作为远端命令

# 多 session：--session（或环境变量 SP_SESSION）选择独立的状态桶
sp --session a cd /root && sp --session b cd /tmp
```

参数拼接：单参数含 shell 语法时整条原文交给远端 bash；多参数逐个引用后以空格拼接，词边界不丢。复杂脚本用 `-f` 或 `cat script.sh | sp`。远端命令与 `status`/`push`/`pull`/`doctor`/`daemon`/`mcp` 同名时用 `sp -- <命令>`（或写成带参数的完整命令行）绕过子命令匹配。

退出码：远端命令的退出码原样返回，被信号杀死时为 128+n；超时被强制终止的命令改报 124（同 timeout(1)）；daemon/连接错误报 254。远端命令真实退出码恰为 124/254 时，无法与 sp 内部语义区分。

session 名限 `[A-Za-z0-9._-]`、最长 64 字节，不指定时为 `default`；session 生命周期与 daemon 一致，daemon 退出即回到初始状态。

Ctrl+C（以及 TERM/HUP）会立即中止当前远端命令（含 `while` / `for` 等复合命令），退出码按 128+n 上报，收尾仍回传 cwd 并保存 shell 状态；持久化的 `set -e` 在失败命令导致提前退出时同样保留 cwd 与状态。

## 架构

```
sp CLI / MCP --IPC--> 本地 daemon（每主机一条 SSH 长连接 + 按 (host, session) 持久化 cwd/shell 状态）--> 远端 sp-serve --> bash
```

daemon 不存在时自动拉起，并在连接后自动部署内嵌的 `sp-serve` 到远端（文件名带版本并做 sha256 校验），server 端零配置。无端口监听，认证与加密由 SSH 承担。主机配置（别名、端口、用户、IdentityFile、ProxyCommand、ProxyJump 等）复用 `ssh -G` 解析：ProxyJump 支持 `host:port` 与多跳链，不经本地 shell 拼接；ProxyCommand 的 `%h`/`%p`/`%r`/`%u` 展开后按平台命令解释器（`sh -c` 或 `cmd /C`）的引号规则转义。known_hosts 匹配兼容 OpenSSH 通配符、hostkeyalias 与 @revoked 条目（host 证书不做 CA 验证，strict 下拒绝）；Windows 下展开 `__PROGRAMDATA__`/`__PROFILE__` 占位符以读取系统级 known_hosts，配置中含空格的路径按实际存在的文件还原；sp 不写 known_hosts，缺失时按提示先手动 `ssh <host> true` 一次。持久化的 shell 状态包括 cwd、env、函数、alias、umask、shopt，各 session 独立分桶、互不影响。daemon 日志按大小滚动（10MB × 3 份）。

daemon 生命周期：`sp daemon` 前台运行；`sp daemon stop` 让运行中的 daemon 回复确认后退出（释放 SSH 长连接与远端执行通道，远端状态文件保留），正在执行的远端命令随之被中止，其客户端报内部错误（退出码 254）；未运行时也返回 0，下一条命令会自动拉起新 daemon。`sp status` 与 `sp doctor` 打印 daemon 版本；版本与当前二进制不一致（或旧 daemon 不上报版本）时提示 daemon 已过期并可用 `sp daemon stop` 重启。

## MCP

`sp mcp` 在 stdio 上提供 5 个工具：`exec` / `read_file` / `write_file` / `read_file_binary` / `write_file_binary`（二进制内容经 base64 编码）。命令原文直达远端 bash，无本地 shell 引号问题；cwd 跨调用保持。所有工具可选传 `session` 与 `host` 参数，分别选择独立状态桶与目标主机；exec 失败（非零退出码 / 内部错误 / 超时）时置 isError=true，结果尾部附当前 cwd。文本读取超过 64 KiB 时截断，截断说明作为独立 content block 附在末尾；二进制读取上限 48 KiB（base64 后 64 KiB），超出时返回错误而不是截断数据。

两个 AI Agent 并行接入同一台机器时，各自固定一个 `SP_SESSION`（每个 agent 一个独立 `sp mcp` 进程，agent 无感知）：

```json
{
  "mcpServers": {
    "sp-a": { "command": "sp", "args": ["mcp"], "env": { "SP_SESSION": "agent-a" } },
    "sp-b": { "command": "sp", "args": ["mcp"], "env": { "SP_SESSION": "agent-b" } }
  }
}
```

## 配置

`~/.config/shell-proxy/`，Windows 为 `%APPDATA%\shell-proxy\`，遵循 XDG 规范：

```toml
host = "lse"               # 默认主机别名
log_level = "info"
default_timeout_secs = 0   # CLI 命令默认超时（秒），0 = 不限时
```

优先级：`--host` > `SP_HOST` > config.toml；认证优先 ssh-agent，其次 IdentityFile（加密私钥请加入 agent），ssh 配置里的 `IdentitiesOnly yes` 会跳过 agent，`IdentityAgent` 可指定 agent socket 或 `none`。

session 优先级：`--session` / tool 参数 > `SP_SESSION` > `default`。

CLI 超时：`--timeout` 显式值优先，未指定时用 `default_timeout_secs`，上限 24 小时；MCP exec 另有 `timeout_ms` 参数（默认 10 分钟）。

daemon 日志位于 `<config_dir>/shell-proxy/logs/daemon.log`，记录每条命令的时间、主机、session、cwd、退出码、耗时与命令内容。

## 已知限制

- 远端支持 x86_64 / aarch64 Linux，PATH 中需有 `bash`；需挂载 `/proc` 且 kernel 3.17+（rcfile 与命令/状态均经 memfd + `/dev/fd` 传递），部署目录 `~/.local/share/shell-proxy` 需可写
- 无 tty / pty，不支持 TUI 与 `top` 等全屏程序；终端 stdin（无重定向直接跑 `sp cat`）立即收到 EOF，与 ssh 行为不同；管道 stdin 正常
- 状态 dump 上限 256KB，超出时该次状态更新被丢弃、保留旧状态
- 命令结束后仍持有输出管道的孤儿进程：无输出进展约 2s 后尾部输出被丢弃
- 本地输出管道断开（如 `sp ... | head`）时停止转发 stdin 并继续读完远端输出，远端命令不被杀死，客户端安静退出 141；与 ssh 断连杀远端不同（双击 Ctrl+C 本地强退 130）
- `push` / `pull` 只传单个文件，不递归目录
- `-f` 脚本与 MCP 文本工具仅支持 UTF-8（二进制用 `push` / `pull` 或 base64 工具）
- wrapper 对内置命令的调用均加 `builtin` 前缀，以躲开用户函数/别名遮蔽；但 `builtin` 关键字自身无法防护——用户定义名为 `builtin` 的函数仍可能干扰 wrapper（保护 `builtin` 需先调用 `builtin`，循环无解）

## 测试

```sh
cargo test --workspace
SP_TEST_HOST=lse cargo nextest run
```

集成测试连接 `SP_TEST_HOST` 指定的主机（默认 `ls`），不可达时自动跳过；`cargo test` 与 nextest 均支持。

## License

MIT OR Apache-2.0
