# NATBridge

NATBridge 是配置驱动的 IPv4 端口转发管理器。正式命令为 `nat`，统一管理 nftables DNAT、策略路由和 HTTP 访问认证。

## 目录职责

```text
/opt/natbridge/
├── app/                 # 可执行入口
├── lib/natbridge/       # CLI、解析、事务、nftables、routing 和认证后端
├── web/                 # 登录页面、CSS、JavaScript
├── systemd/             # systemd unit 的版本管理源
├── tests/               # 自动化测试
├── README.md
└── VERSION
```

系统级文件：

```text
/etc/natbridge/rules.conf          # 唯一端口映射配置源
/etc/natbridge/natbridge.conf      # 认证及全局配置
/var/lib/natbridge/                # active、last-good、备份、rejected 和认证密钥
/run/natbridge/                    # 事务候选临时文件
/run/lock/natbridge.lock           # 所有写操作及卸载流程共享的锁
/usr/bin/nat                      # 指向 /opt/natbridge/app/nat（Debian 包）
/usr/lib/systemd/system/natbridge* # Debian 包安装的 systemd unit
```

程序升级或替换 `/opt/natbridge` 不得删除 `/etc/natbridge` 与 `/var/lib/natbridge`。

## 配置与部署模型

端口映射只允许来自 `/etc/natbridge/rules.conf`：

```text
CLI / 手动编辑
      ↓
/etc/natbridge/rules.conf
      ↓
校验与候选预验证
      ↓
事务提交
      ↓
active / last-good
      ↓
认证 / routing / nftables
```

规则格式为一行一条，允许空行和 `#` 注释：

```text
<ENTRY_IP>:20000 -> 10.0.0.10:80 protocol:tcp pw:y
<ENTRY_IP>:20001 -> 10.0.0.11:88 protocol:tcp pw:n
<ENTRY_IP>:20002 -> 10.0.0.12:5000 protocol:udp pw:n
# Convenience form: expand to every usable local IPv4 on reload/reconcile.
*:20003 -> 192.168.1.100:80 protocol:tcp pw:n
```

入口 IP 必须是本机 UP 状态、非 `lo` 网卡实际拥有的合法 IPv4，可以是公网或内网地址（例如 `192.168.1.99`）。仍拒绝 `0.0.0.0`、回环、组播、广播、保留、链路本地以及不属于本机网卡的地址。目标 IP 可以使用内网地址。

入口写成 `*` 时，NATBridge 会在校验和部署时展开为所有当前可用网卡 IPv4；例如 `*:20000 -> 192.168.1.100:80 protocol:tcp pw:n` 会生成每个网卡地址的一条 DNAT 规则。网卡或地址变化后执行 `nat reload`（或让 reconcile 恢复 last-good）即可重新展开。不要使用 `0.0.0.0` 代替 `*`。

冲突键为入口 IP、协议和入口端口；不同网卡的不同入口 IP 可以使用相同端口，同一入口 IP/协议/端口仍不能重复。`pw:y` 仅支持 HTTP over TCP；UDP 或非 HTTP TCP 不能使用现有网页认证。

手工修改不会自动应用：

```bash
vi /etc/natbridge/rules.conf
nat check
nat reload
```

`natbridge-reconcile.timer` 只恢复已经成功部署的 active/last-good，绝不自动应用尚未执行 `nat reload` 的期望配置。

`nat uninstall` 会先让用户选择卸载模式，再展示影响并进行一次安全默认值为
`[y/N]` 的二次确认。模式 1 删除程序和全部运行时状态，但保留
`/etc/natbridge/` 配置以及 `/var/lib/natbridge/auth/secret`；模式 2 另外删除
这些配置和认证数据。确认后由 `dpkg --remove` 的 `prerm` 清理服务和网络运行态，
由 `postrm` 在包文件移除后按所选模式清理数据；因此 dpkg 在开始卸载前失败不会
提前破坏已安装程序、配置或运行状态。取消确认不会停止服务或改变任何网络状态。

## CLI

```text
nat list
nat add
nat edit
nat del
nat passwd
nat reload
nat check
nat status
nat uninstall
```

所有需要事务互斥的 `nat` 操作及卸载流程共享 `/run/lock/natbridge.lock`，并执行候选生成、验证、认证更新、routing 更新、nftables 应用和最终运行态验证。锁不位于会被卸载清理的 `/run/natbridge/` 中。失败候选进入 `/var/lib/natbridge/rejected/`；只有成功提交才生成最近五份历史备份。

## HTTP 认证

认证后端位于 `/opt/natbridge/lib/natbridge/auth`，网页资源位于 `/opt/natbridge/web`。认证算法、时间密码、HMAC Cookie、来源 IP 绑定、限流和 HTTP 代理行为保持独立于端口映射配置。

认证进程只读取 `/var/lib/natbridge/active.conf` 中 `pw:y` 的规则，不维护第二套映射。Cookie 名称和页面 URL 等兼容值位于 `/etc/natbridge/natbridge.conf`。

认证密钥位于 `/var/lib/natbridge/auth/secret`，权限必须保持为 `0600`。更换密钥会使现有 Cookie 失效。

`natbridge-auth.service` 使用专用的 `natbridge-auth` system user/group，而
`natbridge.service` 仍以 root 运行以管理 nftables、policy routing 和 sysctl。
认证服务只通过组读权限读取 `/etc/natbridge/natbridge.conf` 和 root 生成的
`/var/lib/natbridge/active.conf`；`rules.conf`、生成的 nftables、备份及其他
运行状态仍由 root 独占。secret 保持 `root:root 0600`，由 systemd 以只读
`LoadCredential` 提供给认证进程，因此认证用户不能替换 secret 或修改任何
NATBridge 配置。

`pw:y` 认证通过后的 HTTP Gateway 使用有界流式反向代理：上游响应保持打开，按固定大小分块读取并立即写入客户端，不会把完整响应读入内存。已知 `Content-Length` 的响应保留长度；上游 chunked 或连接关闭分帧的响应会重新使用下游合法的 chunked framing。`Range`、`206 Partial Content`、`Content-Range`、`Accept-Ranges`、缓存和 Cookie 等端到端 header 会被保留，连接级 hop-by-hop header（包括 `Connection` 中动态声明的字段）不会机械转发。

持续响应（例如 SSE）会在收到每个上游块后尽快发送。认证后的合法 WebSocket Upgrade 使用独立的原始 TCP 双向 tunnel，不解析或重新封装 WebSocket frame；认证仍然发生在 Upgrade 之前。

认证配置中的上游超时分为两类：

```ini
upstream_connect_timeout = 15
upstream_read_timeout = 0
```

`upstream_connect_timeout` 控制建立上游 TCP 连接并取得响应头的等待时间，默认 15 秒。`upstream_read_timeout` 控制响应建立后的两次数据到达之间的空闲时间，单位为秒；默认值 `0` 表示关闭该超时，因此 SSE、长轮询和慢速流式下载可以在很长时间没有新数据时保持连接。若业务需要限制普通响应的空闲时间，可以将其设为正数。旧配置中的 `upstream_timeout` 仍被接受，并作为 `upstream_connect_timeout` 的兼容值；同时设置新旧配置项时，以 `upstream_connect_timeout` 为准。WebSocket tunnel 始终不使用响应空闲超时。

## nftables 与策略路由

只有 `pw:n` 规则生成 DNAT；`pw:y` 由认证网关监听并代理。`table ip natbridge`
带有安装级随机 owner identity，conntrack mark 也为动态分配并持久化；每个 DNAT
连接额外写入安装级 conntrack label，因此清理不会按固定 mark 范围删除连接。

策略规则优先级 `12000`--`12099`、路由表 `20100`--`20199` 是 NATBridge 的保留
槽位。NATBridge 创建的 policy rule 和 route 使用 `protocol 201`，并在
`applied.json` 保存该安装实际创建的 route 快照及动态 mark 计划。reload、rollback、
reconcile、服务清理和卸载只删除同时匹配这些 ownership 信息的对象；迁移旧状态时
也只删除能与旧计划精确匹配的对象。不会清空 route table、替换或删除第三方 route；
发生同 destination/metric 的属性冲突时部署会明确失败并保留第三方资源。也不会使用
全局 `nft flush ruleset` 或 `ip rule flush`。

成功部署的 nftables 派生文件保存在 `/var/lib/natbridge/generated/nftables.nft`，不得手工编辑。使用 `nat check` 检查漂移，使用 `nat reload` 显式部署。

IPv4 forwarding 也只由成功部署的 `pw:n` 规则驱动。存在至少一条这类规则时，
NATBridge 会运行时确保 `net.ipv4.ip_forward=1`，并按需创建
`/etc/sysctl.d/99-natbridge-ip-forward.conf`；`pw:y` 不会单独启用系统级转发。
最后一条 `pw:n` 规则被删除或禁用后，NATBridge 会删除自己创建的 sysctl 文件，
并且只在此前确实把系统从 0 改为 1 时恢复为 0。系统原本为 1，或专用 sysctl
文件由管理员/其他软件接管时，NATBridge 不会关闭或覆盖它们。卸载和旧版本升级
也会清理 NATBridge 旧版遗留的专用文件。

## systemd

- `natbridge.service`：恢复最后一次成功部署的运行态。
- `natbridge-reconcile.timer`：周期检查并恢复 active/last-good 运行态。
- `natbridge-auth.service`：HTTP 认证和代理执行组件。

认证服务保留 `NoNewPrivileges=true`、`PrivateTmp=true`、`ProtectHome=true` 和
`ProtectSystem=full`，并额外限制设备、内核接口、命名空间、实时权限和地址族。
仅保留 `CAP_NET_BIND_SERVICE`，用于确有需要时监听 `<1024` 端口；不授予任何
网络管理 capability。

检查命令：

```bash
systemctl status natbridge.service natbridge-reconcile.timer natbridge-auth.service
journalctl -u natbridge-auth.service
```

## 开发验证

```bash
PYTHONPATH=/opt/natbridge/lib python3 -m unittest discover -s /opt/natbridge/tests -v
PYTHONPATH=/opt/natbridge/lib python3 -c \
  'from natbridge.cli import main; from natbridge.auth.config import AUTH_CONFIG'
systemd-analyze verify /opt/natbridge/systemd/*
```

日志默认进入 journald，源码目录不保存日志、密钥、配置备份或运行状态。

## Git

NATBridge 主仓库位于 `/opt/natbridge`。历史中的 NAT 核心、认证组件和旧入口仓库提交均作为本仓库可达提交保留；正式开发只使用这一套工作树。

## Debian package 部署

NATBridge 当前发布目标为 Debian 13 amd64。普通用户优先直接安装 GitHub Release 中已经构建好的 `.deb`，无需准备编译环境。

### 首选：安装 GitHub Release

打开 [v0.1.5 Release](https://github.com/Xihe3208/Natbridge/releases/tag/v0.1.5)，下载附件 `natbridge_0.1.5_amd64.deb` 和 `SHA256SUMS`，然后在下载目录执行：

```bash
sha256sum -c SHA256SUMS
# 应显示：natbridge_0.1.5_amd64.deb: OK
sudo apt install ./natbridge_0.1.5_amd64.deb
```

也可以直接下载 Release 附件：

```bash
curl -fLO https://github.com/Xihe3208/Natbridge/releases/download/v0.1.5/natbridge_0.1.5_amd64.deb
curl -fLO https://github.com/Xihe3208/Natbridge/releases/download/v0.1.5/SHA256SUMS
sha256sum -c SHA256SUMS
sudo apt install ./natbridge_0.1.5_amd64.deb
```

安装后可直接使用：

```bash
nat --version
sudo nat list
sudo nat status
```

配置端口映射后，使用 `nat check` 检查，使用 `nat reload` 显式部署。需要网页密码认证的规则使用 `pw:y`（只支持 HTTP over TCP），再运行 `sudo nat passwd` 设置认证密码；认证密钥由安装脚本生成并保存在 `/var/lib/natbridge/auth/secret`，不会进入 Git 仓库。

卸载软件但保留 NATBridge 配置：

```bash
sudo nat uninstall
# 选择 [1]，然后在二次确认中输入 y
```

`nat uninstall` 的模式 1 会保留规则、认证配置和认证 secret，但不会保留
active/last-good、生成的 nftables、备份、rejected 或 applied runtime state。

本项目不采用 Debian 默认的 remove/purge 语义：`sudo apt remove natbridge`
和 `sudo apt purge natbridge` 都会停止服务、删除 NATBridge 自己的 nftables
与 policy routing 状态，并删除 `/etc/natbridge/`、`/var/lib/natbridge/`、
`/run/natbridge/` 及认证数据。它们始终是完全删除；包管理流程不询问交互确认。
安装、升级以及包管理器卸载脚本也使用同一把 `/run/lock/natbridge.lock`；
该锁文件不属于上述会被删除的运行时目录。

### 开发者：从源码构建 `.deb`

从 GitHub clone 后，在 Debian 13 amd64 上构建安装包：

```bash
sudo apt update
sudo apt install --no-install-recommends debhelper-compat dpkg-dev git iproute2 nftables procps python3 systemd
sudo git clone git@github.com:Xihe3208/natbridge.git /opt/natbridge
sudo chown -R "$(id -un)":"$(id -gn)" /opt/natbridge
cd /opt/natbridge
./build-deb.sh
sudo apt install ./dist/natbridge_0.1.5_amd64.deb
```
如果仓库已经 clone 到 `/opt/natbridge`，从 `cd /opt/natbridge` 开始即可。构建脚本会校验 `VERSION` 与 Debian changelog 一致，并生成 `dist/SHA256SUMS`。

后续版本使用对应的包文件升级，例如：

```bash
sudo apt install ./dist/natbridge_0.1.5_amd64.deb
```

首次安装会创建空的 `/etc/natbridge/rules.conf`、安全默认的 `/etc/natbridge/natbridge.conf`，以及 `/var/lib/natbridge/` 下的认证、生成文件、备份和 rejected 目录。不会预置真实 NAT 规则；认证 secret 在缺失时生成并保持 `0600` 权限。`natbridge-auth.service` 和 `natbridge-reconcile.timer` 默认启用，`natbridge.service` 是按需执行的 oneshot 恢复单元。

安装和升级会幂等创建 `natbridge-auth` system user/group；完整 remove/purge
以及 `nat uninstall` 经过 Debian 包卸载流程后会删除本包创建的服务账号，不会
留下可写的 NATBridge 状态或权限残留。
