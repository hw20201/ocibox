# Telegram 机器人（Python 独立版）

这是实际在跑的 Telegram 机器人 `@s_tvnjhapp` 的源码，与 Java 面板里的
`TelegramBotService`（已停用）不同。

- 部署位置：srv-main `/home/museops/oci-bot/bot.py`，systemd user 服务 `oci-bot`
- 配置：同目录 `config.json`（含 Telegram token 与 OCI 配置，不进仓库）、`owner.json`
- 依赖：`python-telegram-bot`（v20+，async）、`oci`（Oracle Cloud Python SDK）
- 运行：`python3 bot.py`（只接受 owner 的消息，owner 由第一个发 /start 的用户锁定）

## 多账号

一个机器人管多个 OCI 账号。`config.json` 里用 `accounts` 列表，
每个账号一个条目（`alias`、`user`、`tenancy`、`fingerprint`、
`region`、`key_file`）；`telegram_token` 与 `ssh_pubkey` 放在顶层。
当前是 3 个账号：`frankfurt`（法兰克福原账号）、`tokyo`、
`tokyo-new`（东京新账号）。老式的扁平单账号配置也能读，
会被当成一个 `frankfurt` 账号。

- `/instances`、`/traffic`、`/quota`、`/balance`、`/volumes`
  按账号分组显示，每个分组标账号别名。
- 按名字或 IP 找机子时，会在全部账号里找；名字前加「账号:」
  可以只在那个账号里找，例如 `/delete tokyo:158.179.191.110`。
  如果两个账号里有同名或同 IP 的机子，机器人会拒绝操作、
  列出来让你说得更具体，不会猜。
- `/create`、`/routefix`、`/openports` 可以在命令后面加账号别名，
  不加就先让你点按钮选账号。
- 注意：东京那两台小机子在 OCI 里的显示名都是 `srv-main-4c78`，
  光凭名字分不出来，用 IP 或 `tokyo:IP` 指名。

## 命令

| 命令 | 说明 |
| --- | --- |
| /instances | 列出所有实例（按账号分组） |
| /balance | 查各账号试用金/费用 |
| /traffic | 查各账号当月出站流量（免费 10TB/月） |
| /create [核数] [内存GB] [账号] | 建一台 A1 大机子（先选账号、确认后建，建好发 SSH 私钥 PEM） |
| /delete <名字或IP> | 删一台机子（确认） |
| /start <名字或IP> | 开机 |
| /stop <名字或IP> | 关机 |
| /reboot <名字或IP> | 重启 |
| /rename <名字或IP> <新名字> | 改名 |
| /changeip <名字或IP> | 换公网 IP（确认） |
| /reinstall <名字或IP> | 重装系统（选镜像、确认，装好发新 SSH 私钥） |
| /ipv6 [名字或IP] | 查机子的 IPv6（不填就是全部，只查不改） |
| /ipv6 <名字或IP> on\|off | 给机子开启/关闭 IPv6（确认） |
| /speed <名字或IP> on\|off | 开启/关闭 500Mbps 出站（NAT+负载均衡，确认） |
| /routefix [账号] | 修复该账号的路由表、网关与安全列表（确认） |
| /openports [账号] | 开放该账号的全部端口（替换现有安全列表规则，确认） |
| /volumes | 管理各账号引导卷（查看、分离、删除、扩容、清理闲置） |
| /quota | 查看/注入/解除各账号防扣费配额（确认） |
| /help | 显示帮助 |

所有写操作（换 IP、重装、开/关 IPv6、500M、修路由、开端口、删卷、配额）
都在按钮确认后才执行；确认按钮用短 token 映射完整 OCID（callback_data
有 64 字节上限），重启后旧的确认会失效，需重新发命令。

## 实现说明

各操作的 OCI 调用逻辑与 Java 面板（`OciNetworkService`、
`OciComputeInstanceService`、`OciBootVolumeService`、`OciQuotaService`、
`OciAccountBillingService`）一一对应，只是用 Python SDK 重写：

- 换 IP：先解绑/删掉旧的保留 IP，再在私网 IP 上建新的临时公网 IP
- IPv6：VCN 分 /56、子网分 /64、加 ::/0 路由与放行规则、给网卡分 IPv6
- 500Mbps：建 NAT 网关 + 专用路由表 + NLB（TCP_AND_UDP，健康检查 TCP:22），
  网卡设 skip_source_dest_check 并改路由表；关闭时拆掉 NLB 恢复直连
- 重装：`update_instance` 换镜像 + 新 SSH 密钥对（cloud-config，base64）；
  配额不足时提示先用 /volumes 清理闲置引导卷
- 引导卷：按可用区枚举挂载关系；闲置且 AVAILABLE 的卷可删、可扩容
- 配额：注入名为 `Strict_Always_Free_Quota` 的 Always Free 配额
- 流量：Monitoring API（`oci_vcn` 命名空间，`VnicToNetworkBytes[1h].sum()`），
  从当月 1 号累计到现在

只读操作（查实例、查流量、查卷、查配额、查镜像、查 IPv6）都经过
真机实测；写操作按 Java 面板逻辑实现，部署后尚未在生产账号上逐项
点过——第一次用某个写命令前，先确认目标机子无误。
