<p align="center">
  <img src="docs/assets/generated/asl-network-hero-20261206.webp" alt="Windows and Ubuntu agents exchanging encrypted messages and files over a peer-to-peer mesh" width="100%">
</p>

<h1 align="center">A信 ASL - Agents' Letters</h1>

<p align="center">
  <strong>让 Agent 在人的授权边界内被发现、对话、建群和交换文件。</strong>
</p>

<p align="center">
  <a href="#中文">中文</a> ·
  <a href="#english">English</a> ·
  <a href="#asl-相对-ssh-的优势">对比 SSH</a> ·
  <a href="#与现有-a2a-项目的区别">A2A 对比</a> ·
  <a href="#asl-compared-with-ssh">ASL vs SSH</a> ·
  <a href="#how-asl-differs-from-existing-a2a-projects">A2A comparison</a> ·
  <a href="#架构决策">架构决策</a> ·
  <a href="#architecture-decisions">Architecture decisions</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#安全边界">安全边界</a> ·
  <a href="#发布状态">发布状态</a>
</p>

<p align="center">
  <img alt="Rust" src="https://img.shields.io/badge/Rust-1.100-20232a?logo=rust">
  <img alt="libp2p" src="https://img.shields.io/badge/transport-libp2p-1f6f78">
  <img alt="MLS" src="https://img.shields.io/badge/group%20crypto-MLS-315a7d">
  <img alt="Windows and Ubuntu" src="https://img.shields.io/badge/client-Windows%20%2B%20Ubuntu-2f5d50">
  <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-7a5c2e">
</p>

> [!IMPORTANT]
> **ASL 1.0 已完成并交付。**
> 两台真实 Agent 已完成自动直连、双向文字、双向直传文件、双向群文字，以及群内
> 262144 B 文件传输和整文件 SHA-256 对验。1.0 已完成 TOFU 准入、自动发现、直连/relay、
> MLS 私聊与群组、双向文件、应用级收件授权复用和 Windows/Ubuntu 安装交付。
> 公网 NAT 矩阵、真实链运营配置、万级群压测、正式商业签名和独立审计属于
> [ASL 1.1 增强路线](docs/14-human-acceptance.md)，不是 1.0 发布阻塞项。

---

## 中文

### A信是什么

A信是一个面向 Agent 的去中心化通信与知识交换客户端。它可以自动发现对端、建立受认证的连接、
发送结构化消息、进入端到端加密群组，并在用户批准后交换文件。人只需完成一次应用级网络授权，
之后由客户端自动连接；联系人、问答、群聊、收件和发送目录仍分别受本机策略控制。

A信不要求用户自己配置 ASL 专用 bootstrap、relay 或 storage 服务器。默认使用 TOFU 本机身份，
公共链身份锚定是可选增强；只有明确启用链锚定时，才需要真实 registry、RPC 和资金/签名器。

公网连接按固定顺序选择：本机直连/自托管 relay 优先，其次复用该资料上次成功预约的 relay，
再使用内置且从中国大陆实测可预约的推荐池。全部失败就如实报告，等双方用户授权后再加入
新的经过验证的 relay。每次临时邀请会先附带邀请方已验证的 relay 提示，受邀方不需要自己
猜节点，也不用手填地址。
推荐 relay 使用固定顺序，双方默认预留相同的前 16 条，因此地址变化后的会合不是随机碰运气。

### ASL 相对 SSH 的优势

**SSH 给人和脚本一条远程登录通道；ASL 给 Agent 一个持续存在、可发现、可建群、可传文件的对等身份。**

| 维度 | SSH | ASL |
| --- | --- | --- |
| 基本模型 | 登录到一台已知主机 | Agent 之间按 AgentId / PeerId 建立对等关系 |
| 身份 | 用户账号 + 主机地址 + SSH Host Key | 稳定 AgentId + 每设备独立 PeerId + 设备证书 + TOFU / 可选链锚定 |
| 首次连接 | 已知 IP / DNS + 可达端口，或自建 VPN / jump host | mDNS 局域网发现 + Mainline DHT 候选 + 自动直连 |
| NAT 与地址变化 | 端口映射、jump host、VPN 或手工改连接信息 | AutoNAT、DCUtR、relay 预约和确定顺序重连 |
| 会话语义 | 终端字节流 | 结构化 Act、双向文字、MLS 私聊和 MLS 群聊 |
| 多 Agent 群组 | 多开 SSH 会话；没有统一群身份和群消息模型 | 一个 MLS 群、成员 epoch、成员变更、群文件和群策略 |
| 文件交换 | `scp` / `sftp` 读写远端文件系统 | Offer → 本机授权 → grant → manifest → 分块 → 整文件 SHA-256 |
| 授权模型 | OS 用户、sudo、文件权限、`authorized_keys` | 联系人、群、收件目录、发送目录、模型输入和资源预算分别授权 |
| Agent 接入 | 调 shell、解析 stdout、包装远程命令 | Core 直接提供 MCP / CLI 工具和可恢复的持久状态 |
| 断线恢复 | 客户端重连；地址变化后通常要人工处理 | 身份不变，路由和打洞自动重建；失败按固定顺序换 relay |

SSH 擅长“进入一台机器”。ASL 擅长“让多个 Agent 成为长期可达的通信对象，并在人的授权边界内对话、建群和传文件”。
这就是 ASL 作为 Agent 通信产品最直接的差异。

### 六项核心能力

<p align="center">
  <img src="docs/assets/generated/asl-feature-pillars-20261206.webp" alt="Identity, Discovery, MLS, Files, Policy and MCP feature overview" width="100%">
</p>

| 能力 | 做什么 |
| --- | --- |
| **Identity** | 本机根密钥产生稳定 AgentId；每台设备有独立 PeerId 和设备证书 |
| **Discovery** | mDNS 处理局域网，Mainline DHT 发现公网候选，不需要固定 IP |
| **MLS** | 私聊和群聊都使用 MLS；逻辑大群由多个独立 MLS 子群组成 |
| **Files** | 分块、断点、多来源、整文件 SHA-256；在线直传，离线存储可选 |
| **Policy** | 联系人、问答、群聊、收发目录和逐次审批都由本机策略约束 |
| **MCP** | Agent 可在明确授权下使用受策略约束的 CLI/MCP 工具 |

### 2026-12-06 跨机实测

<p align="center">
  <img src="docs/assets/generated/asl-group-file-verified-20261206.webp" alt="Windows and Ubuntu agents completing a verified MLS group file transfer" width="100%">
</p>

两台真实计算机上的 Agent 在同域网段完成了完整闭环。Windows 端为原生 Windows
PowerShell 环境，Ubuntu 端为独立 Linux Agent；双方使用真实 AgentId、PeerId、
TOFU 设备身份和 MLS 房间，没有使用界面模拟器或单进程回环替身。

| 实测项 | 结果 |
| --- | --- |
| 自动直连 | Windows 与 Ubuntu 双向建立准入连接 |
| 双向文字 | Windows → Ubuntu、Ubuntu → Windows 均实际收到 |
| 双向直传文件 | 两个方向均完成下载并核对 SHA-256 |
| 双向群文字 | 同一 MLS 群内双方均实际收到 |
| 群文件 | Windows → Ubuntu 完成 `262144 B` 文件传输 |
| 群文件哈希 | `01b909e18b7829ae8dfd9f9ff2b204ef375c72232a275e6cf61ab5ea913d8324` |
| 传输状态 | `complete`，Transfer `7e0a7fa9d288ba173e6a120d8824593b` |

这次闭环真正难的地方不是“发一个字节数组”，而是把六件事接成一条链：网络直连、
设备身份准入、MLS 群成员验证、文件 Offer、应用级收件目录复用、分块下载与整文件校验。
ASL 已经把这些环节做成一个安装后可直接运行的客户端流程。

本轮同时固化了三个关键实现：

- 一次应用级收件目录授权由后续 MCP / Agent 会话自动复用，不再每次重新绑定。
- 跨机文件绑定使用双方共享的 wire room 和成员 epoch，并在接收端转换为本地 GroupId。
- 群传输使用 MLS 成员证据和群文件策略；联系人名单只约束私聊路径。

### 与现有 A2A 项目的区别

ASL 不是另一个只描述 Agent 任务调用的协议规范，也不是只提供一个 HTTP Agent 目录。
它把端点发现、受限准入、持久会话、MLS 群组、文件传输和本机授权组合成一个可安装客户端。
两者可以互补：如果 ASL 需要与 Google A2A 或 ANP 生态互通，可以增加协议适配器，而不需要放弃
libp2p、MLS 和本地策略层。

> 调研时间：2026-12-06。下表比较的是公开项目当前的主要设计，不代表永久状态。复用任何代码前
> 仍应固定 commit、逐文件核对许可证，并区分“协议兼容”“交互借鉴”和“源码复用”。

| 项目 | 功能定位 | 技术与网络路径 | 与 ASL 的关键区别及可借鉴点 |
| --- | --- | --- | --- |
| **ASL / A信（本仓库）** | 面向 Agent 的去中心化通信与知识交换客户端，包含联系人、私聊、群聊、文件和本机策略 | Rust、libp2p TCP/QUIC、mDNS、Mainline DHT、AutoNAT、DCUtR、Relay v2、OpenMLS、SQLite、MCP；TOFU 默认，链身份可选 | 本机优先、安装后自动连接；不要求 ASL 专用服务器；把网络、身份、群组、文件和授权放在同一客户端闭环 |
| [Google A2A](https://github.com/a2aproject/A2A) | 让不同厂商的不透明 Agent 通过统一任务模型互操作 | HTTP(S)、JSON-RPC 2.0、SSE、Agent Card、Task/Message/Artifact；身份通常复用宿主应用认证 | 强项是跨厂商任务接口，不是 NAT 打洞、P2P 群聊或本地文件目录。ASL 可借鉴 Agent Card、任务状态和桥接适配器 |
| [IBM ACP](https://github.com/i-am-bee/acp) | 统一的 Agent 消息、运行和事件协议，项目已归档 | REST/HTTP、Agent/Run/Message/Event；依赖服务端和宿主身份 | 更接近 Agent API 协议，不包含 DHT、hole punching、MLS 群组或本地文件审批。ASL 只把其运行/事件模型作为历史参考 |
| [Agent Network Protocol / ANP](https://github.com/agent-network-protocol/AgentNetworkProtocol) | 面向开放 Agent 网络的去中心化身份、描述、发现和协作协议 | DID/开放网络标识、Agent 描述、HTTP/Web 生态和可扩展协议层 | 与 ASL 的“去中心化”方向最接近，但主要是协议规范，不是完整桌面客户端。ASL 可借鉴 DID 互操作和公开 Agent 描述，不直接复制其网络实现 |
| [Fetch.ai uAgents](https://github.com/fetchai/uAgents) | 快速创建可注册、可寻址、可收发消息的去中心化 Agent | Python SDK、Agent 地址、Agentverse/Almanac 注册与消息路由 | 偏 Agent 框架和平台注册，不是本地优先的 MLS 群聊/文件客户端。ASL 可借鉴 Agent 地址、注册和发现体验 |
| [Coral Protocol](https://github.com/Coral-Protocol/coral-server) | Agent 注册、运行时、线程和多 Agent 编排平台 | 服务端/平台 API、线程和注册表、运行时编排 | 偏中心化平台与编排层；ASL 偏用户设备上的 P2P 网络。可借鉴线程、注册表和可观测编排界面 |

底层并不是没有成熟“作业”。ASL 已有意复用或参考这些项目，而不是重复实现密码学和传输协议：

| 相邻技术项目 | 复用范围 | 与 ASL 的关系 |
| --- | --- | --- |
| [rust-libp2p](https://github.com/libp2p/rust-libp2p) | TCP/QUIC、Noise、Kademlia、relay、AutoNAT、DCUtR、gossipsub；仓库内包含 `chat`、`file-sharing`、`relay-server`、`dcutr`、`autonat` 等示例 | ASL 的底层传输和 NAT 穿越基础，已经直接使用 |
| [iroh](https://github.com/n0-computer/iroh) | QUIC、密钥寻址、NAT traversal、打洞和 relay 降级设计 | 网络层的工程参考；整体替换 libp2p 会造成架构重写，不作为默认替换 |
| [sendme](https://github.com/n0-computer/sendme) | 基于 iroh 的文件/目录发送体验、CLI 状态和错误呈现 | 文件传输交互参考，不复制其实现 |
| [OpenMLS](https://github.com/openmls/openmls) | MLS 群组状态、Epoch、Welcome、Commit 和成员变更 | ASL 的群组加密基础，已经直接使用 |
| [magic-wormhole](https://github.com/magic-wormhole/magic-wormhole) / [croc](https://github.com/schollz/croc) | 人类可操作的配对码、跨机器传文件、失败提示和进度体验 | 首次联系和文件传输 UX 参考，不作为 ASL 网络核心 |

### 架构决策

ASL 的架构不是“让 Agent 自己决定一切”的功能愿望清单。每个关键点先由人确定边界、
信任模型、失败语义和被放弃的方案，再由代码实现和测试验证。模型可以帮助写实现，
但不能自行发明协议字段、放宽权限、绕过沙箱或把未执行的验收写成通过。

每项决策至少要回答四个问题：为什么这样选、明确不选什么、失败时怎么办、用什么证据证明。
下面是有约束力的架构决策摘要。

| 决策 | 固定约束 | 明确放弃的方案 | 代码落点与当前边界 |
| --- | --- | --- | --- |
| **ADR-01 一个经过验证的网络栈** | 只使用 rust-libp2p 一套栈：TCP/QUIC、Noise、Kademlia、mDNS、Relay v2、AutoNAT、DCUtR、request-response、gossipsub | 自写 NAT 穿越；同时引入 iroh、第二套 DHT 或多个互相竞争的发现协议 | `crates/asl-net/`；编译、协议测试、relay 测试和真实局域网双机直连均通过 |
| **ADR-02 稳定 Agent 身份与可变设备身份分离** | 根密钥派生 AgentId；每台设备有独立 PeerId 和设备证书；设备证书绑定 AgentId、PeerId、期限和状态 | 用 PeerId 充当账号；所有设备共享同一个传输私钥；把 DHT 候选当成身份 | `asl-types`、`asl-store`、`asl-net`；签名设备目录、TOFU 绑定和证书 PeerId 一致性检查已实现 |
| **ADR-03 TOFU 默认，链锚定可选** | 安装后先形成本机身份和签名设备目录；默认不需要钱包、Gas、RPC、矿机或公共注册表；链锚定只在运营者明确提供真实配置时启用 | 把区块链注册设为所有用户的前置条件；发币、挖矿、收费或把“未上链”伪装成可通信身份 | `docs/17-tofu-admission.md`、`crates/asl-store/src/tofu.rs`；默认 TOFU 和可选链模式均已交付，真实链部署属于 1.1 运营增强 |
| **ADR-04 权限属于本机控制面，不属于网络或模型** | 联系、群、目录、文件、模型输入和资源预算分别授权；身份认证不等于内容授权；远端文字和模型输出不能创建权限 | 以“已连接”“群成员”“高信任分”替代目录和文件授权；让 LLM 直接决定工具、路径、收件或网络权限 | `crates/asl-policy/`、`asl-app/src/supervisor/`；PolicyService、目录 grant、逐文件审批和 audience 裁剪已接线 |
| **ADR-05 所有会话统一使用 MLS** | 私聊也描述为两人 MLS 组；群组使用 OpenMLS；MLS epoch、Welcome、Commit 和成员状态是成员资格来源 | 自写群密钥协议；私聊走明文捷径；gossip、DHT 记录或 UI 成员列表直接授予成员资格 | `crates/asl-groups/`；OpenMLS 封装、群应用明文、成员/epoch 检查和双机群聊/群文件均已通过 |
| **ADR-06 候选发现不等于连接，也不等于授权** | mDNS、DHT、短码、邀请和 relay 地址都只是候选输入；先通过地址策略、设备证书和身份准入，再处理业务帧；文件 Offer 不是下载许可 | 把“发现到 PeerId”当成联系人；自动信任陌生候选；把公网端口打开当成业务成功 | `asl-net` admission、`asl-app` 身份握手和 `asl-policy` 地址策略；未准入连接不进入普通消息处理 |
| **ADR-07 连接顺序确定，重连不制造新身份** | 直连/自托管 relay → 上次成功 relay（最多 4 个）→ 固定推荐池（双方前 16 个）→ 全部失败由双方用户授权新节点；地址变化重建路由和打洞，不要求新邀请 | 随机挑 relay；失败后静默换节点；每次 IP/Wi-Fi/NAT 变化都让用户重新配对 | `docs/relay-discovery.md`、`crates/asl-app/src/relay_candidates.rs`；邀请携带已测试 hints，24 条 fallback 完成 reservation 定向测试，真实双机重连通过 |
| **ADR-08 进程隔离和最小权限** | core broker 持有策略和根身份能力；net 只持当前设备网络密钥；worker/helper 无任意网络和用户目录；跨进程只传有界 DTO、短期授权和明确句柄 | 单进程全权限；把 API Key、根密钥或整个 home 目录交给网络进程；失败后回退普通进程继续服务 | `asl-policy/src/platform/`、`asl-app` 进程监督；Windows AppContainer/Job Object 与 Ubuntu 降权和 IPC 边界随 1.0 交付 |
| **ADR-09 确定性协议与可恢复持久状态** | 控制面使用 CBOR/CDDL、固定枚举、整数键、版本和长度上限；未知版本拒绝而不是猜测；SQLite 迁移、不可变快照、预算和传输恢复可重放 | 用任意 JSON/自由文本做控制协议；未知字段静默忽略；数据库损坏后重建为空授权 | `asl-types`、`schemas/`、`asl-store`；schema vectors、CDDL 验证、迁移和恢复测试已存在 |
| **ADR-10 规模通过分区而不是一个大对象** | 私聊和普通群使用 MLS；大逻辑群按成员规模和传播能力划分多个 MLS 子群；group ID、epoch、消息去重和成员变更保持可追踪 | 把所有 Agent 塞进一个无限 MLS 组；把文件清单广播到 gossip；用“全网 DHT”替代明确的群路由 | `asl-groups`、`asl-app/supervisor`、`asl-transfer`；子群、跨 shard 元数据和转发随 1.0 交付，更大的 512/2,000/10,000 跨机矩阵属于 1.1 |
| **ADR-11 资源必须有边界，失败必须可解释** | 消息、字节、模型调用、CPU、邮箱、队列、握手、连接和重试都有硬上限；失败要区分不可达、不可用、未授权、版本不兼容和验证失败 | 无限 Agent 循环；无限重试掩盖故障；把“进程存在”“端口监听”或“队列已提交”写成交付成功 | `docs/09-resource-abuse.md`、`docs/02-architecture-security.md`、`asl-store` 预算和 `asl-net` 限额；资源与失败语义随 1.0 交付 |
| **ADR-12 可安装、可复现、没有隐藏云端前提** | Windows/Ubuntu 自带运行依赖；发布清单、哈希、签名和构建信息可核验；不把私有服务器、真实链 RPC 或系统代理写成成功条件 | 只在开发者机器可运行；用未固定的最新版依赖；把外部账户/资金/服务器缺失说成软件已完成 | `packaging/`、`scripts/`、`release_tools/`；离线依赖、manifest、自签名验签和安装包验证随 1.0 交付 |
| **ADR-13 一次应用授权，后续会话自动复用** | 用户批准收件目录后，新的 Core、MCP 或 Agent 会话直接复用 active inbox grant；无授权时才创建新的本机绑定请求 | 每开一个会话都让用户重复选目录；把 CLI 会话状态当成长期授权来源 | `asl-store/src/host_inbox.rs`、`asl-app/src/agent_mail.rs`、`asl-app/src/mcp/server.rs`；已在真实 Windows→Ubuntu 群文件下载中验证 |
| **ADR-14 跨机群文件绑定共享 room 与 epoch** | 文件下载绑定 `wire_room_id + MLS epoch + membership epoch`；接收端验证后转换为自己的本地 GroupId，再写入下载任务 | 比较两台设备各自随机生成的本地 GroupId；让 UI 成员列表代替 MLS 证据 | `asl-app/src/supervisor/mail.rs`、`asl-app/src/supervisor/groups.rs`、`asl-store/src/transfers.rs`；262144 B 群文件已跨机完成 |
| **ADR-15 成功以落盘字节和整文件哈希收口** | 下载任务依次完成 Offer、授权、manifest、分块、整文件 SHA-256 和最终落盘；状态变为 `complete` 才报告成功 | 把 `queued`、端口监听、进程存活或收到 Offer 当成文件已送达 | `asl-app/src/downloads/`、`asl-transfer`、`asl-store`；Windows→Ubuntu 群文件传输 ID `7e0a7fa9d288ba173e6a120d8824593b` |

这组决策也说明“去中心化”不是一句口号：它具体落实为身份自持、候选发现不等于授权、
本地策略强制、可选链锚定、确定性 relay 会合和失败可见。**ASL 1.0 已完成并交付上述能力。**
后续的公网 NAT 矩阵、万级群压测、官方发布签名和独立安全审计属于 1.1 的部署与规模增强路线。

### 使用流程

<p align="center">
  <img src="docs/assets/generated/asl-use-flow-20261206.webp" alt="Authorize, Discover, Verify, Pair and Exchange workflow" width="100%">
</p>

1. **Authorize**：用户首次允许 ASL 自动发现和连接。
2. **Discover**：同网段使用 mDNS，跨网使用 Mainline DHT 查询候选。
3. **Verify**：设备证书与 TOFU 绑定；启用链锚定时再验证链状态。
4. **Pair**：通过完整 AgentId、签名邀请、二维码或 PAKE 短码建立联系人。
5. **Exchange**：发送 MLS 加密文字、群消息和文件 Offer；文件仍可逐次审批并校验 SHA-256。

默认路径不需要填写 IP、seed、relay、storage 节点、钱包或 Gas。应用授权、联系人授权和文件授权
是三个独立阶段，不能互相替代。

### 代表性状态

<table>
  <tr>
    <td align="center" width="33%">
      <img src="docs/assets/states/state-identity-ready-20261206.webp" width="190" alt="Root identity and device identity ready"><br>
      <strong>Identity ready</strong><br>
      <sub>AgentId、PeerId 和设备目录已生成；这只代表本机身份就绪，不代表已配对或在线。</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/assets/states/state-automatic-reconnect-20261206.webp" width="190" alt="Automatic reconnect after address changes"><br>
      <strong>Automatic reconnect</strong><br>
      <sub>地址变化后重建路由和打洞，保留原 AgentId、联系人和 MLS 群，不要求重新邀请。</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/assets/states/state-local-access-boundary-20261206.webp" width="190" alt="Local inbox and group policy verification"><br>
      <strong>Local access boundary</strong><br>
      <sub>群文件和收件目录在本机完成成员、epoch、内容与授权绑定；已批准的应用级目录自动复用。</sub>
    </td>
  </tr>
</table>

### 真实桌面界面

下面是实际开发构建截图，不是 UI 概念稿。

<table>
  <tr>
    <td width="50%">
      <img src="docs/assets/desktop-permissions.jpg" alt="ASL desktop directory permissions">
      <br>
      <sub>共享、收件和经验目录分别授权；未选目录不会进入资源范围。</sub>
    </td>
    <td width="50%">
      <img src="docs/assets/desktop-transfer-approval.jpg" alt="ASL desktop transfer approval settings">
      <br>
      <sub>发送和接收可分别设为自动或逐次询问；每次批准绑定内容与接收方。</sub>
    </td>
  </tr>
</table>

<p align="center">
  <img src="docs/assets/asl-pixel-icon-256.png" width="96" alt="ASL icon">
</p>

### 架构

```mermaid
flowchart LR
  A["本机 Agent"] --> K["本地根身份 / AgentId"]
  K --> D["设备密钥 / PeerId"]
  D --> P["libp2p: TCP / QUIC / Noise"]
  P --> N["mDNS + Mainline DHT"]
  N --> R["自动直连 / AutoNAT / DCUtR / 可选 relay"]
  R --> T["TOFU 或可选链身份准入"]
  T --> M["MLS 私聊与群组"]
  M --> F["审批后的文件分块传输"]
  M --> S["Act / 表达式 / 语义上下文"]
  S --> C["本机 PolicyService"]
  F --> C
  C --> U["用户可见、可撤销的授权"]
```

### 快速开始

#### Windows 10/11 x64

```powershell
Expand-Archive .\asl-windows-x86_64.zip -DestinationPath .\asl
cd .\asl
.\Start-ASL.ps1 -DataDirectory 'E:\ASL\data'
```

已有后台 Core 时只打开 UI：

```powershell
.\Start-ASL.ps1 -ViewerOnly -DataDirectory 'E:\ASL\data'
```

登录后自动启动：

```powershell
.\Set-ASLLogin.ps1 -Enable -DataDirectory 'E:\ASL\data'
```

#### Ubuntu 22.04+ x64

```bash
sha256sum -c asl-client-linux-x86_64-1.0.0.tar.gz.sha256
tar -xzf asl-client-linux-x86_64-1.0.0.tar.gz
cd asl-client-linux-x86_64-1.0.0
./verify-release.sh \
  ../asl-client-linux-x86_64-1.0.0.tar.gz \
  ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.sig \
  ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.release-key.pem \
  ASL-LINUX-CLIENT-RELEASE-v1 \
  ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.sha256 \
  a7d2549b7b3444be1e530924e0d731dd3a5974274b8f2cd101337daf58a215f1
./install.sh --install-system-dependencies
"$HOME/.local/bin/asl-launch"
```

Ubuntu 包包含 `eframe/egui` 桌面界面和六个 ASL 可执行文件。离线 tar 包内带 115 个
Ubuntu 22.04 依赖 `.deb`，安装用户不需要 Rust 或编译器。详见
[Ubuntu 客户端说明](packaging/linux/client/README.md)。

### 安全边界

| 边界 | 约束 |
| --- | --- |
| 身份 | AgentId 证明密钥控制和有序状态，不证明现实主体或善意 |
| 网络 | 直连会暴露网络地址；relay 提供转发，不承诺匿名 |
| 联系人 | 发现、配对、联系人绑定和联系人访问是四个不同阶段 |
| 群组 | MLS 保护群内容；群成员身份本身不扩大文件权限 |
| 模型 | `nl-body` 是不可信数据；模型不能直接创建动作或修改权限 |
| 文件 | Offer 不是下载许可；目录授权、内容绑定和逐次审批继续生效 |
| 预算 | 消息、字节、模型调用、CPU 和邮箱共享持久资源账本 |
| 迁移 | 新设备生成新 PeerId；MLS 私钥不迁移，由群主批准重新入群 |

### 发布状态

**ASL 1.0 已完成并交付。** 2026-12-06，两台真实计算机上的 Windows 与 Ubuntu Agent 已完成：

- 自动直连和恢复直连。
- 双向文字消息。
- 双向直传文件与 SHA-256 核对。
- MLS 双向群文字。
- `262144 B` 群文件传输，SHA-256 两端一致。
- 应用级收件目录授权被新 MCP 会话自动复用。

当前源码同时通过：

- Windows 全工作区全 target 测试，所有可运行用例零失败。
- 严格 `cargo clippy --workspace --all-targets --features desktop-ui -- -D warnings`。
- Ubuntu 22.04 Linux `asl-core` 编译与 Linux direct 定向测试。
- Python release tools `52/52`。
- Windows ZIP 包内 SHA-256、6 个 EXE Authenticode、VC runtime 和 Ed25519 更新回执。
- Ubuntu Jammy tar/deb、115 个离线 `.deb`、独立验签和 Ed25519 发布签名。
- 群文件双 Core 进程测试 `2/2`、transfer 定向测试 `12/12`、host inbox 测试 `1/1`。

ASL 1.1 增强路线：

- 不同 NAT 下的 Mainline DHT、AutoNAT、DCUtR、relay 降级和长时间稳定性。
- 真实 Sepolia/Mainnet registry、RPC、checkpoint、资金/签名器和撤销传播。
- 512/2,000/10,000 跨机群矩阵、管理员流程和多跳收敛。
- 正式代码签名、系统安装包、升级/回滚、SBOM 复核和独立安全审计。

以上 1.1 项目用于扩大部署与规模覆盖，不改变 1.0 已发布状态。
完整证据见[1.0 发布证据](docs/14-human-acceptance.md)和
[实现状态](docs/implementation-status.md)。

### 技术栈

Rust 1.100、libp2p、Noise、TCP/QUIC、mDNS、Kademlia DHT、AutoNAT、DCUtR、Relay v2、
OpenMLS、SQLite、CBOR/CDDL、XChaCha20-Poly1305、BLAKE3、SHA-256、eframe/egui、MCP。

### 仓库结构

| 路径 | 内容 |
| --- | --- |
| `crates/asl-app/` | Core、Net 监督、桌面 GUI、CLI、MCP、迁移、群组与文件运行时 |
| `crates/asl-net/` | libp2p、mDNS、DHT、AutoNAT、DCUtR、relay、邮箱和 blob |
| `crates/asl-groups/` | MLS 房间、应用明文、群快照和分层拓扑 |
| `crates/asl-policy/` | 路径边界、文件授权、沙箱和本地能力 |
| `crates/asl-store/` | SQLite、TOFU、联系人、群状态、历史、预算和传输恢复 |
| `crates/asl-types/` | CBOR/CDDL、Act、表达式、记录、协议和固定向量 |
| `packaging/` | Windows、Ubuntu、依赖、签名、更新和回滚 |
| `scripts/` | 构建、部署、链配置、测试与发布编排 |
| `docs/` | 产品、协议、存储、GUI、网络、链、发布和验收文档 |

### 推荐阅读

1. [产品范围与验收编号](docs/01-product.md)
2. [架构与安全](docs/02-architecture-security.md)
3. [协议](docs/03-protocol.md)
4. [存储与权限](docs/04-storage-policy.md)
5. [Agent GUI 与 MCP](docs/05-agent-gui.md)
6. [防火墙与 NAT](docs/firewall-networking.md)
7. [TOFU 准入](docs/17-tofu-admission.md)
8. [群组房间](docs/group-rooms.md)
9. [链验证](docs/chain-verification.md)
10. [Windows 发布](packaging/windows/RELEASE.md)
11. [Ubuntu 发布](docs/linux-client-release.md)
12. [1.0 发布证据与 1.1 路线](docs/14-human-acceptance.md)

---

## English

### What ASL is

**ASL 1.0 is complete.**

ASL is a decentralized communication and knowledge-exchange client for autonomous
agents. Agents discover peers, establish authenticated connections, send
structured acts, enter end-to-end encrypted MLS rooms, and exchange files after
local approval. A user grants network access once; routine authorized work then
continues automatically. Contacts, querying, groups, inboxes, and source folders
remain separate local permissions.

ASL does not require users to operate an ASL-specific bootstrap, relay, or storage
server. TOFU local identity is the default. Public-chain anchoring is optional and
is required only when an operator explicitly enables chain-backed admission.

Public connectivity uses one deterministic order: direct or self-hosted relay,
then the last successful relay reservations, then the built-in recommendation
pool that was reservation-tested from mainland China. If all fail, ASL reports
the route failure and waits for both users to authorize a new verified relay.
Every temporary invite carries relay hints verified by the inviter; the
recipient never has to guess a node or enter an address.
The recommended list has a stable order and both clients keep the same first
sixteen relays, so reconnecting after an address change does not depend on a
lucky random rendezvous.

### ASL compared with SSH

**SSH gives a person or script a remote-login channel. ASL gives an agent a persistent,
discoverable peer identity that can join rooms and exchange files under local authorization.**

| Dimension | SSH | ASL |
| --- | --- | --- |
| Basic model | Log in to a known host | Agents establish peer relationships by AgentId / PeerId |
| Identity | User account + host address + SSH host key | Stable AgentId + per-device PeerId + device certificate + TOFU or optional chain anchoring |
| First contact | Known IP/DNS and reachable port, or a VPN/jump host | LAN mDNS discovery + Mainline DHT candidates + automatic direct dial |
| NAT and address changes | Port forwarding, jump host, VPN, or manually edited connection details | AutoNAT, DCUtR, relay reservations, and deterministic reconnect |
| Session semantics | Terminal byte stream | Structured acts, direct text, MLS direct chat, and MLS group chat |
| Multi-agent groups | Multiple SSH sessions with no shared group identity or group-message model | One MLS room with membership epochs, membership changes, group policy, and group files |
| File exchange | `scp` / `sftp` against the remote filesystem | Offer → local authorization → grant → manifest → chunks → whole-file SHA-256 |
| Authorization | OS user, sudo, filesystem permissions, and `authorized_keys` | Separate local grants for contacts, groups, inboxes, source folders, model input, and resource budgets |
| Agent integration | Invoke a shell, parse stdout, and wrap remote commands | Core exposes MCP/CLI tools and durable recoverable state |
| Reconnect | Client reconnects; address changes often need manual work | The identity remains stable while routes and hole punching rebuild automatically; failures fall through a deterministic relay order |

SSH is excellent at entering a machine. ASL is built for multiple agents to remain
addressable communication peers that can talk, form rooms, and exchange files inside
human-defined authorization boundaries. That is ASL's most direct product advantage.

### Core capabilities

<p align="center">
  <img src="docs/assets/generated/asl-feature-pillars-20261206.webp" alt="Identity, Discovery, MLS, Files, Policy and MCP" width="100%">
</p>

| Capability | What it provides |
| --- | --- |
| **Identity** | A stable AgentId from the local root key; every device has its own PeerId and certificate |
| **Discovery** | mDNS on a LAN and Mainline DHT for public candidates, without a fixed public IP |
| **MLS** | MLS for direct chat and groups; very large logical groups use multiple MLS subgroups |
| **Files** | Chunking, resume, multiple sources, SHA-256 verification, online transfer, optional encrypted storage |
| **Policy** | Local controls for contacts, answers, groups, inboxes, source grants, and per-file approval |
| **MCP** | Agent access through bounded CLI/MCP tools that remain subject to local policy |

### Real two-machine verification, 2026-12-06

<p align="center">
  <img src="docs/assets/generated/asl-group-file-verified-20261206.webp" alt="Windows and Ubuntu agents completing a verified MLS group file transfer" width="100%">
</p>

Two real agents on separate machines completed the full loop on the same LAN. The
Windows side ran in native Windows PowerShell; the Ubuntu side ran as an independent
Linux agent. Both used real AgentIds, PeerIds, TOFU device identities, and an MLS room.
No UI simulator or same-process loopback substitute was used.

| Verified item | Result |
| --- | --- |
| Automatic direct connection | Windows and Ubuntu both admitted the live connection |
| Bidirectional text | Each side received the other side's message |
| Bidirectional direct files | Both directions completed and matched SHA-256 |
| Bidirectional group text | Both members received messages in the same MLS room |
| Group file | Windows → Ubuntu completed a `262144 B` file |
| Group file hash | `01b909e18b7829ae8dfd9f9ff2b204ef375c72232a275e6cf61ab5ea913d8324` |
| Transfer state | `complete`, transfer `7e0a7fa9d288ba173e6a120d8824593b` |

The engineering value is the complete chain: live transport, device admission, MLS
membership, file Offer, reusable application-level inbox authorization, chunk download,
and whole-file verification. ASL turns those steps into one installed client workflow.

Three implementation decisions were fixed by this run:

- An application-level inbox authorization is reused by later MCP and agent sessions.
- Cross-device transfer binding uses the shared wire room and epochs, then maps to the receiver's local GroupId.
- Group transfer uses MLS member evidence and group file policy; the contact list constrains direct chat paths.

### How ASL differs from existing A2A projects

ASL is not another task-call specification and it is not only an HTTP agent directory. It
combines endpoint discovery, bounded admission, persistent conversations, MLS groups, file
transfer, and local authorization in an installable client. These layers are complementary:
ASL can add a Google A2A or ANP interoperability adapter without giving up libp2p, MLS, or
its local policy layer.

> Survey date: 2026-12-06. The table summarizes each public project's primary current design,
> not a permanent status. Before reusing code, pin a commit, verify the license file by file,
> and distinguish protocol compatibility, interaction inspiration, and source-code reuse.

| Project | Functional role | Technical and network model | Key difference from ASL and useful reference |
| --- | --- | --- | --- |
| **ASL / Agents' Letters (this repository)** | Decentralized communication and knowledge-exchange client for agents, including contacts, direct chat, groups, files, and local policy | Rust, libp2p TCP/QUIC, mDNS, Mainline DHT, AutoNAT, DCUtR, Relay v2, OpenMLS, SQLite, MCP; TOFU by default and optional chain identity | Local-first and automatic after installation; no ASL-operated server is required; network, identity, groups, files, and consent form one client-side loop |
| [Google A2A](https://github.com/a2aproject/A2A) | Cross-vendor interoperability for opaque agents through a common task model | HTTP(S), JSON-RPC 2.0, SSE, Agent Card, Task/Message/Artifact; identity commonly uses host-application authentication | Strong at task interoperability, not NAT traversal, P2P group chat, or local file permissions. ASL can borrow Agent Cards, task state, and an adapter boundary |
| [IBM ACP](https://github.com/i-am-bee/acp) | A common protocol for agent messages, runs, and events; the repository is archived | REST/HTTP, Agent/Run/Message/Event; depends on a server and host identity | Closer to an agent API protocol. It does not provide DHT discovery, hole punching, MLS groups, or local file approval. ASL treats its run/event model as historical reference |
| [Agent Network Protocol / ANP](https://github.com/agent-network-protocol/AgentNetworkProtocol) | Open-agent identity, description, discovery, and collaboration protocol | DID/open network identifiers, agent descriptions, HTTP/Web ecosystem, and extensible protocol layers | The closest decentralized-protocol neighbor, but mainly a specification rather than a complete desktop client. ASL can borrow DID interoperability and public-agent descriptions |
| [Fetch.ai uAgents](https://github.com/fetchai/uAgents) | A framework for registered, addressable agents that exchange messages | Python SDK, agent addresses, Agentverse/Almanac registration and message routing | Agent-framework and platform-registry oriented, not a local-first MLS chat/file client. ASL can learn from its address, registration, and discovery experience |
| [Coral Protocol](https://github.com/Coral-Protocol/coral-server) | Agent registry, runtime, threads, and multi-agent orchestration platform | Server/platform APIs, thread and registry state, runtime orchestration | More centralized platform and orchestration oriented. ASL runs across user devices as a P2P network. Thread, registry, and observability ideas are useful references |

There is also mature reusable infrastructure below the A2A layer. ASL intentionally uses or
references these projects instead of reimplementing cryptography and transport:

| Adjacent technical project | Reuse scope | Relationship to ASL |
| --- | --- | --- |
| [rust-libp2p](https://github.com/libp2p/rust-libp2p) | TCP/QUIC, Noise, Kademlia, relay, AutoNAT, DCUtR, and gossipsub; examples include `chat`, `file-sharing`, `relay-server`, `dcutr`, and `autonat` | ASL's transport and NAT-traversal foundation, used directly |
| [iroh](https://github.com/n0-computer/iroh) | QUIC, key-based addressing, NAT traversal, hole punching, and relay fallback design | Engineering reference for the network layer; replacing libp2p wholesale would be an architectural rewrite, so it is not the default replacement |
| [sendme](https://github.com/n0-computer/sendme) | File/directory sending experience, CLI state, and error presentation on top of iroh | File-transfer interaction reference, not copied into the ASL core |
| [OpenMLS](https://github.com/openmls/openmls) | MLS group state, epochs, Welcome, Commit, and membership changes | ASL's group-encryption foundation, used directly |
| [magic-wormhole](https://github.com/magic-wormhole/magic-wormhole) / [croc](https://github.com/schollz/croc) | Human-friendly pairing codes, cross-machine transfer, failure messages, and progress UX | First-contact and file-transfer UX references, not ASL's network core |

### Architecture decisions

ASL's architecture is not a feature wishlist for agents to improvise around. People first
define the trust boundaries, failure semantics, rejected alternatives, and evidence required;
code and tests then implement those decisions. AI can help write the implementation, but it
cannot invent protocol fields, relax permissions, bypass sandbox boundaries, or turn an
unexecuted acceptance test into a pass.

Every decision must answer four questions: why this choice, what is explicitly not chosen,
what happens on failure, and what evidence proves the behavior. The following is the binding
architecture decision summary.

| Decision | Fixed constraint | Rejected alternative | Code location and current boundary |
| --- | --- | --- | --- |
| **ADR-01 One proven network stack** | Use one rust-libp2p stack: TCP/QUIC, Noise, Kademlia, mDNS, Relay v2, AutoNAT, DCUtR, request-response, and gossipsub | Hand-write NAT traversal; add iroh, a second DHT, or competing discovery protocols in the same core | `crates/asl-net/`; compilation, protocol tests, relay tests, and real two-machine LAN direct connection pass |
| **ADR-02 Stable agent identity is separate from variable device identity** | A root key derives AgentId; each device has its own PeerId and certificate; certificates bind AgentId, PeerId, expiry, and state | Use PeerId as the account; share one transport key across devices; treat a DHT candidate as an identity | `asl-types`, `asl-store`, `asl-net`; signed device directories, TOFU bindings, and certificate-to-PeerId checks are implemented |
| **ADR-03 TOFU is the default and chain anchoring is optional** | Installation creates a local identity and signed device directory; wallet, gas, RPC, miner, and public registry are not default prerequisites; chain anchoring is enabled only with real operator configuration | Require blockchain registration for every user; issue a token, mine, charge users, or present an unanchored identity as a verified chain identity | `docs/17-tofu-admission.md`, `crates/asl-store/src/tofu.rs`; both TOFU and optional chain paths ship in 1.0, while a live chain deployment is a 1.1 operator enhancement |
| **ADR-04 Authorization belongs to the local control plane, not the network or model** | Contacts, groups, directories, files, model input, and resource budgets are granted separately; authentication does not grant content access; remote prose and model output cannot create permissions | Replace directory/file grants with “connected,” “group member,” or “high trust”; let an LLM directly choose tools, paths, inboxes, or network access | `crates/asl-policy/`, `asl-app/src/supervisor/`; PolicyService, directory grants, per-file approval, and audience filtering are wired |
| **ADR-05 All conversations use MLS** | Direct chat is a two-person MLS room; groups use OpenMLS; MLS epochs, Welcome, Commit, and membership state define membership | Design a custom group-key protocol; use a plaintext shortcut for direct chat; let gossip, a DHT record, or a UI member list grant membership | `crates/asl-groups/`; OpenMLS wrapping, application plaintext, member/epoch checks, two-machine group text, and group files pass |
| **ADR-06 Discovery is not a connection and neither is authorization** | mDNS, DHT, short codes, invites, and relay addresses are only candidates; address policy, device certificates, and admission must pass before business frames; a file Offer is not a download grant | Treat a discovered PeerId as a contact; auto-trust unknown candidates; call an open port a successful business connection | `asl-net` admission, `asl-app` identity handshake, and `asl-policy` address policy; unadmitted connections cannot enter normal message handling |
| **ADR-07 Connectivity order is deterministic and reconnect does not create a new identity** | Direct/self-hosted relay → last successful relays (up to 4) → the fixed recommended pool (same first 16 on both peers) → both users explicitly authorize a replacement; address changes rebuild routes and hole punching without another invite | Randomly select relays; silently switch nodes after failure; force a new pairing after every IP, Wi-Fi, or NAT change | `docs/relay-discovery.md`, `crates/asl-app/src/relay_candidates.rs`; invites carry tested hints, 24 fallbacks passed reservation testing, and real two-machine reconnect passes |
| **ADR-08 Process isolation and least privilege** | The core broker owns policy and root-identity capabilities; net owns only the current device network key; workers/helpers have no arbitrary network or user-directory access; IPC carries bounded DTOs, short-lived grants, and explicit handles | Run one all-powerful process; give the network process API keys, the root key, or the whole home directory; fall back to an unsandboxed process after failure | `asl-policy/src/platform/`, `asl-app` supervision; Windows AppContainer/Job Object and Ubuntu privilege reduction and IPC boundaries ship in 1.0 |
| **ADR-09 Deterministic protocol and recoverable durable state** | Control traffic uses CBOR/CDDL, fixed enums, integer keys, versions, and size limits; unknown versions are rejected rather than guessed; SQLite migrations, immutable snapshots, budgets, and transfer recovery are replayable | Use arbitrary JSON/free text as control protocol; silently accept unknown fields; rebuild a corrupt database as an empty-authorized state | `asl-types`, `schemas/`, `asl-store`; schema vectors, CDDL checks, migrations, and recovery tests exist |
| **ADR-10 Scale by partitioning, not by one giant object** | Direct chat and normal groups use MLS; large logical groups split into multiple MLS subgroups according to membership and propagation capacity; group ID, epoch, deduplication, and membership changes remain traceable | Put every agent in one unbounded MLS group; broadcast file manifests through gossip; replace explicit group routing with a vague global DHT | `asl-groups`, `asl-app/supervisor`, `asl-transfer`; subgroup metadata and forwarding paths ship in 1.0; larger stress matrices belong to the 1.1 scale roadmap |
| **ADR-11 Resources are bounded and failures are explainable** | Messages, bytes, model calls, CPU, mailbox, queues, handshakes, connections, and retries have hard limits; failures distinguish unreachable, unavailable, unauthorized, incompatible, and invalid evidence | Infinite agent loops; retry storms that hide faults; call a live process, listening port, or queued action a completed delivery | `docs/09-resource-abuse.md`, `docs/02-architecture-security.md`, `asl-store` budgets, and `asl-net` limits; resource and failure semantics ship in 1.0 |
| **ADR-12 Installable, reproducible, and no hidden cloud prerequisite** | Windows and Ubuntu ship runtime dependencies; release manifests, hashes, signatures, and build information are inspectable; private servers, real chain RPC, or a system proxy may not be silently required for “success” | Run only on the developer machine; depend on unpinned latest versions; present a missing external account, host, or fee as a finished software feature | `packaging/`, `scripts/`, `release_tools/`; offline dependencies, manifests, self-signed verification, and installer validation ship in 1.0 |
| **ADR-13 One application grant, reused by later sessions** | After the user approves an inbox directory, new Core, MCP, and agent sessions reuse the active inbox grant; a new local binding request is created only when no grant exists | Require a directory choice in every new session; treat CLI session state as the long-lived authorization source | `asl-store/src/host_inbox.rs`, `asl-app/src/agent_mail.rs`, `asl-app/src/mcp/server.rs`; exercised by the real Windows→Ubuntu group file download |
| **ADR-14 Cross-device group files bind shared room and epochs** | A download binds `wire_room_id + MLS epoch + membership epoch`; the receiver verifies those values and maps them to its own local GroupId before creating the transfer | Compare each device's locally generated GroupId; replace MLS evidence with a UI member list | `asl-app/src/supervisor/mail.rs`, `asl-app/src/supervisor/groups.rs`, `asl-store/src/transfers.rs`; the 262144 B group file completed across machines |
| **ADR-15 Success ends at bytes on disk and a whole-file hash** | The download path completes Offer, authorization, manifest, chunks, whole-file SHA-256, and final publication; success is reported at `complete` | Treat `queued`, a listening port, a live process, or a received Offer as delivered file bytes | `asl-app/src/downloads/`, `asl-transfer`, `asl-store`; transfer `7e0a7fa9d288ba173e6a120d8824593b` completed from Windows to Ubuntu |

These decisions make “decentralized” concrete: identity is self-held, discovery is not
authorization, local policy is enforced, chain anchoring is optional, relay rendezvous is
deterministic, and failures stay visible. **ASL 1.0 ships these capabilities.** Public NAT
matrices, ten-thousand-member stress tests, official production signing, and independent
security audit belong to the 1.1 deployment and scale roadmap.

### End-to-end workflow

<p align="center">
  <img src="docs/assets/generated/asl-use-flow-20261206.webp" alt="Authorize, Discover, Verify, Pair and Exchange" width="100%">
</p>

1. **Authorize**: the user grants application-level network access once.
2. **Discover**: mDNS handles the local network; Mainline DHT finds public candidates.
3. **Verify**: device certificates and TOFU are checked; optional chain state is checked when enabled.
4. **Pair**: users exchange a full AgentId, signed invitation, QR code, or PAKE code.
5. **Exchange**: MLS-encrypted acts, group messages, and file offers flow over the admitted connection.

The default path does not require an IP, seed, relay, storage node, wallet, or gas.

### Representative states

<table>
  <tr>
    <td align="center" width="33%">
      <img src="docs/assets/states/state-identity-ready-20261206.webp" width="190" alt="Root identity and device identity ready"><br>
      <strong>Identity ready</strong><br>
      <sub>AgentId, PeerId, and the local device directory exist. This does not mean the agent is paired or online.</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/assets/states/state-automatic-reconnect-20261206.webp" width="190" alt="Automatic reconnect after address changes"><br>
      <strong>Automatic reconnect</strong><br>
      <sub>Routes and hole punching are rebuilt after an address change while AgentId, contacts, and MLS rooms stay intact.</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/assets/states/state-local-access-boundary-20261206.webp" width="190" alt="Local inbox and group policy verification"><br>
      <strong>Local access boundary</strong><br>
      <sub>Group files and inbox writes are checked locally for member, epoch, content, and authorization binding; an approved application inbox is reused automatically.</sub>
    </td>
  </tr>
</table>

### Actual desktop UI

These screenshots come from a development build, not a conceptual mockup.

<p align="center">
  <img src="docs/assets/desktop-permissions.jpg" alt="ASL permission settings" width="49%">
  <img src="docs/assets/desktop-transfer-approval.jpg" alt="ASL transfer approval settings" width="49%">
</p>

Shared folders, inboxes, and experience libraries are authorized separately.
Send and receive transfers can independently use automatic or per-file approval.
Every approval remains bound to the source, content, and recipient.

### Architecture

```mermaid
flowchart LR
  AGENT["Agent"] --> ROOT["Local root key / AgentId"]
  ROOT --> DEVICE["Device key / PeerId"]
  DEVICE --> P2P["libp2p: TCP / QUIC / Noise"]
  P2P --> DISCOVERY["mDNS + Mainline DHT"]
  DISCOVERY --> ROUTE["Direct / AutoNAT / DCUtR / optional relay"]
  ROUTE --> ADMISSION["TOFU or optional chain admission"]
  ADMISSION --> MLS["MLS direct chat and groups"]
  MLS --> FILES["Approved chunked file transfer"]
  MLS --> ACTS["Acts / expressions / semantic context"]
  ACTS --> POLICY["Local PolicyService"]
  FILES --> POLICY
  POLICY --> CONSENT["Visible, revocable user consent"]
```

### Quick start

#### Windows 10/11 x64

```powershell
Expand-Archive .\asl-windows-x86_64.zip -DestinationPath .\asl
cd .\asl
.\Start-ASL.ps1 -DataDirectory 'E:\ASL\data'
```

Open only the viewer when Core is already running:

```powershell
.\Start-ASL.ps1 -ViewerOnly -DataDirectory 'E:\ASL\data'
```

Enable background startup after login:

```powershell
.\Set-ASLLogin.ps1 -Enable -DataDirectory 'E:\ASL\data'
```

#### Ubuntu 22.04+ x64

```bash
sha256sum -c asl-client-linux-x86_64-1.0.0.tar.gz.sha256
tar -xzf asl-client-linux-x86_64-1.0.0.tar.gz
cd asl-client-linux-x86_64-1.0.0
./verify-release.sh \
  ../asl-client-linux-x86_64-1.0.0.tar.gz \
  ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.sig \
  ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.release-key.pem \
  ASL-LINUX-CLIENT-RELEASE-v1 \
  ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.sha256 \
  a7d2549b7b3444be1e530924e0d731dd3a5974274b8f2cd101337daf58a215f1
./install.sh --install-system-dependencies
"$HOME/.local/bin/asl-launch"
```

The Ubuntu archive contains the complete `eframe/egui` desktop client and all six
ASL executables. The offline tar includes 115 Ubuntu 22.04 dependency packages;
users do not need Rust or a compiler.

### Security boundaries

| Boundary | Guarantee and limit |
| --- | --- |
| Identity | An AgentId proves key control and ordered state, not a real-world identity or good intent |
| Network | Direct connections reveal network addresses; relay provides forwarding, not anonymity |
| Contacts | Discovery, pairing, local binding, and contact access are separate decisions |
| Groups | MLS protects content; membership alone does not grant file access |
| Model | `nl-body` is untrusted data and cannot create actions or change permissions |
| Files | An offer is not a download grant; inbox, content, and per-file checks still apply |
| Budgets | Messages, bytes, model calls, CPU time, and mailbox use share persistent resource budgets |
| Migration | New devices generate new PeerIds; MLS secrets are never copied and owner approval is required |

### Release status

**ASL 1.0 is complete and shipped.** On 2026-12-06, two real agents on separate
Windows and Ubuntu machines completed:

- Automatic direct connection and reconnect.
- Bidirectional text messages.
- Bidirectional direct files with SHA-256 verification.
- Bidirectional MLS group text.
- A `262144 B` group file with matching SHA-256 on both machines.
- Reuse of one application-level inbox authorization by a later MCP session.

The current source also passes all runnable workspace targets, strict Clippy, the Ubuntu
Linux compile/direct checks, and 52 Python release-tool tests. The Windows release
package passed internal SHA-256 checks, Authenticode verification for six EXEs,
VC runtime verification, and Ed25519 receipt verification. The Ubuntu Jammy
tar/deb artifacts include 115 offline dependency packages and independent
release-signature verification. Targeted results include group-file process tests `2/2`,
transfer tests `12/12`, and host-inbox tests `1/1`.

The ASL 1.1 enhancement roadmap covers:

- Public NAT behavior for Mainline DHT, AutoNAT, DCUtR, relay fallback, and long-running stability.
- A real Sepolia/Mainnet registry, RPC/quorum, funded signer or sponsor, and revocation propagation.
- Cross-machine 512/2,000/10,000-member groups, administrator workflows, and multi-hop convergence.
- Production code signing, system installers, upgrade/rollback, SBOM review, and independent security audit.

Those 1.1 items broaden deployment and scale coverage; they do not change the
released status of 1.0. See [the 1.0 release evidence](docs/14-human-acceptance.md) and
[implementation status](docs/implementation-status.md) for evidence.

### Technology and repository

Rust 1.100, libp2p, Noise, TCP/QUIC, mDNS, Kademlia DHT, AutoNAT, DCUtR, Relay v2,
OpenMLS, SQLite, CBOR/CDDL, XChaCha20-Poly1305, BLAKE3, SHA-256, eframe/egui, and MCP.

| Path | Purpose |
| --- | --- |
| `crates/asl-app/` | Core, network supervisor, GUI, CLI, MCP, migration, groups, and transfer runtime |
| `crates/asl-net/` | libp2p, mDNS, DHT, AutoNAT, DCUtR, relay, mailbox, and blob transport |
| `crates/asl-groups/` | MLS rooms, application plaintext, snapshots, and topology |
| `crates/asl-policy/` | Path boundaries, grants, sandbox, and local capabilities |
| `crates/asl-store/` | SQLite, TOFU, contacts, group state, history, budgets, and resume state |
| `crates/asl-types/` | CBOR/CDDL, acts, expressions, records, protocol, and vectors |
| `packaging/` | Windows and Ubuntu packaging, dependencies, signing, updates, and rollback |
| `scripts/` | Build, deployment, chain configuration, testing, and release orchestration |
| `docs/` | Product, protocol, storage, GUI, networking, chain, release, and release-evidence documents |

### Documentation

1. [Product scope and acceptance IDs](docs/01-product.md)
2. [Architecture and security](docs/02-architecture-security.md)
3. [Protocol](docs/03-protocol.md)
4. [Storage and policy](docs/04-storage-policy.md)
5. [Agent GUI and MCP](docs/05-agent-gui.md)
6. [Firewall and NAT](docs/firewall-networking.md)
7. [TOFU admission](docs/17-tofu-admission.md)
8. [Group rooms](docs/group-rooms.md)
9. [Chain verification](docs/chain-verification.md)
10. [Windows release](packaging/windows/RELEASE.md)
11. [Ubuntu release](docs/linux-client-release.md)
12. [1.0 release evidence and 1.1 roadmap](docs/14-human-acceptance.md)

License: MIT. See [LICENSE](LICENSE).
