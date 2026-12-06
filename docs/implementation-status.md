# ASL 1.0 发布状态与 1.1 路线（2026-12-06）

**ASL 1.0 已完成并交付。** 本表区分 1.0 已验证能力、历史实施记录，以及 1.1 的公网部署与规模增强项。

## 当前结论

- Windows 与 Ubuntu 两台真实计算机已完成自动发现、身份准入、自动直连与地址变化后重连、双向文字、双向直传文件、MLS 双向群文字和 `262144 B` 群文件整文件哈希对验。
- 核心通信、群组、文件与授权功能随 1.0 交付；客户端不依赖 ASL 自营 bootstrap、relay 或 storage，默认 TOFU 准入不依赖钱包、Gas、RPC 或公共注册表。
- Windows ZIP、Ubuntu tar/deb、自签名发布包、包内 SHA-256 和 Ed25519 发布验签链路随 1.0 交付。
- 上次记录的全量基线为 workspace 1,026 项测试（1,013 通过、0 失败、13 忽略），desktop-ui 库 331 项（326 通过、0 失败、5 忽略）；这些不是本轮改动后的全量结果。
- workspace 严格 Clippy、v51 幂等迁移、完整 schema vectors、CDDL 和本轮 release build 未在本轮执行。
- 历史 1.0.0 Windows 离线测试包：`E:\ASL\dist\ASL-Windows-x64-Test-2026-11-28-v1.0.0.zip`，81,987,474 字节，SHA-256 `7F1B265B7F66637CE6C5DEB92D38231917BA7C9078716F73D1C5BCFF0723659E`。该记录只用于追溯测试包，不代表当前发布资产。
- 公网 NAT 矩阵、真实 Sepolia/Mainnet 运营配置、512/2,000/10,000 跨机矩阵、正式商业签名和独立安全审计列入 [1.1 验收路线](14-human-acceptance.md)，不是 1.0 发布阻塞项。

## 1.0 关键交付内容

- 跨 shard Fetch 改为精确请求方回程：`FetchGrant/FetchPending` 不再广播，必须匹配持久 request-id、源 shard、内容 ID 和目标 PeerId；owner 离线时复用原 MLS 密文重试。
- 联系人策略在同一个 AgentId 的多设备间自动 DHT lookup/publish；签名密文记录稳定复用，同 revision 冲突按撤销优先和记录哈希确定性收敛。
- 群主转移后，同步和成员移除以当前策略 owner 的 MLS leaf 为准；具备 `manage-members` 的管理员请求由当前 owner 复核执行。
- GUI 节点页展示入口可达性、路由构成和报告新鲜度，不再把旧快照伪装成实时探测；语义历史排序返回词覆盖、词权重、稳定分页和游标。
- PAKE 第一份有效 Start 会持久占用唯一尝试名额；猜错、丢包或重启都不能重复尝试同一短码。

## 2026-11-29 网络首启切片

- 本机 peer 网络默认配置改为 Hybrid + 4001/TCP + 4002/QUIC，仍默认 `auto_connect_authorized=false`；Core 未获授权时 Net 不启动。首次摘要明确给出“保持断开”与“允许自动发现和连接”两个选择。授权不创建好友、群成员、浏览/回答或文件权限。
- 默认 Hybrid listener 仅绑定私网/链路本地接口，mDNS 只用于同一二层 LAN；跨路由与公网仍依赖签名 bootstrap、已部署 relay 和 AutoNAT/DCUtR，不要求公网入站端口、云安全组或用户填写 IP。
- Windows 一次 UAC 为指定 `asl-net.exe`/AppContainer SID 增加私网来源 TCP/QUIC/mDNS 规则；Ubuntu 仅在 UFW 已启用时添加来源限制规则，不启动未启用的防火墙。撤销授权先暂停 Net，再移除规则。
- 节点页按 PeerId 提供“断开并停止重连/允许重连”。状态本机持久化，Net 同时阻止入站、mDNS、direct 和 relay 拨号；显式恢复仅恢复本机连接，不撤销对端联系人、群成员或资源权限。
- 本机验证：Windows `asl-app` desktop-ui 库 334 通过、5 忽略；13 项网络设置、Core IPC round-trip、首启未授权门控、CLI PeerId 名单集成、4 项 egui startup 测试通过；`asl-net` 51 项通过，包含双节点主动断开与 mDNS 阻止/显式重连。Windows `asl-app`/`asl-net` 全目标严格 Clippy、Ubuntu WSL Linux desktop 全目标编译和严格 Clippy、Python seed/archive 6 项及 PowerShell firewall helper 语法通过。后续 2026-12-06 Windows/Ubuntu 真实双机闭环覆盖了 1.0 主链路；更广的 Windows 防火墙 profile、AppContainer 多播和 Ubuntu polkit/UFW 矩阵列入 1.1。
- `asl-net` 首次合跑发现 4 个本机 DHT 写入 fixture 的接收端依赖隐式 Server 模式；当前生产逻辑已改为 AutoNAT Auto 模式，私网 fixture 未经 reachability 证明应为 Client。测试夹具现在仅显式将目标节点设为 Server；没有放宽生产 Kademlia 模式。其后 `cargo test -p asl-net --lib --locked --offline -- --test-threads=1` 51 项全通过。
- libp2p Kademlia 恢复默认 Auto 模式：未确认外部可达地址时以 Client 工作。AutoNAT Public 结果经本机地址策略复核后交给 Swarm 确认为外部地址，Kad 才切 Server；状态变为 Private/Unknown 时撤销地址并回到 Client。保留地址或不符合 scope 的地址不发布。
- Windows/Linux 包可携带签名 seed、公钥 pin、首启网络设置、链身份信任配置及注册提交策略；干净树正式打包缺少任一组配置时拒绝出包，debug/test 包可省略。
- `asl setup` 和 Core 首启仅为缺少的本地配置导入包内配置；签名 seed 后续只接受签名有效且时间戳较新的包配置。用户已有网络和链配置不被覆盖，也不自动代替用户批准注册交易。
- 旧 profile 兼容：已有 `network-settings-v1.json` 但缺发行版 seed trust pin 时，Core、setup 与网络恢复只补入包内 Ed25519 公钥和 network ID，并持久化迁移；监听范围、端口、relay/bootstrap 及已有自定义 pin 均保留。14 项网络设置、10 项 setup 集成与首次授权门控用例通过，严格 Clippy、格式和差异检查通过。此迁移只让客户端能验证发行版签名 seed，不代表公网 seed/relay 已部署或公网发现已验收。
- 历史 signed-seed 发布校验曾要求多个 bootstrap/relay/storage 节点；该要求已由 Mainline 通用 DHT 发现路径取代。签名 seed 保留为组织网络可选覆盖，离线存储与 relay 均为可选能力。
- Windows 布局升至 v5，Linux client archive 升至格式 v2。旧 RC 包的严格成员校验器不接受新增资产，首次切换需重装新版并沿用原 profile；profile schema/Agent 身份格式未变。后续同格式升级继续使用现有原子更新流程。
- 之前网络首启切片的定向验证：Rust 网络设置、首启导入/刷新且保留用户链配置、Kademlia/AutoNAT 地址增删与 Server/Client 切换，以及 Python seed/archive 校验通过；Windows PowerShell 7 更新端到端用例按设计 ignored。上述检查不等同于当前 2026-11-29 局域网/授权切片的真实设备验收。本轮未构建正式包，未使用生产密钥或真实公网地址。
- 该历史切片记录的跨公网 NAT、真实链运营和公网服务部署，后续统一归入 1.1 部署与规模增强路线；1.0 的 TOFU、自动发现、局域网真实双机通信、群组和文件闭环已经完成交付。

## 2026-11-30 部署与存储闭环补充

- 公网发现代码闭环：客户端 seed 拨号登记 Kademlia 路由；仅接受支持 `/asl/kad/1.0.0` 的 Identify 对等节点，并把 peer-bound、符合当前公网策略的监听地址加入 Kademlia；`asl-infra` 同时提供 Relay v2、Kademlia Server 和 Identify。签名 seed 新增 `storage` 角色，正式 seed 至少包含两个独立 storage 节点；跨公网服务地址、节点运营和可达性仍需要实际部署。
- 链身份与客户端一键配置：新增 Mainnet/Sepolia 版本化 profile 与通用 `scripts/chain_config.py`。profile 选择 chain ID、genesis、fork schedule、RPC/Beacon 默认 quorum；生成器校验多端点、拒绝未 profile 的 active fork，并从所有 Beacon API 确认同一较旧 finalized checkpoint。`deploy-and-compose-chain-identity.ps1` 按 profile 预检 RPC，部署 registry，等待 receipt block 在各 execution RPC finalized/canonical，核对 finalized runtime code hash，生成 onboarding 与客户端配置；超时会保留交易记录供 `-ResumeFrom` 续跑。`deploy-asl-network.ps1` 将 Ubuntu `asl-infra` 安装、PeerId 收集、节点间 TCP 探测、seed 生成/签名、链身份部署，以及含相同网络资产的 Windows ZIP、Ubuntu tar.gz/.deb 构建串成单一入口；生成 `client-packages.json` 登记产物与配置 SHA-256。该入口预检本机/WSL 打包工具链并要求干净源码树，Ubuntu 可传入依赖闭包目录以随包分发。上述为代码实现，不代表真实节点、账户、资金、交易或公网通信已经发生。
- 自包含 Bootstrap：统一部署在客户端包完成 Ed25519 签名后，按平台裁出 Windows ZIP 或 Ubuntu tar.gz 及其签名材料，将签名包和固定 raw Ed25519 公钥嵌入 PyInstaller 单文件 Bootstrap。运行时先验证平台、版本、文件名、大小、SHA-256、签名域和公钥指纹，再调用现有安装器；部署输出登记两个 Bootstrap 与输入 bundle 的 SHA-256。该发布链要求仓库外的 `ClientReleaseSigningKey`；Bootstrap/客户端包的真实性仍需通过独立渠道发布并固定该公钥指纹。Windows 与 Ubuntu Bootstrap 均已用无效测试包实际构建，并按预期在安装前拒签；真实客户端 release 构建与安装尚未执行。
- 首次准入闭环：在包内已有有效链与提交配置时，首次“授权并连接”会运行可恢复身份 onboarding，完成最终性确认和目录安装后再启动 peer 网络；Core 持续运行时也会在授权恢复时重载链准入状态。无包内链配置时可以授权本机发现，但 Dashboard 不会将未准入身份显示为可通信。
- 安装后配置导入：Windows 启动器在对应 Core 未运行时先调用 `asl setup`；Ubuntu 新 profile 安装通过 `asl setup` 初始化，systemd Core launcher 在每次服务启动前重复调用 setup。包内 seed、网络身份及 onboarding 配置因此在首次连接授权前进入本机 profile；已有用户配置不被覆盖。`client-packages.json` 为带 sidecar 校验的 SHA-256 完整性清单，不是发布者身份签名。
- 设备迁移编排闭环：`asl-core --migration complete <profile> [--authorize-old-device-revoke <exact-peer-id>]` 串接旧设备精确撤销授权、新设备注册/最终性、目录发布与状态输出；群组仍由群主批准重新入群，不迁移 MLS 私钥。
- 离线文件闭环：客户端逐 manifest/data 块使用 XChaCha20-Poly1305 加密；Relay v2 storage 只保留密文并受容量/TTL 限制，Relay 空闲时仍周期回收过期块；发送端现在会向每个已配置 provider 上传完整 manifest 和全部数据块，只把完整确认的副本写入 MLS Offer，接收端按确认副本顺序回退。仍要求用户收件授权与审批。
- 定向/本地验证：`asl-app --all-targets --features desktop-ui` check 通过；desktop-ui 库 341 通过、5 按设计忽略、0 失败；离线 blob 副本与失败回退定向测试、seed runtime-parser 拒绝测试、UI onboarding 决策测试通过；Python 主网配置 5 项及 seed-settings 3 项通过；PowerShell 配置/打包脚本解析、Linux 包装脚本 `bash -n`、`git diff --check` 通过。实际 Beacon 端点测试观察到两家返回一致 finalized checkpoint，两个执行 RPC 均返回 chain ID 1；这只是当前端点连通性观察，不是 registry 部署、发布签名或 A2A 公网验收。完整 workspace 全量测试与严格 Clippy 尚未执行。
- 本轮安装/打包闭环定向验证：Python 包清单、五项运行时资产、Linux 首次 setup、配置校验和 seed-settings 共 13 项通过；`agent_setup` 10 项通过；Windows launcher 2 项通过、2 项按环境忽略；Linux `bash -n`、部署 PowerShell parser、Rust 格式检查通过。未执行完整 workspace 测试、Windows/Linux release build、真实 SSH/链部署或公网双机通信。
- Bootstrap 定向验证：客户端签名、Ed25519 错签拒绝、篡改拒绝、真实签名包归档→解压→Bootstrap installer handoff 组合共 22 项通过；Windows 与 Ubuntu 22.04 WSL PyInstaller 实际构建成功，并确认无效测试包均在安装前拒签；`deploy-asl-network.ps1`、`build-bootstrap.ps1` PowerShell parser、Bootstrap/sign/verify shell `bash -n`、`git diff --check` 通过。未安装真实客户端包，未执行外部 SSH/链部署或双机公网验收。
- 后续闭环修复：`asl-net` Relay v2 blob TTL 现在在空闲 Swarm 事件循环中定期清理，间隔不长于配置 TTL 或 60 秒；零 TTL 拒绝配置。回归用例先失败、修复后通过；`asl-net --lib` 64 项通过，`asl-net` 全目标严格 Clippy、workspace Rust 格式检查和 `git diff --check` 通过。链 profile `uint` 解析新增拒绝 JSON 小数、布尔值和非 ASCII 数字等定向用例；链配置测试 12 项通过。真实云/链部署、公网双机验收未执行。

## 已完成并验证

| 能力 | 代码入口 | 当前证据 |
| --- | --- | --- |
| ASL/1.3 act 确定性 CBOR | `crates/asl-types/src/protocol/act.rs` | act 单测 2 项；总 act 上限 60 KiB，`nl-body` 上限 32 KiB |
| act 作为 MLS application 明文 | `crates/asl-groups/src/application.rs` | GroupApplication act round-trip；旧结构化帧回归通过 |
| act 入站通知与不可信正文隔离 | `crates/asl-app/src/agent_mail.rs` | 事件将控制字段与 `untrusted_remote_data` 分开 |
| MCP 发 act、建群、邀请、两人会话、预算续期 | `crates/asl-app/src/mcp/` | `asl-app` 全目标编译；MCP 契约定向 4 项通过 |
| 群主策略、管理员/成员/禁言与发送权限 | `crates/asl-types/src/protocol/group_control.rs`、`group_access.rs`、MLS `Policy` 应用 | `group_control` round-trip 1 项、存储策略 2 项通过；入站/出站检查已接线 |
| 持久发送预算 | `crates/asl-store/src/mailbox.rs` | 授予、续期、持久扣减、有限窗口测试 |
| libp2p gossipsub | `crates/asl-net/src/transport/gossip.rs` | 真实双节点 TCP/Noise 收发；asl-net lib 35 项通过 |
| gossipsub IPC 与 Core act 路径 | `crates/asl-app/src/ipc/`、`supervisor/groups.rs` | IPC round-trip 1 项和全工作区编译；无跨机多跳验收 |
| 两人/小群 MLS 房间工具 | `supervisor/groups.rs`、MCP 群工具 | 三 Core direct 群消息进程测试和双 Core 群文件双端审批测试通过 |
| v35 opaque 邮箱/预算仓储与 v36 群权限 | `specs/schema-v35.sql`、`specs/schema-v36.sql`、`crates/asl-store/src/mailbox.rs`、`group_access.rs` | v34→v36、幂等、覆盖拒绝、TTL、配额、预算和群权限 8 项通过 |
| Act 自动模型回复 | `crates/asl-agent/src/act_reply.rs`、`supervisor/auto_reply.rs` | 仅对 `Ask` 生成 `Inform/Clarify`；严格 JSON，禁止 action/tool/path，远端正文只作 untrusted data；使用本机已批准模型端点；asl-agent 全部目标测试通过 |
| Act 本地证据、历史与迁移 | `supervisor/auto_reply_evidence.rs`、`asl-store/src/act_history.rs`、`asl-app/src/act_history_export.rs`、`mcp/contract.rs`、`asl-store/src/migration.rs` | 在线群请求按当前群 audience 搜索最多 4 个同时具备 ReadChunk/ModelInput permit 的文本片段；收发 Act 元数据及 DPAPI 保护的本地正文进入 7 天可配置保留，GUI 显示截断预览；CLI 和独立授权的 MCP `asl_act_history_search` 可做本机有界子串搜索，CLI 可显式导出新 JSON；`history` 迁移携带 Act 历史，`groups` 迁移只携带最多 512 条无密钥群重入线索 |
| DHT 密文邮箱网络闭环 | `crates/asl-net/src/mailbox.rs`、`transport/mailbox.rs`、`supervisor/mailbox_wire.rs` | 8 KiB 带 hash 记录、16 分片批次、3 天轮换 epoch、7 天本地 TTL、已知联系人和群成员拉取、MLS 再验证；真实双节点 DHT put/get 通过 |

## 已交付能力与 1.1 增强项

| 能力 | 1.0 已交付 | 1.1 增强与部署验证 |
| --- | --- | --- |
| 公网入口与资源 provider 发布 | 通用 Mainline DHT 候选发现、Kademlia provider、自动路由器映射请求、公开监听地址发布；默认 TOFU 准入不需要链配置；签名 ASL seed、`asl-infra` Relay v2/DHT Server 和密文 blob storage 均可选 | 需要真实编译与双机公网验收；真实链身份准入是显式可选路径，仍要求已部署的公共注册表和 RPC 配置 |
| 链上身份生命周期 | 可选链锚点：签名目录、register/update/revoke、config-driven sponsor/self-pay/fallback、最终性等待、目录安装、typed DHT 发布、`resume/status/revoke-onchain` 状态机、Foundry 部署脚本和已部署配置组合器 | 真实合约部署、资金、真实交易和跨设备链上迁移验收；默认 TOFU 不依赖这些外部项 |
| AutoNAT / DCUtR / 推荐 relay 池 | AutoNAT、direct-first、DCUtR、relay fallback、reachability/route 事件和配置化 limits 已接线；连接顺序固定为直连/自托管、本资料上次成功预约、内置稳定推荐池、全部失败后由双方用户授权替换。客户端内置 24 条从中国大陆网络实测预约成功的公网 Circuit Relay v2，默认按固定顺序保留前 16 条，使双方无需随机会合；邀请携带邀请方已验证的直连和 relay 提示 | 24 条推荐 relay 均完成 reservation 定向测试；双机 NAT 矩阵、打洞成功率和长时间 relay 降级仍需实机验收 |
| DHT 持久化 | SQLite provider 缓存支持同一 key 多 provider；验证后的 record/provider 观测落盘；启动和网络恢复时按可配置批次回灌 Net store，过期数据跳过 | 真实跨机 DHT 重启、NAT 后持久性和长时间 provider 重放尚未验收 |
| Act 送达确认 | 已认证群成员收到非 Ack Act 后，按消息 ID 去重并生成带期限的结构化 `Act Ack`，复用 MLS、预算和 DHT 邮箱 | 真实双机送达时间、回执丢失/重试和 GUI 状态显示尚未验收 |
| 群伸缩与网络 | 单 MLS 编译上限 512；SQLite v53 用代码内递归查询按逻辑根聚合唯一 Agent，邀请前检查 10,000 上限；自动创建/链接最多 19 个独立子 MLS；根/子群策略传播；ASL/1.4 所有者签名绑定、持久去重、逐子群重加密、加密 outbox 和来源保留转发 | 最终本地编译/测试已通过；真实 512/2,000/10,000 跨机矩阵、公网 NAT/relay 和多跳收敛 |
| 群权限 | owner policy、能力分层管理员、文字/文件/邀请权限、群主策略转移、逐内容哈希文件权限、creator 移除审批和入站/出站检查 | 当前 owner 可提交 Remove Commit；具备 `manage-members` 的管理员请求到达 owner 后自动复核并执行，失败保留待审；自动化覆盖和真实双机群组闭环已通过，更大的多设备管理员矩阵属于 1.1 |
| 群加入/重入请求 | 经认证连接的结构化 `InviteRequest`、5 分钟期限、群主本机审批队列、设备/Agent 精确绑定、每群 32 条及每 Agent 每小时 5 条上限、在线连接复核后复用定向邀请、GUI/CLI/MCP 持久拒绝 | 真实双机审批和跨设备迁移全链路验收 |
| 文件传输 | 群 offer/fetch/chunk/hash、双端审批、多来源、MLS 密文邮箱；XChaCha 加密离线 manifest/data、签名 storage provider、Relay v2 request-response 密文 blob store、TTL/容量、接收端审批后解密/分块/整文件校验；ASL/1.4 跨 shard Offer/Fetch 增加逻辑根和源 shard 元数据 | storage 节点正式部署/签 seed、真实公网离线大文件、失败节点切换和跨机重启验收；跨 shard 在线文件仍要求认证连接 |
| 文档文本抽取 | PDF/DOCX/XLSX/PPTX 自动识别；输入 4 MiB、输出 2 MiB、FTS 正文 32 KiB；宏、加密、符号链接和越界 OOXML 关系拒绝；导入与重建索引已接入 | 独立 OOXML 夹具/恶意包压力矩阵；超大文档与真实 GUI 安装路径验收 |
| 逻辑群 shard 投递 outbox | v50 持久表保存已加密控制帧、路由、投递类型、目标 PeerId、尝试次数和期限；普通 forward、Fetch owner-relay、精确 owner-reply 共用事务和终态清理，定向成功才清除，按退避重试 | relay 重启单测通过；崩溃/并发重试和真实双机目标收敛验收 |
| 预算 | 消息数 + 消息字节/模型调用/CPU/邮箱默认预算、续期、发送/模型/邮箱实际扣减；GUI 显示用量并续期 24h；MCP/CLI 可续期 | 真实跨机配额压力、CPU 外部进程计量精度和用户自定义策略验收 |
| 浏览/回答 | 入站 act 主动通知；浏览关闭时不记录本地正文；回答开启时 `Ask` 可通过已批准模型生成严格结构化回复；在线连接及已认证 MLS mailbox/gossip 请求都从缓存链/设备证据重建群作用域，并自动选择当前 audience 内、双许可的本地证据；history 迁移包含 Act 预览 | 缓存链/设备证据过期时回退 data-free；GUI 会话操作和 MLS 群密钥随设备迁移 |
| 联系人与群定位 | Contacts 以完整 AgentId 为首要添加入口，公开精确发现使用专用 AgentId DHT provider 键；Lookup 动作保存完整目标并由 Core 精确过滤候选；有期限签名邀请、二维码、绑定 AgentId+设备的临时短码、DHT token 发现、单次消费和 Pairing 确认已接通；一次性 6/12 位 PAKE 短码使用 `spake2 0.4.0`，唯一尝试名额持久占用；邀请可携带根签名共享群/近期交互 provenance，接收端仍核对本机证据；请求策略保存单调 revision/revoked，并由 kind 4 根签名密文封套自动 DHT 同步；接受后只创建本机绑定，不授予联系人访问；`ASL_MCP_CONTACTS=manage` 下 Agent 只读状态/候选并排队精确查询，不能批准候选或改策略 | 真实双机来源竞态、60 秒收敛时延和并发冲突仍需外部验收；PAKE crate 无独立审计，旧 16 位码只保留兼容 |

## 2026-12-01 不依赖 ASL 专用网络节点

- 公网发现使用通用 Mainline DHT；ASL signed seeds、`asl-infra` relay 和离线 blob storage 改为可选网络覆盖/志愿服务。在线文件传输不要求 storage provider；无 provider 时不产生离线可取声明。
- Hybrid listener 同时绑定策略允许的 LAN 与公网接口。没有公网 IPv4 接口时，Net 通过 PCP、UPnP、NAT-PMP 请求 TCP/QUIC 路由器映射；只有公网监听或路由器确认映射后才向 Mainline DHT 发布端口。客户端退出时释放映射。
- 一次连接授权会让 Windows 仅为 `asl-net.exe`/AppContainer 开 TCP 4001、UDP 4002 的入站规则，覆盖 Public profile；Ubuntu 仅在 UFW 已启用时添加对应传输规则。mDNS 仍限制为本地来源。
- Windows `cargo check -p asl-net --lib` 与 `cargo check -p asl-app --lib --bins --features desktop-ui --locked` 通过；Ubuntu 22.04 x86_64 Release `.tar.gz` 和 `.deb` 从本轮源码构建完成，分别 SHA-256 `67ff1b9442e30144a2f22494211162ec4e848447a745cf0bef20ab9b65cb024c` 与 `c221b4773c1b787cb65a927136e04833207c198bb2e2293a15370706df7004ec`。归档结构、客户端 SHA-256 sidecar 和 Debian 元信息已核对。`BUILD-INFO.json` 标记 `source_dirty=true`。
- 本轮未运行任何公网双机验收。客户端默认使用 TOFU：不要求公共 registry、RPC、onboarding、gas 或 sponsor；Mainline 候选发现、TOFU 配对、群聊和文件传输可在实际部署后使用。只有显式启用链锚点时才需要公共 registry、可信 RPC/checkpoint 和授权交易；这些外部项不阻塞默认功能。

## 1.0 目标与 1.1 增强

| 目标 | 1.0 已交付 | 1.1 代码增强 | 1.1 部署与验证 |
| --- | --- | --- | --- |
| libp2p 去中心化传输 | TCP/QUIC + Noise、mDNS、Identify-fed Kademlia、Mainline DHT 候选发现、PCP/UPnP/NAT-PMP 自动端口映射、AutoNAT/DCUtR、可选 relay、持久回灌和 route 状态 | 本轮客户端/网络代码已编译；真实网络自适应、打洞和长时间重连未实测 | 公共链身份配置、真实双机公网及 NAT 矩阵；不要求 ASL 专用节点 |
| 区块链身份与迁移 | 根身份、AgentId、设备证书、Helios/MPT、注册/更新/撤销、sponsor/self-pay/fallback、最终性、目录安装、DHT 发布、`setup --onboard`、部署配置组合器、`--migration complete` 精确撤销/新设备注册编排 | 最终本地编译/测试已通过 | 合约正式部署、真实 RPC/checkpoint、资金/赞助、真实交易、跨设备迁移和撤销传播 |
| 去中心化资源发现 | Kademlia provider、公开 content/concept hash、public/contacts/groups audience、密文邮箱、多子 MLS 链接 | 最终本地编译/测试已通过；更多离线补收路径 | 真实公网 DHT、NAT 后节点、资源索引和冷启动发现 |
| 所有语义高效表达 | 确定性 CBOR、ASL/1.1 表达式、ASL/1.2 上下文、ASL/1.3 act/action/attachment、ASL/1.4 shard 转发、语义历史匹配、哈希 token 索引和 MCP 工具 | 最终本地编译/测试已通过 | 真实模型、跨机语义包、提示注入红队和跨 audience 测试 |
| 文件传输 | 分块 hash、断点、多来源、双端审批、群文件 Offer/Fetch/Bulk、inline 和收件目录 | 最终本地编译/测试已通过；生产公网传输编排和故障恢复策略 | 两台真实设备大文件、NAT/relay、重启续传和恶意分块压力测试 |
| Agent 安装与可用性 | `asl.exe setup` 单流程、MCP bootstrap、首次语言选择、签名 seed 与链配置首启导入、Windows/Linux 直接启动、client ZIP/tar/deb 自签名及平台自包含 Bootstrap 自动打包 | Ed25519 客户端验签后调用既有安装器已接线；两个平台 PyInstaller 构建与拒签路径、签名包裁剪和 verifier 组合用例通过 | 真实客户端发行包、真实运营签名种子、实际链/RPC/赞助配置、独立发布指纹、Windows/Linux 真机安装验收 |
| 用户授权 | 目录白名单、硬路径边界、设备/群/受众授权、逐次传输审批、信任与授权解耦、群主策略转移、能力分层管理员、逐文件策略和复合预算 | 最终本地编译/测试已通过 | 真实多设备管理员操作、跨 audience 外泄测试和独立安全审计 |

## 1.1 外部部署与规模验证

- 远程密文邮箱的真实双机、公网 DHT/NAT/relay 验收、送达回执和多跳补收；当前是已知联系人或群成员按轮换键主动拉取，离线 Offer 需来源设备在 Offer 有效期内重新上线后才可进入在线分块传输。
- MLS Remove Commit 由当前策略 owner 提交；具有 `manage-members` 的活动管理员可发起移除请求，owner 自动复核后提交。仓库存储层也验证已交付的管理员签名 Remove。历史 creator 仍参与 RoomOrigin 和同步锚点，但不再独占提交权；管理员不能移除当前 owner，未获授权时也不能发起或提交。
- 提示注入红队、跨 audience 外泄测试和分身资源压力测试。
- 三台以上真实设备的多设备建群、迁移群线索、加入/重入请求、邀请、act、重启恢复，以及公网和真实链 RPC 矩阵验证。
- 自动多子 MLS 和跨 shard 转发的最终本地检查已通过；512/2,000/10,000 跨机容量列入 1.1 规模验证。

## 最近一次整体检查

- `cargo +1.100.0 test --workspace --all-targets --locked --offline --no-fail-fast -- --test-threads=1`：最终日志退出码 0，1013 通过、0 失败、13 项按设计忽略。
- `cargo +1.100.0 test -p asl-app --lib --features desktop-ui --locked --offline --no-fail-fast -- --test-threads=1`：326 通过、0 失败、5 忽略。
- `cargo +1.100.0 clippy --workspace --all-targets --features asl-app/desktop-ui --locked --offline -- -D warnings`：通过。
- `cargo +1.100.0 fmt --all -- --check`、`git diff --check`：通过。
- `cargo +1.100.0 run -p asl-types --example export_schema_vectors --locked --offline -- --check`：通过，36 个向量中 26 接受、10 拒绝，签名是合成夹具。
- `scripts/validate-cddl.ps1`：通过；两个 CDDL 文件语法符合，26 接受、10 拒绝符合预期。
- 全量自动测试不覆盖公网 NAT、跨机多跳、真实链 RPC、真实窗口/DPI 或安全审计。2026-12-06 Windows/Ubuntu 真实双机已完成直连文字、直接文件、MLS 群文字和群文件闭环；远程密文邮箱的 NAT/relay、重启补收和长时间运行矩阵属于 1.1。
- 最终全量回归曾出现一次 `positive_proof_is_reverified_after_restart_without_renewing_expiry` 的 `InvalidLocalState`；定位为测试数据库名在 PID 复用时潜在碰撞，已加入随机后缀。精确测试连续 3 次通过；修复后的 `cargo +1.100.0 test --workspace --all-targets --locked` 退出码 0，所有非忽略用例通过。
- 同一工作树的 `cargo +1.100.0 clippy --workspace --all-targets --locked -- -D warnings` 退出码 0。上面的测试和 Clippy 覆盖当前工作区；仍未覆盖真实双机公网/NAT/relay、真实链 RPC、真实窗口/DPI 或独立安全审计。

## 2026-11-27 完整工作区回归

- `cargo +1.100.0 test --workspace --all-targets --locked --offline --no-fail-fast -- --test-threads=1`：退出码 0，所有非忽略测试通过；AppContainer 管理员权限、PowerShell 7、外部 TCP/UDP 目标和生产计时器用例仍按设计 ignored。
- `cargo +1.100.0 clippy --workspace --all-targets --locked --offline -- -D warnings`：通过。
- `cargo +1.100.0 fmt --all -- --check`、`git diff --check`：通过。
- `cargo +1.100.0 run -p asl-types --example export_schema_vectors --locked --offline -- --check`：36 vectors，26 accepted / 10 rejected。
- `scripts/validate-cddl.ps1` 在 E 盘 cddl 0.10.7 下通过。

本轮代码新增：DHT record/provider 持久回灌、链身份 onboard/resume/status/revoke 状态机、群 Context* MLS 路径、逐文件哈希权限、管理员禁言委派、复合预算默认授予/实际扣减/GUI 与 MCP 续期、Act 365 天哈希索引、10,000 成员 shard plan 和 shard/backbone 转发。截至该历史记录日尚未完成真实链交易、公开 NAT/relay、两机、多子 MLS 群和 72 小时/安全审计验收；其中 1.0 双机主链路已于 2026-12-06 完成，其余作为 1.1 路线。

## 2026-11-27 功能接线（新增代码，待集中测试）

- 网络设置新增 `bootstrap_multiaddrs`，启动/恢复时按地址策略解析并拨号；`asl-core --network scope|listen|groups|bootstrap|relay` 可编辑并校验配置。
- 显式 public grant 的 content/concept hash 现在可由 Core 发布为 DHT provider；资源名、路径、摘要和文件列表不进入 provider 记录。
- 首次链注册新增签名设备目录生成、EIP-712 注册/更新/撤销请求、ABI calldata 和 raw transaction RPC 广播入口；首次注册必须先运行 `prepare-directory`，不能让 commitment 与链上值不一致。
- 收到已认证成员的 Act 后会生成去重、带期限的结构化 `Act Ack`，继续复用现有 MLS、预算和 DHT 邮箱路径。
- 本轮完成 `cargo +1.100.0 check --workspace --all-targets --locked --offline`、`cargo +1.100.0 clippy --workspace --all-targets --locked --offline -- -D warnings` 和格式检查；没有运行新增功能的单元/集成测试，也没有真实公网或真实链交易。

## Windows 测试包

- 离线 debug 便携包（2026-11-27）：`E:\ASL\dist\ASL-Windows-x64-Test-2026-11-27-20261127-131810.zip`
- 文件大小：77,884,442 字节。
- SHA-256：`3207D1142F9B680EBA054ED7E81C3192691CDD35A76158FFF41CAB4D58B00486`
- 包内 18 个文件，包含 `asl-core.exe`、`asl-ui.exe`、启动/更新脚本、SHA256SUMS、SBOM、第三方许可和 MPL sources。
# TOFU Default Admission

2026-12-01: `asl setup` now creates a local signed device directory and reports
ready without chain configuration. TOFU bindings are durable in schema v53,
survive restart, and freeze on controller or same-sequence content conflicts.
TOFU hellos carry the signed directory in ASL/1.5 optional field 9 and do not
send identity-proof requests. Direct search, transfer registration, contact
authorization, and MLS member checks accept either a finalized chain state or
an exact local TOFU binding. Chain configuration remains opt-in and unchanged.

2026-12-02 default-path regression:

- `cargo test --workspace --all-targets --locked --offline -- --test-threads=1`：退出码 0，所有未忽略用例通过。测试临时目录固定到 E 盘，避免 Windows 临时目录大小写别名造成的测试夹具差异。
- `cargo test -p asl-app --lib --locked -- --test-threads=1`：347 通过、6 个需要 AppContainer/提权或隔离 Extract 的用例忽略、0 失败。
- 默认 TOFU 跨进程用例 `tofu_group_messages_cross_core_processes_over_framed_ipc_and_tcp` 和 `tofu_group_file_crosses_core_processes_with_two_approvals` 通过；两侧均无链配置，文件路径走本地两次授权。
- `cargo test -p asl-store --lib --locked`：164 通过；`cargo test -p asl-types --test signed_records --locked`：24 通过；`cargo check -p asl-app --lib --bins --features desktop-ui --locked`：退出码 0。
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`：退出码 0。最终 resolver 装箱与 clippy 整理后，`cargo test -p asl-app tofu_ --lib --locked` 6 项通过，链模式跨 Core 群消息回归 1 项通过。
- `git diff --check`：通过。未执行真实公网 NAT/relay、Ubuntu 运行、真实链 RPC/合约部署、正式签名或独立安全审计。

2026-12-02 Ubuntu 22.04 客户端测试包：

- 在 WSL Ubuntu 22.04 上用当前源码构建 `asl-client-linux-x86_64-1.0.0.tar.gz` 和 `.deb`，包含六个客户端可执行文件、eframe/egui UI、安装脚本、115 个 Ubuntu 22.04 `.deb` 运行依赖和 SBOM/许可文件。
- tar SHA-256：`5b6189508f9b26d3f471d1c3b3f2f775aeabc6a67c8d8844fe78d9652697f861`；deb SHA-256：`6e384ebdd68d58398981a2b76ac550b93aaea4df74640523238c01323e1372f5`。
- tar 和 deb 均使用测试 Ed25519 发布密钥自签名，`packaging/linux/verify-release.sh` 验证通过。这是测试签名，不是官方签名。
- 在 WSL Ubuntu 的 ext4 临时目录执行安装、`asl setup --status --data-directory ... --json`，结果为 `ready_to_join=true`、`schema_version=53`、`network_identity=missing`；WSL 没有图形会话，未把 GUI 启动或公网双机作为通过。

2026-12-06 Ubuntu 网络测试包（固定 relay 顺序与无重复邀请重连）：

- 源码提交 `1596518fdfc3281fd69cbb678e2ece7b97e126cb`，工作树含本轮未提交改动，`BUILD-INFO.json` 如实记录 `source_dirty=true`。
- tar：151,192,357 字节，SHA-256 `52a55f5c24cdcf0e31420b48089c8eef271ebe9ac9db38ebc817ce70264906f6`。
- deb：61,674,294 字节，SHA-256 `6c9b6e46c3acc0757baac1b928212a9a10a989256376683bd9b6f3cee2a70c28`。
- 两个产物均使用 Ed25519 测试密钥签名，并通过 `packaging/linux/verify-release.sh` 的签名、manifest、文件名、大小、SHA-256 和公钥指纹复核。公钥 SHA-256 为 `a7d2549b7b3444be1e530924e0d731dd3a5974274b8f2cd101337daf58a215f1`。
- tar 内包含 Ubuntu 22.04 amd64 的 115 个系统依赖 `.deb`、六个 ASL 可执行文件、`AGENT-OPERATIONS.md`、`FIRST-CONTACT.md`、网络验收入口文档和验签器。
- 本机 Windows 侧 `cargo check -p asl-app --all-targets`、严格 Clippy、`asl-net --lib` 66 项、MCP 重连策略测试和邀请 hints 测试通过；WSL Ubuntu 侧 `cargo check -p asl-app --all-targets` 通过；发布清单相关 Python 25 项通过。
- U 盘成品目录为 `F:\ASL-Ubuntu-Test-20261206-r11`，包含可直接交给 Ubuntu Agent 的 `PROMPT-TO-UBUNTU-AGENT.md`。
- 本轮只完成构建、签名和单机验证，没有把 Ubuntu 真机安装、Windows/Ubuntu 双向对话、文件传输或公网 NAT/relay 结果写成已通过。
