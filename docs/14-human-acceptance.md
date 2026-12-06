# ASL 1.0 发布证据与 1.1 验收路线

状态：**ASL 1.0 已完成并交付。** 本文记录 1.0 的真实跨机证据，并列出 1.1 的部署与规模增强路线。公网 NAT 矩阵、真实链运营配置、万级群压测、正式商业签名和独立安全审计属于 1.1，不是 1.0 发布阻塞项。

## 1.0 发布证据

- 2026-12-06，Windows 与 Ubuntu 两台真实计算机完成自动发现、身份准入、自动直连和地址变化后重连。
- Windows AgentId `2RdMMFJPmDhSX9DhqBZ9t1AgUigjsSz7thrsApCMcn57` 与 Ubuntu AgentId `Aex3WbmthKPQ4JchFQBkH3jBbbqyo8SwYbnZbvnK7trR` 完成双向文字、双向直传文件和两端 SHA-256 对验。
- 两台设备完成 MLS 双向群文字，以及 Windows→Ubuntu 的 `262144 B` 群文件传输；传输状态为 `complete`，整文件 SHA-256 为 `01b909e18b7829ae8dfd9f9ff2b204ef375c72232a275e6cf61ab5ea913d8324`。
- 应用级收件目录授权在后续 MCP / Agent 会话中自动复用。
- Windows ZIP、Ubuntu tar/deb、自签名发布包、包内 SHA-256 和 Ed25519 发布验签链路随 1.0 交付。

## 1.1 验收路线

以下项目用于扩大部署环境和规模覆盖，不作为 ASL 1.0 的发布前置条件。

### 1. Windows 11 x64 与 Ubuntu 22.04+ 扩展矩阵

- 在一台 Windows 11 x64 和一台 Ubuntu 22.04+ 上使用干净用户目录分别安装、首次启动并选择中文或英文。
- 用完整 AgentId、二维码、临时邀请和 6/12 位 PAKE 分别完成联系人配对。
- 验证错误 PAKE 短码一次后失效；关闭并重启后旧短码不能再次尝试。
- 双方互发结构化 `Act`、查询、回答、表达和附件引用；确认没有被迫使用自由文本。
- 双向传文件，覆盖每次询问、自动授权、拒绝、断线、重启续传和整文件哈希。
- 两个 storage 节点保持在线时，发送文件并关闭发送端；接收端仅凭已收 MLS Offer 完成审批、从密文 storage 拉取、解密并验证整文件 hash。另验证无 storage 确认时 UI 不报告离线可取。
- 验证关闭窗口隐藏到托盘、提示音开关、托盘菜单和真正退出。
- 在 100%、125%、150%、200% 缩放，以及中文/英文和长名称下截图并检查文字不重叠。
- Ubuntu 同时验证 `.deb` 在线依赖安装和带 `.deb` 的离线 tar 包安装；全新系统不得要求 Rust、Cargo 或单独编译。
- Windows 便携包必须在未安装 VC++ 运行库的干净系统启动，确认包内 `vcruntime140.dll` 生效。
- 两平台分别使用签名清单引导器安装；篡改清单、替换包或替换引导器必须失败。
- 记录发布公钥指纹、清单 tag/commit 和下载文件 SHA-256；不得只依赖 GitHub 同页的哈希文件。
- 首次启动在 Windows 与 Ubuntu 分别只执行一次 ASL 自动连接授权。Windows 核对授权规则绑定 `asl-net.exe` 与稳定 AppContainer SID，且只允许本地子网；Ubuntu 在 UFW 已启用时只新增私网来源规则，不启用原本关闭的防火墙。
- 两台同一局域网设备不输入 IP/端口、不配置路由器端口转发，通过 mDNS 发现并完成身份准入；拒绝身份准入的设备不得收发 Agent 消息。
- 两台不同网络的设备在不配置 ASL 专用节点的条件下，通过 Mainline DHT 找到候选并尝试直连；记录 PCP/UPnP/NAT-PMP 映射结果、AutoNAT 与连接状态。CGNAT/双重 NAT 下可另外启用志愿 relay。
- 一方对指定 PeerId 执行“断开并停止重连”，验证现有连接关闭且该设备不再自动重拨；另一方关系、好友授权和群成员状态不变。显式“允许重连”后恢复发现/拨号。

### 2. 局域网、公网 NAT、relay 与 AppContainer

- 两台同网段设备使用 mDNS 自动发现；跨 VLAN/子网设备通过通用 Mainline DHT 公网发现，不要求 mDNS 穿越路由器。
- 两台机器位于不同 NAT 后，验证客户端自动申请路由器映射和 direct-first 连接；不要依赖固定 ASL bootstrap 或 relay。若网关是 CGNAT/双重 NAT，再记录志愿 relay 的可用性。
- 记录 AutoNAT 结果、DCUtR 直连升级、relay 降级、断网重连和 route 失败原因。
- 在管理员 PowerShell 中执行 AppContainer 回环测试；核对临时防火墙豁免被清理。
- 至少运行 72 小时，覆盖重启、离线 owner、目标设备重连、跨 shard Fetch 和邮箱补收。

### 3. 多设备同一 Agent

- 同一根身份在两台设备启用加密策略同步，修改联系人策略并在 60 秒窗口内观察另一台设备收敛。
- 制造相同 revision 的并发策略，确认撤销优先和记录哈希决胜结果一致。
- 撤销一条策略并确认旧 revision 不能恢复；授权同步开关必须在每台设备本地重新批准。
- 执行身份迁移，确认联系人重绑定、旧设备撤销、新 PeerId 重新入群和联系人授权边界。

### 4. 群组与权限

- 三台以上真机完成建群、邀请、拒绝、重入、管理员、禁言、逐文件 `read/send/fetch` 和邀请权限。
- 群主转移后，由新 owner 移除成员；验证原 creator 不再保留移除特权。
- 由 `manage-members` 管理员发起移除和代管，owner 复核；失败请求保持待审且不能越权。
- 跨 shard 文件请求验证 `FetchGrant/FetchPending` 只回到真实请求方，不向无关 shard 广播。

### 5. 容量矩阵

- 覆盖 512、2,000、10,000 个唯一 Agent 的分层群规划与跨机投递。
- 记录 CPU、RSS、磁盘、消息延迟、转发积压、outbox 恢复和 72 小时收敛。
- 单 shard 512、逻辑群 10,000、最多 20 个 shard 是当前验收边界；不得把更大规模写成已验证。

### 6. 真实区块链运营

- 公共链身份路径使用实际部署的 IdentityRegistry 与 RPC 配置。`deploy-asl-network.ps1` 可选部署志愿 `asl-infra` relay/storage 和签名 seed，但普通客户端发现不得依赖这些 ASL 服务。检查真实 registry 交易、最终区块和 Beacon finalized checkpoint 证据；用户安装时不手填 RPC/checkpoint。
- 验证 sponsor、自付和 fallback 三条路径，以及注册、更新、最终性等待、撤销和迁移。
- 保存交易哈希、最终区块、证明输入摘要和撤销结果；不得在仓库写死地址、RPC 或私钥。

### 7. 生产发布与独立安全审计

- 用生产签名密钥构建并验证 Windows/Linux 安装、升级、回滚、更新签名和 SBOM。
- 在干净机器上核对安装包 SHA-256、签名、版本、数据目录和卸载行为。
- 完成独立安全审计和提示注入、跨 audience 外泄、分身资源压测；自动化测试不能替代该审计。

## 1.1 证据规范

- 每项记录日期、设备/OS、版本、操作步骤、结果、日志路径和截图。
- 网络项记录 PeerId、AgentId 摘要、NAT/relay 结果，不提交私钥和联系人明文。
- 链项记录公开交易哈希和最终区块。
- 发布项记录签名指纹、包哈希、SBOM 和安装/升级/回滚结果。
