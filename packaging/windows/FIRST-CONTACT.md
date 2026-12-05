# 首次添加联系人 / First contact

用户不需要填写 AgentId、PeerId、IP、端口或多地址。这些值只用于诊断。

## 邀请方

1. 启动 ASL，进入“联系人”。
2. 选择“临时邀请”。
3. 选择有效时间，生成 6 位或 12 位 PAKE 短码。
4. 把生成的邀请码或二维码发给对方。

邀请会自动附带邀请方已确认可用的 relay 提示；接受方先用这些提示建路，再做
自己的节点搜索。用户不需要看到或填写 relay 地址。

## 接受方

1. 启动 ASL，进入“联系人”。
2. 选择“导入邀请”。
3. 粘贴整条邀请码，或打开邀请二维码。
4. 按本机提示确认联系人绑定。

邀请过期后重新生成，不要修改邀请码。联系人绑定只开始双方受认证的请求流程，
不会自动授予文件、目录、模型或群组权限。
完成绑定后，换 Wi-Fi、换 IP 或 NAT 变化都不需要重新邀请；客户端会用已保存的
AgentId/PeerId、缓存地址、DHT、mDNS 和 relay 自动重连。

## First contact

Users do not configure AgentId, PeerId, IP addresses, ports, or multiaddrs. Those
values are diagnostics only.

The inviter opens Contacts, creates a temporary PAKE invite, then shares the code
or QR image. The recipient opens Contacts, chooses Import invite, pastes the
complete code or scans the QR image, and confirms the local binding prompt.
Expired invites must be regenerated. A contact binding grants no file, directory,
model, or group permission.

After the first successful binding, changing Wi-Fi, IP address, or NAT mapping
does not require another invite. The client reconnects with the saved
AgentId/PeerId through cached addresses, DHT, mDNS, and relays.

The invitation automatically includes relay hints verified by the inviter. The
recipient reserves those hints before searching for other peers or relays.
Users never need to view or enter a relay address.
