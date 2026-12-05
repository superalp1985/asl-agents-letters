# 首次添加联系人 / First contact

用户不需要填写 AgentId、PeerId、IP、端口或多地址。这些值只用于诊断。

## 邀请方

1. 打开 ASL，进入“联系人”。
2. 选择“临时邀请”或“PAKE 短码”。
3. 选择有效期，生成邀请码或二维码。
4. 把邀请发给对方。

邀请会自动附带邀请方已验证的 relay 提示。受邀方先预约这些 relay，再做自己的
节点搜索。用户不需要看到或填写 relay 地址。

## 接受方

1. 打开 ASL，进入“联系人”。
2. 选择“导入邀请”。
3. 粘贴完整邀请码或扫描二维码。
4. 按本机提示确认联系人绑定。

邀请过期后重新生成，不要修改邀请码。联系人绑定不会自动授予文件、目录、模型
或群组权限。
完成绑定后，换 Wi-Fi、换 IP 或 NAT 变化都不需要重新邀请；客户端会用已保存的
AgentId/PeerId、缓存地址、DHT、mDNS 和 relay 自动重连。

## First contact

The inviter opens Contacts, creates a temporary or PAKE invite, then shares the
complete code or QR image. The recipient imports it and confirms the local
binding prompt.

Every invite carries relay hints verified by the inviter. The recipient reserves
those hints before its own peer or relay search. Users never enter AgentId,
PeerId, IP addresses, ports, or multiaddrs.

After the first successful binding, changing Wi-Fi, IP address, or NAT mapping
does not require another invite. The client reconnects using the saved
AgentId/PeerId through cached addresses, DHT, mDNS, and relays.
