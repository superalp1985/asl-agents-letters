# A信 ASL Windows 便携包

解压到本地 NTFS 目录。安装目录及其上级路径必须防止不受信任的账户修改或替换安装文件；不要在其他账户可写的共享目录运行。脚本不会替你配置或审核 ACL。保留包内的 `active-release.txt`。打开 PowerShell，在解压目录下执行：

包内带有 Microsoft 签名的 `vcruntime140.dll`，不需要预先安装 Visual C++ Build Tools 或 VC++ 运行库。

```powershell
.\Start-ASL.ps1 -DataDirectory '<absolute-local-data-directory>'
```

请把示例路径替换为实际数据目录。现有资料和迁移后的资料都从指定目录加载。
不要直接双击 `asl-ui.exe`：它不会自动选择资料目录。

首次添加联系人不要填写 AgentId、PeerId、IP 或端口。邀请方在“联系人”页生成
临时邀请，接收方在“联系人 → 导入邀请”粘贴邀请码或扫描二维码。完整步骤见
`AGENT-OPERATIONS.md`；只查看首次加好友可读 `FIRST-CONTACT.md`。

连接顺序固定为：本机直连/自托管 relay → 上次成功 relay → 内置推荐池 →
失败后如实报告，由双方用户授权并验证新节点。地址变化会重新执行
AutoNAT/DCUtR，但不需要重新邀请。每次临时邀请会自动附带邀请方已验证的 relay
提示，接收方先用这些提示建路；不要要求用户查看或填写节点地址。

如果同一资料的后台已运行，只打开当前版本的界面：

```powershell
.\Start-ASL.ps1 -ViewerOnly -DataDirectory '<absolute-local-data-directory>'
```

此模式不启动或重启后台。

需要登录后后台运行时，在解压后的目录执行：

```powershell
.\Set-ASLLogin.ps1 -Enable -DataDirectory '<absolute-local-data-directory>'
.\Set-ASLLogin.ps1
```

`.\Set-ASLLogin.ps1 -Disable` 移除当前用户的登录启动项。

`SHA256SUMS.txt` 记录包内文件的散列。发布身份由独立签名清单及可信发布公钥核验。

正式发行包还必须在 ZIP 封包前完成全部 EXE 的 Authenticode 签名，并提供独立的 Ed25519 更新清单、64 字节签名和 32 字节公钥。构建、旧版复验和密钥保管步骤见 `RELEASE.md`；不要使用 PFX 密码参数或把发布私钥放进解压目录。

把安装根目录的 `asl.exe` 设为 MCP 宿主命令，参数为 `mcp --home <本机数据目录>`。同一安装目录内更新后保持这个路径；请重连宿主以启用新版。打包不会默认打开 MCP，也不授予查询或文件权限。授权与配置见源码仓库的 `docs/05-agent-gui.md`。

离线更新使用 PowerShell 7。先正常退出 ASL。在独立核实发布公钥后，只需固定一次：

```powershell
.\Update-ASL.ps1 -PinReleaseKey '<已核实的公钥文件>'
.\Update-ASL.ps1 -Package '<更新 ZIP>' -Manifest '<签名清单 JSON>' -Signature '<签名文件>'
```

从另一份受信任脚本管理安装目录时可加 `-InstallRoot '<受保护的安装根>'`。验证成功后，下次运行 `Start-ASL.ps1` 使用新版本。此前版本保留在本地，`rollback-release.json` 记录一层前后指针和已签名包/清单散列。预检失败不会启用新版。

只有确认当前资料与旧版兼容并完全退出 ASL 后，才可回切二进制：

```powershell
.\Rollback-ASL.ps1 -ConfirmDataCompatibility
```

回切不会恢复数据库、配置或任何用户资料；若新版已迁移资料且旧版不兼容，不得执行。回切后元数据会交换前后指针，可在相同兼容性前提下再次切回。

独立发布验收脚本 `scripts/verify-windows-release.ps1` 可通过 `-TrustedInstallRoot` 使用受保护安装中的固定公钥和旧版 Core，并严格复核相对路径清单、SBOM 与包内散列。正式包加 `-RequireAuthenticode`；证书链和吊销状态来自验收机，仍需单独留存证据。

根目录的启动脚本、验签器、Agent 入口、回切器及固定公钥属于引导层，普通更新不替换它们。当前 ZIP 布局为 v4，签名清单仍为 v1。v4 把 `vcruntime140.dll` 纳入签名清单和包内散列。此前的 v1/v2/v3 布局不能原地更新到 v4；请在核验全包后解压到新的受保护安装目录，复用数据目录，并重新配置宿主与登录启动。不要覆盖旧的安装目录。

# ASL for Windows

Extract the archive to a local NTFS directory protected from writes or
replacement by untrusted accounts, including through its parent directories.
Do not run from a shared-writable directory. The scripts do not configure or
audit ACLs. Keep the bundled `active-release.txt`. In PowerShell, run
`.\Start-ASL.ps1 -DataDirectory '<absolute data directory>'` from the extracted
directory. Use the same data directory to reopen an existing profile.
The package includes Microsoft-signed `vcruntime140.dll`; users do not need a
separate Visual C++ Build Tools or VC++ Runtime installation.
Do not double-click `asl-ui.exe`; it does not automatically select a profile.
When Core is already running for that profile, use
`.\Start-ASL.ps1 -ViewerOnly -DataDirectory '<absolute data directory>'`
to reopen the active version's viewer without restarting Core.

`.\Set-ASLLogin.ps1 -Enable -DataDirectory '<absolute data directory>'` registers
background startup for the current Windows user. Running it without arguments
shows the current status. `.\Set-ASLLogin.ps1 -Disable` removes the startup entry.

`SHA256SUMS.txt` lists the file digests. Verify the separate release manifest
signature against your trusted release key to authenticate the package.

An official distribution also requires Authenticode on every EXE before ZIP
creation plus an independent Ed25519 manifest, 64-byte signature, and 32-byte
public key. See `RELEASE.md`. Do not place a release private key in the
extracted directory.

Configure the root `asl.exe` as the MCP host command with arguments
`mcp --home <absolute data directory>`. The command path stays the same across
updates within that installation; reconnect the host to use the new release.
Packaging does not enable MCP or grant permission to query or transfer files.

The first-run summary asks once whether ASL may discover and connect
automatically. After approval, mDNS discovers peers on the same LAN and the
client uses the general Mainline DHT for public discovery. It binds available
LAN/public interfaces and requests router port mapping through PCP, UPnP, or
NAT-PMP when supported. Public discovery exposes the public IP and port to DHT
participants. No ASL-operated bootstrap, relay, or storage service is required.

Connectivity uses a fixed decision order: direct/self-hosted relay, the last
successful relay reservations, then the built-in recommendation pool. If all
fail, ASL reports the route failure and waits for both users to authorize a new
verified relay. Every temporary invite carries relay hints verified by the
inviter. Users never enter node addresses.

For first contact, users do not fill in AgentId, PeerId, IP addresses, or ports.
The inviter creates a temporary invite from Contacts; the recipient uses
Contacts -> Import invite with the code or QR image. See
`AGENT-OPERATIONS.md` for the complete first-run workflow.

Windows requests one UAC approval for TCP 4001 and UDP 4002 inbound rules bound
to the stable AppContainer identity and `asl-net.exe` across network profiles.
The mDNS UDP 5353 rule remains limited to local network sources. These rules
are removed when application-level network access is revoked. See
[`docs/firewall-networking.md`](../../docs/firewall-networking.md).

For offline updates, close ASL first and run the updater in PowerShell 7.
Pin an independently verified release key once with
`.\Update-ASL.ps1 -PinReleaseKey '<32-byte public key file>'`.
Apply an update with `.\Update-ASL.ps1 -Package '<ZIP>' -Manifest '<manifest JSON>' -Signature '<signature file>'`.
The next `Start-ASL.ps1` uses the new release. The previous release stays on
disk, and a failed preflight leaves it active. `rollback-release.json` records
one reversible pointer step. Use `.\Rollback-ASL.ps1 -ConfirmDataCompatibility`
only after closing ASL and confirming that the existing data is compatible;
rollback never restores data. Do not reopen migrated data with an incompatible
older binary after the new release has started.

The root launchers, verifier, rollback tool, and pinned key are not replaced by ordinary updates.
The ZIP uses layout v4; the signed manifest remains v1. Layout v4 includes
`vcruntime140.dll` in the signed member set. Older v1/v2/v3-layout packages
cannot update in place to v4.
Independently authenticate the new distribution, extract it into a new protected
directory, keep your separate data directory, and update the host and login
startup configuration. Do not overwrite the existing installation directory.
