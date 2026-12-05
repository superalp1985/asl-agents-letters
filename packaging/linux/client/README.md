# A信 ASL Ubuntu 完整客户端

该包包含 `asl`、`asl-core`、`asl-net`、`asl-worker`、`asl-extractor` 和
`asl-ui`。桌面界面使用 `eframe/egui`。用户不需要安装 Rust、Cargo 或编译器。

支持 Ubuntu 22.04 LTS 及更新版本，提供 x86_64 与 aarch64 包。为保证旧版
Ubuntu 可运行，正式二进制应在 Ubuntu 22.04 构建机上生成。

本打包链只负责构建、封装、安装和维护文件，不修改 Rust 平台实现。只有
构建出的 `asl-ui`、`asl-core` 及相关进程本身具备 Linux 能力时，图形界面、
群聊、授权和文件传输才算可验收；归档存在不能替代实机运行。

## 系统依赖

包目录的 `APT-PACKAGES.txt` 是系统依赖的固定清单。普通安装器会先检查已
解析的动态库；缺失时停止，不会尝试在不说明的情况下修改系统。

带离线依赖的 tar 包已经把同版本 Ubuntu 的完整 `.deb` 依赖放进
`payload/apt-deps`。安装时使用一个参数，先安装依赖，再安装 ASL：

```bash
tar -xzf asl-client-linux-x86_64-<version>.tar.gz
cd asl-client-linux-x86_64-<version>
./install.sh --install-system-dependencies
```

离线安装器会核对目标必须为相同 Ubuntu 版本和 CPU 架构，校验每个 `.deb`
的 SHA-256，跳过已安装且版本相同或更新的包，再用 `dpkg` 安装其余包。
例如，22.04 的离线依赖不能用于 26.04；26.04 机器已具备所需运行库时可
直接运行 `./install.sh`。需要制作 26.04 离线包时，在一台可访问 Ubuntu
26.04 APT 源的 x86_64 Ubuntu 26.04 机器上，从 ASL 源码目录执行：

```bash
sudo bash ./scripts/prepare-linux-client-deps.sh \
  --output-dir "$HOME/asl-client-ubuntu-26.04-amd64-deps"
```

把生成的依赖目录交给 Ubuntu 22.04 构建机，并传给客户端打包器：

```bash
ASL_CARGO_OFFLINE=1 \
bash ./scripts/package-linux-client.sh \
  --offline \
  --no-deb \
  --allow-dirty \
  --apt-deps-dir "/path/to/asl-client-ubuntu-26.04-amd64-deps" \
  --output-dir "$PWD/target/linux-client-ubuntu-26.04"
```

输出 tar 包中的 `TARGET-UBUNTU.txt` 会固定为 26.04/amd64，安装器只会在
对应 Ubuntu 版本和架构安装这组依赖。`--allow-dirty` 产物是本地验收包，
不能作为正式发布包。

不带依赖的 tar 包也可联网安装。执行：

```bash
./install-deps.sh
```

ASL 六个可执行文件始终在包内。用户不需要 Rust、Cargo、源码或 crates.io。
系统图形和 Wayland/X11 库属于 Ubuntu 桌面运行环境，不能把 22.04 的库
复制到 24.04 冒充通用运行时。

## 自签名核验

本测试包使用项目自签 Ed25519 密钥，公钥指纹为
`a7d2549b7b3444be1e530924e0d731dd3a5974274b8f2cd101337daf58a215f1`。
这是测试发布者密钥，不是官方签名。先通过独立渠道核对该指纹，再验证 tar 包：

```bash
./verify-release.sh \
  ../asl-client-linux-x86_64-1.0.0.tar.gz \
  ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.sig \
  ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.release-key.pem \
  ASL-LINUX-CLIENT-RELEASE-v1 \
  ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.sha256 \
  a7d2549b7b3444be1e530924e0d731dd3a5974274b8f2cd101337daf58a215f1
```

`.deb` 的验证命令只需将包、签名、公钥和散列文件路径改为
`asl-client_1.0.0_amd64.deb` 及 `signatures/deb/` 中对应文件。安装后的
deb 使用 `/usr/bin/asl-verify-release` 执行同一条命令。

签名载荷的精确字节定义为
`ASL-LINUX-CLIENT-RELEASE-v1` 的 UTF-8 字节、一个 NUL 字节，以及签名目录中
`<artifact>.manifest.json` 的完整原始文件字节。manifest 必须是 ASCII、
键排序、无多余空白的紧凑 JSON，并以一个 LF 结束；工具不会重新序列化它。
完整说明和一条命令示例见包内 `VERIFY-RELEASE.md`。

## tar.gz 安装

默认安装到当前用户的 `$HOME/.local`，数据默认放在
`${XDG_DATA_HOME:-$HOME/.local/share}/asl`：

```bash
tar -xzf asl-client-linux-x86_64-<version>.tar.gz
cd asl-client-linux-x86_64-<version>
./install.sh
```

自定义安装前缀和 `ASL_HOME`：

```bash
./install.sh \
  --prefix "$HOME/.local/asl-runtime" \
  --asl-home "$HOME/ASL-Profile"
```

安装器会校验包内 `SHA256SUMS`、检查动态库、初始化缺失的 ASL 资料目录、
安装稳定启动器、桌面文件、图标和可选 systemd `--user` 单元。已有资料不会
被覆盖。

启用后台 Core 用户服务：

```bash
./install.sh --enable-user-service
```

不启用服务时，桌面启动器会在需要时后台启动 Core，然后打开 GUI。资料目录
由安装时记录，不会因当前工作目录变化而漂移。用户可在
`${XDG_CONFIG_HOME:-$HOME/.config}/asl/asl.env` 中覆盖 `ASL_HOME`。

启动：

```bash
"$HOME/.local/bin/asl-launch"
```

也可从应用菜单选择 ASL。首次启动会要求选择中文或 English，中文为默认语言。
启动摘要还会明确询问是否允许 ASL 自动发现和连接。默认 TOFU 授权后即可使用本机根身份、签名设备目录和首次配对绑定；发行包带有链身份与提交配置时才可选执行登记，自付路线可能花费链原生 Gas，摘要会在确认时明确提示。缺少链配置不影响默认配对、群聊和文件传输。授权不会自动添加联系人、加入群组或批准文件传输；拒绝时网络保持暂停。UFW 已启用时，桌面会请求一次受限规则授权；UFW 未启用时安装器和 ASL 都不会擅自启用它。

## 自动联网部署

ASL 客户端不要求 ASL 专用公网节点。首次授权后，客户端通过通用 Mainline
DHT 自动发现对等端；LAN 使用 mDNS 和私网直连；公网优先直连。支持 PCP、
UPnP 或 NAT-PMP 的路由器会自动映射 TCP/QUIC 端口，不需要用户手工配置端口
转发。公共 DHT 参与者会看到本机公网 IP 和端口。路由器不支持映射、处于
CGNAT 或双重 NAT 时，直连可能不可达；志愿中继是可选路径，不是 ASL 固定
服务器。没有在线收件节点托管密文时，文件仍可在双方在线时直接传输，但
离线收件不可用。

可选链锚点才需要真实部署的公共 IdentityRegistry、可验证的链 RPC 和本机
授权的交易提交路径；默认 TOFU 不依赖这些配置。客户端可以包含组织网络的可选
签名 seed；公共 DHT 发现不依赖它。
Ubuntu 上的 Sepolia 部署、配置生成与每设备准入步骤见
[`CHAIN-IDENTITY-DEPLOYMENT-UBUNTU.md`](CHAIN-IDENTITY-DEPLOYMENT-UBUNTU.md)。

部署客户端：

```bash
sha256sum -c asl-client-linux-x86_64-<version>.tar.gz.sha256
tar -xzf asl-client-linux-x86_64-<version>.tar.gz
cd asl-client-linux-x86_64-<version>
./install.sh --install-system-dependencies
"$HOME/.local/bin/asl-launch"
```

首次启动时一次授权自动发现和连接；联系人配对、入群、群聊和文件收发仍分别
按客户端权限授权。缺少 `network_seeds` 不阻止公共 DHT 发现。缺少链身份配置
不影响 TOFU 配对、聊天和文件接收；只有显式启用链锚点的节点才要求对应配置。

连接顺序固定为：直连/自托管 relay → 上次成功 relay → 内置推荐池 → 失败后如实报告，
由双方用户授权并验证新节点。地址变化会重新执行 AutoNAT/DCUtR，但不需要重新邀请。
短码和 PAKE 邀请会自动携带邀请方已验证的 relay 提示，接收方先预约这些提示；
用户不需要查看或填写 AgentId、PeerId、IP、端口或多地址。

## .deb 安装与升级

`.deb` 固定安装到 `/opt/asl`，命令入口位于 `/usr/bin`，桌面和图标位于
标准 XDG 路径，用户级 unit 位于 `/usr/lib/systemd/user/asl-core.service`。
systemd unit 安装但不默认启用。`.deb` 由 APT/DPKG 管理，不使用 tar 包的
自定义前缀安装器。

```bash
sudo apt-get update
sudo apt install ./asl-client_<version>_amd64.deb
```

APT 会声明并安装运行库依赖。升级使用新的 `.deb` 重新执行 `apt install`；
需要系统后台服务时，由目标桌面用户显式启用：

```bash
systemctl --user daemon-reload
systemctl --user enable --now asl-core.service
```

卸载与清除：

```bash
sudo apt remove asl-client
sudo apt purge asl-client
```

`remove` 和 `purge` 不删除用户资料。用户的 `ASL_HOME` 需要单独备份或删除。

## 校验、升级与卸载

验证 tar.gz 或 .deb：

```bash
./verify.sh asl-client-linux-x86_64-<version>.tar.gz
./verify.sh asl-client_<version>_amd64.deb
```

`.sha256` 和包内 `SHA256SUMS` 只证明文件完整性，不证明发布者身份。正式
分发仍应通过独立渠道公布并核对 SHA-256，或在后续发布流程中增加独立签名；
不要只因为包内清单自洽就信任来源不明的压缩包。

tar 安装的升级入口保存在安装前缀的 `libexec/asl/upgrade.sh`：

```bash
"$HOME/.local/libexec/asl/upgrade.sh" \
  asl-client-linux-x86_64-<new-version>.tar.gz
```

升级会重新验证包内容和内部 SHA-256，保留 `ASL_HOME`，原子切换
`lib/asl/releases/current`，并按需要重启已启用的用户服务。

卸载 tar 安装：

```bash
"$HOME/.local/libexec/asl/uninstall.sh"
```

默认保留配置和 `ASL_HOME`。只有明确不需要身份、群组、授权和聊天资料时，
才执行 `--purge-config --purge-data`。

## 离线边界

- 包内包含全部 ASL 可执行文件、桌面文件、图标、默认环境示例、用户
  service、安装/升级/卸载/验证脚本和 SHA-256 清单。
- 使用 `prepare-linux-client-deps.sh` 和 `--apt-deps-dir` 构建的 tar 包还
  包含同版本 Ubuntu、同 CPU 架构的完整 `.deb` 依赖闭包；首次安装不需要
  访问 APT 源。`.deb` 客户端本身仍通过 APT 在线解析系统依赖。
- 图形驱动、桌面会话、输入法和用户资料不属于包内容。
- 不要求用户安装 Rust、编译源码或访问 crates.io。
- 本包验证不替代 Windows/Ubuntu 实机互联、NAT、群聊和文件传输验收。
