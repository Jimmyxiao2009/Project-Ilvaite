# Ilvaite · Windows 10 Mobile

Ilvaite 是面向 Lumia 950 的 ARM32 UWP VPN 客户端。系统最低版本为 10.0.15063.0，主要验证目标为 10.0.15254 系列。R1 提供 AnyTLS v2、VLESS 和 VLESS + TLS。请以 [测试记录](docs/R1.md) 和 Release 附件为准。未完成手机验收。

[下载 1.0.0.4 简体中文 ARM32 预览包](https://github.com/Jimmyxiao2009/Project-Ilvaite/releases/download/r1-subscription.1/Ilvaite-1.0.0.4-ARM32.zip) · [版本记录](https://github.com/Jimmyxiao2009/Project-Ilvaite/releases)

## 使用

1. 仅在测试设备上使用签名包。先核对开发证书指纹及发布文件 SHA256，再按系统侧载流程安装依赖和主包。不要在手机上安装 CI 中的未签名中间包。
2. 首次启动点“打开系统 VPN 设置”，新建连接，提供程序选 Ilvaite，配置名填 `Ilvaite Auto`。无需 Interop Unlock。
3. 系统服务器地址按示例填 `https://github.com/Jimmyxiao2009/Project-Ilvaite`。保存并返回，在首次配置页保持“全局代理”和“动态选择节点”，点“新建”。
4. 在首页点“节点与订阅 → 新建 → 本地分组”，进入分组后用“导入”粘贴分享链接，或用“新建”录入单个节点。使用订阅时直接选“新建 → 订阅”。支持 Base64 链接、SIP008、Surge 节点列表。
5. 回到首页点“连接”，在“选择节点”中搜索并点选节点。VPN 已连接仅表示系统隧道启动，请另外测试网页与 DNS。
6. 将 Ilvaite 固定到开始屏幕。中、宽、大磁贴显示状态和前台采集的转发流量。流量更新间隔至少 30 秒，断开时清除，停止刷新两分钟后过期。磁贴不包含节点、密码或订阅地址。

### 订阅导入与更新

在“节点与订阅 → 新建 → 订阅”粘贴完整网址，点“导入”。系统 VPN 的服务器地址栏请保持首次设置时的内容。已有订阅可点节点页的刷新图标更新。

- 遇到 HTTP 406 时，Ilvaite 自动重试一次以请求兼容的 Base64 链接列表。订阅详情只显示主机名，完整地址仍保存在本机供刷新使用。请妥善保管备份。
- 同组内连接配置完全相同的别名只保留第一项。节点数可能少于订阅中的行数。服务端没有提供用量数据时，界面会隐藏对应字段。
- AnyTLS 订阅支持原生 TCP。即使订阅要求跳过证书校验，客户端仍校验证书，也不会模拟 Chrome 指纹。若导入成功但连接失败，请检查手机时间并向服务方确认 SNI 和证书链。单独粘贴的分享链接仍会拒绝跳过校验的参数。

### 节点填写

- AnyTLS 使用服务器、端口和密码。示例链接为 `anytls://password@vpn.example:443/?sni=vpn.example#Office`。密码中的特殊字符使用百分号编码。
- VLESS 使用服务器、端口和 UUID。示例链接为 `vless://66df3775-487f-4011-bf3e-c05dbc81b2a8@vpn.example:443?type=tcp&encryption=none&security=tls&sni=vpn.example#Office`。手动添加默认开启 TLS。明文模式会暴露 UUID 和应用数据，仅适合隔离测试。暂不支持 REALITY、Vision、XUDP、VLESS WebSocket 或指纹模拟。
- 示例参数须换成自己的节点。TLS 需要有效的证书和匹配的域名，遇到报错请检查手机日期、根证书和服务端证书链。请勿公开密码、UUID 或订阅地址。

[构建与签名](docs/Build.md) · [兼容性、协议矩阵和测试](docs/R1.md) · [上游说明](docs/Upstream.md)

## 来源与许可

基于 [YtFlowApp v1.7.4](https://github.com/YtFlow/YtFlowApp/releases/tag/v1.7.4)，提交 `b49c16ef6bcaac48c5eca0191414a4578349cab9`，保留 [GPL-3.0](LICENSE.txt) 及上游版权声明。原始 [YtFlowCore](https://github.com/YtFlow/YtFlowCore) 提交 `fba672659388f46cadcff213a4cbb77834642cba` 已纳入 Core 目录，保留 [Apache-2.0](Core/LICENSE)。本项目修改了内核插件、配置和客户端。变更见 Git 历史。参考 [AnyTLS 协议](https://github.com/anytls/anytls-go/blob/main/docs/protocol.md) 和 [sing UoT](https://github.com/SagerNet/sing/blob/main/common/uot/protocol.go)。测试服务端独立下载，不随客户端分发。
