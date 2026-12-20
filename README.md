# Ilvaite · Windows 10 Mobile

Ilvaite 是面向 Lumia 950 的 ARM32 UWP VPN 客户端。系统最低版本为 10.0.15063.0，主要验证目标为 10.0.15254 系列。R1 首个增量聚焦 AnyTLS v2。请以 [测试记录](docs/R1.md) 和 Release 附件为准。未完成手机验收。

## 使用

1. 仅在测试设备上使用签名包。先核对开发证书指纹及发布文件 SHA256，再按系统侧载流程安装依赖和主包。不要在手机上安装 CI 中的未签名中间包。
2. 在系统 VPN 设置中将提供程序选为 Ilvaite，配置名填写 `Ilvaite Auto`。保留原生 VPN 插件，不需要 Interop Unlock。
3. 在 Library 的节点组中导入 `anytls://password@vpn.example:443/?sni=vpn.example#Office`，或选择 AnyTLS 模板填写服务器和密码，再编辑端口、SNI 和 ALPN。示例域名须换成自己的服务器。密码中的特殊字符使用百分号编码。支持 Base64 链接订阅。
4. 创建使用动态出站的配置，选定节点后从首页连接。AnyTLS 强制验证服务器证书。手机根证书库过旧时，先检查设备时间和服务端完整证书链。
5. 将 Ilvaite 固定到开始屏幕。中、宽、大磁贴显示状态和前台采集的转发流量。流量更新间隔至少 30 秒，断开时清除，停止刷新两分钟后过期。磁贴不包含节点、密码或订阅地址。

[构建与签名](docs/Build.md) · [兼容性、协议矩阵和测试](docs/R1.md) · [上游说明](docs/Upstream.md)

## 来源与许可

基于 [YtFlowApp v1.7.4](https://github.com/YtFlow/YtFlowApp/releases/tag/v1.7.4)，提交 `b49c16ef6bcaac48c5eca0191414a4578349cab9`，保留 [GPL-3.0](LICENSE.txt) 及上游版权声明。原始 [YtFlowCore](https://github.com/YtFlow/YtFlowCore) 提交 `fba672659388f46cadcff213a4cbb77834642cba` 已纳入 Core 目录，保留 [Apache-2.0](Core/LICENSE)。本项目修改了内核插件、配置和客户端。变更见 Git 历史。参考 [AnyTLS 协议](https://github.com/anytls/anytls-go/blob/main/docs/protocol.md) 和 [sing UoT](https://github.com/SagerNet/sing/blob/main/common/uot/protocol.go)。测试服务端独立下载，不随客户端分发。
