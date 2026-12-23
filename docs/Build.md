# ARM32 构建和本地签名

从干净目录获取项目并保留两个外部子模块的锁定版本。应用与内核一起提交。

```powershell
git clone --recurse-submodules https://github.com/Jimmyxiao2009/Project-Ilvaite.git
Set-Location Project-Ilvaite
git switch ilvaite-r2
# 仅复核 2.0.0.6 时可固定源码
# git checkout --detach 5f7eba11465233569bf24e6409855a0408296510
git submodule update --init --recursive
git submodule status
gh workflow run arm.yml -f baseline=true
gh workflow run arm.yml --ref ilvaite-r2 -f baseline=false
gh workflow run tests.yml --ref ilvaite-r2
```

首次运行构建未修改的 v1.7.4 应用和当时的内核。第二次运行构建 Ilvaite。需要对应仓库的工作流权限。自行构建可在自己的仓库运行相同的工作流。只有第二次的 ARM32 构件用于本地签名。不要混用基线文件。

[工作流](../.github/workflows/arm.yml) 是逐步构建脚本。环境为 Windows Server 2022、VS 2022 v143 C++ UWP ARM、SDK 22621、NuGet、CMake 3.29.6、Rust nightly-2024-02-10 和 rust-src。依赖由 Cargo.lock、packages.config、vcpkg 8d3649ba 及 RxCpp 761b932a 固定。脚本在临时托管机补齐 SDK 26100 缺失的 ARM 库目录映射。实体开发机应直接选择 22621。MSYS2 的 pkgconf 是构建工具。托管镜像和宿主工具更新可能改变二进制，未验证逐字节复现。

```powershell
gh run download <Ilvaite运行编号> -n ARM32 -D staging
$main = Get-ChildItem staging -Recurse -Filter *.appx | Where-Object { $_.FullName -notmatch 'Dependencies' }
if (@($main).Count -ne 1) { throw 'Check main APPX' }
./scripts/Sign-Phone.ps1 -KeyDirectory "$pwd/../private" -OutputDirectory "$pwd/../release" -Appx $main.FullName
New-Item -ItemType Directory -Force ../release/Dependencies
Copy-Item (Join-Path $main.DirectoryName 'Dependencies/ARM/*.appx') ../release/Dependencies/
./scripts/Verify-Phone.ps1 -Folder ../release
python scripts/audit_appx.py ../release
```

签名脚本使用 Windows PowerShell 7 和 Windows SDK SignTool。开发证书仅用于本机侧载测试，私钥使用当前 Windows 用户的 DPAPI 保护。更新时必须保留同一密钥目录和 Windows 用户，不上传密钥目录。脚本不安装证书或修改信任。Store 上架需使用正式发布身份和平台批准的 VPN 能力。

## 发布手机附件

每版保留完整的 Ilvaite-版本号-ARM32.zip，另提供 Ilvaite_版本号_ARM.appx 和 Ilvaite.cer 两个独立下载。完整包内的主包和公开证书放在 ZIP 根目录。先将 ZIP 上传到草稿，再发布 Release 或预发布版。用维护者账号发布后，phone-assets.yml 自动验证 ZIP 的 SHA-256、主包签名、文件块和证书指纹，并补齐两个附件。工作流无需签名私钥。

如果发布使用了 GitHub Actions 的默认令牌或附件上传晚于发布事件，请手动运行以下命令。将标签替换为目标版本。已有同名文件必须与包内文件一致。更换开发证书时需先核实并更新 Publish-PhoneAssets.ps1 中的指纹。

~~~powershell
gh workflow run phone-assets.yml -f tag=r1-routing.1
~~~

## 复测

在应用根目录以外的空目录运行独立测试，避免应用的 build-std 配置影响测试。使用 Windows x64 Rust 1.78 nightly 和 Python 3.10 以上。将 $repo 设为源码绝对路径。

```powershell
gh release download v0.0.13 -R anytls/anytls-go -p '*windows_amd64.zip'
$zip = 'anytls_0.0.13_windows_amd64.zip'
if ((Get-FileHash $zip).Hash -ne 'D64996E745AC00F4BBA0058163777E5DC70BC38224D836AE445CA493A2FB6C77') { throw 'Reference checksum' }
Expand-Archive $zip -DestinationPath ref
$env:CARGO_TARGET_DIR = "$pwd/target"
cargo +nightly-2024-02-10 test --locked --manifest-path "$repo/tests/anytls/Cargo.toml"
cargo +nightly-2024-02-10 build --locked --manifest-path "$repo/tests/anytls/Cargo.toml"
python "$repo/tests/anytls/interop.py" ./ref/anytls-server.exe ./target/debug/ilvaite-interop.exe
```

脚本只在本机回环地址开端口。错误密码场景预期 Rust 子进程返回 1，上层脚本会检查其退出状态。内核和配置单测见 [Core tests](../.github/workflows/tests.yml)。


## r1-anytls.1 的打包记录

预发布包使用 890130d 的 ARM32 构建产物，另从运行 50654616403 的 OpenSSL-ARM 构件获取同一缓存的两份 DLL 和 copyright。该运行导出依赖后主动取消。aa47d70 尝试用项目条目引入 DLL，MSBuild 仍会遗漏文件。当前工作流调用 scripts/Pack-Phone.ps1 重新打包并校验载荷，直接调用 MSBuild 不足以生成完整包。若要从原始构件复现本次组包，在干净的独立目录中使用以下步骤。GitHub 构件有保留期限，到期后需重新运行工作流。签名私钥不公开，换用自己的开发身份重新签名会改变文件摘要。

~~~powershell
gh run download 50652979499 -n ARM32 -D staging
gh run download 50654616403 -n OpenSSL-ARM -D runtime
$original = Get-ChildItem staging/*/*.appx
New-Item -Type Directory layout
tar -xf $original.FullName -C layout
Remove-Item -LiteralPath 'layout/AppxBlockMap.xml','layout/[Content_Types].xml'
Copy-Item runtime/*.dll layout
Copy-Item runtime/copyright layout/OpenSSL-LICENSE.txt
Copy-Item LICENSE.txt layout/GPL-3.0.txt
Copy-Item Core/LICENSE layout/Apache-2.0.txt
MakeAppx.exe pack /d layout /p Ilvaite.appx
./scripts/Sign-Phone.ps1 -KeyDirectory "$pwd/../private" -OutputDirectory "$pwd/../release" -Appx "$pwd/Ilvaite.appx"
New-Item -Type Directory ../release/Dependencies -Force
Copy-Item staging/*/Dependencies/ARM/*.appx ../release/Dependencies/
python scripts/audit_appx.py ../release
~~~

## 中文版及后续预览版

运行 gh 时显式指定 -R Jimmyxiao2009/Project-Ilvaite。以下各版本均使用各自工作流中已通过 MakeAppx 重打包的 ARM32 构件。选择与版本对应的提交检出并按本页开头步骤签名。签名验证使用 Windows PowerShell 7.4 及以上版本，检查 CMS、签名中的块映射摘要、块哈希和主包证书。另用 audit_appx.py 检查体系结构、包清单和依赖。手机上的证书信任仍需实机验证。

| 版本 | 源码 | ARM32 运行号 | 分发 ZIP SHA256 |
| --- | --- | --- | --- |
| 1.0.0.2 | 332e831 | 50691624211 | 0A6B75CE00183FC5E07392521AABB8B5A4B72CEB59E6260662F8F1CE4788C8FF |
| 1.0.0.3 | fa21571 | 50692353380 | 2843520F25815177E1B6CFD9FAB6FCAFD7ACA0C601163B166E70DAB8A48D9426 |
| 1.0.0.4 | 08721da | 50731570840 | 565D68D1F2AD49E26500464FFF7EB02EB2F7E56D5C8C0B1157326EBE6DCB9577 |
| 1.0.0.5 | d56e98c | 50740231519 | 00112188D61DE6E5A80FF788B81F56041190F343378C677D772407B52DD7E7F1 |
| 1.0.0.6 | bc4dbad | 50798250668 | D5A39CD66A18C977B52B526375CAA2C3830E59C6E04F7A3E06667C9C5BBB1B56 |
| 1.0.0.7 | 495cb5f | 50810752831 | EE265B7044C38792DF3BE3C51AC942C06B0E5A6091F1F7CEABE31B683040A33A |
| 1.0.0.8 | d5ecf44 | 50820705286 | 1E6908273CA87399EE49EBD137769DC0219A397B86284538B6E7431A553ACBFC |
| 1.0.0.9 | e8d05ba | 50870240077 | D17F466386E628B815EE88772EFC1F0EF3F122D9835DD87C4E3273FB0574D3FE |
| 1.0.0.10 | 4cb0275 | 51050028030 | 95EC6723F877A0A4538810C516108879F101E1DA249C709E5434C559482BC77C |
| 1.0.0.11 | 5fe1ba3 | 51071367463 | 9AFB77ED4EEC5A7A5C0CF035C77CF376A30B6A4E651443B789A68188525ABD7A |

独立的验证工具、完整出站测试和本文档在后续提交中提供，请使用 ilvaite-r1 分支的测试脚本。测试工具不会打入手机包。桌面参考端为 Xray-core 26.11.9。Windows 脚本以 Python 提供 TCP 和 TLS 通道，测试生产代码中的 VLESS 编解码。使用独立虚拟环境，运行时仅对回环地址开放临时端口。固定服务端校验值后再解压执行。

~~~powershell
gh release download v26.11.9 -R XTLS/Xray-core -p Xray-windows-64.zip
if ((Get-FileHash Xray-windows-64.zip).Hash -ne '1262522266337B824F07BEB8E1375786B437683B3890105469088F8E17E0A69D') { throw 'Xray checksum' }
Expand-Archive Xray-windows-64.zip -DestinationPath xray-ref
python -m venv test-env
./test-env/Scripts/python.exe -m pip install cryptography==46.0.3
$env:CARGO_TARGET_DIR = "$pwd/target"
cargo +nightly-2024-02-10 build --locked --manifest-path "$repo/tests/anytls/Cargo.toml" --bin vless-probe
./test-env/Scripts/python.exe -B "$repo/tests/anytls/vless_interop.py" ./xray-ref/xray.exe ./target/debug/vless-probe.exe
~~~

Linux 测试由 [Core tests](../.github/workflows/tests.yml) 驱动。测试先编译原生测试程序，再启动 Xray 和 TCP 回显、UDP DNS 端口。native_vless.rs 通过生产 VlessOutbound、SslStreamFactory 和 CompatStream 收发数据，底层测试套接字只能连接 127.0.0.1。临时测试根只在测试进程中指定。未调用 UWP VPN、WinRT 证书库、蜂窝调制解调器或手机电源管理。

## 1.0.0.5 AnyTLS 互操作复测

在本版提交 `d56e98c` 或后续分支执行以下命令。测试脚本和工作流不会编入 APPX。

~~~powershell
gh workflow run tests.yml -R Jimmyxiao2009/Project-Ilvaite --ref ilvaite-r1
~~~

参照 [tests.yml](../.github/workflows/tests.yml) 的最后两步可在 Linux x64 重现。预先编译两个集成测试，创建 Python 测试环境。参考服务端 anytls-go 固定到 `9666872946857b50a74fdb692896d77b53773cb2`，仅将默认空 SAN 证书的生成替换为加载临时 localhost 证书，未改协议逻辑。Python 只负责测试进程、证书、TCP 回显和 UDP DNS。Rust 测试进程通过 SSL_CERT_FILE 使用临时测试信任，系统信任库保持不变。仅使用回环地址和合成订阅。

构建前可用 `Get-FileHash Core/ytflow/assets/country.mmdb` 核对 [GeoIP 数据摘要](../Core/ytflow/assets/country.md)。手机不需要另外下载国家数据库。

## 1.0.0.11 规则分流回归

在 Core 目录的 Linux x64 环境执行下列命令。前两项检查路由配置生成与分流判断。DNS 用例使用模拟解析器，无需外部节点。完整协议和界面回归按 tests.yml 运行。

~~~sh
cargo test --locked --target x86_64-unknown-linux-gnu -p ytflow --features plugins --lib config::plugin::switch::phone_tests
cargo test --locked --target x86_64-unknown-linux-gnu -p ytflow --features plugins --lib plugin::rule_dispatcher
python3 ../tests/phone_xaml.py
~~~

## 1.0.0.10 手机界面回归

应用提交为 `4cb0275`。按 tests.yml 的 phone-ui 任务编译并运行 tests/phone_ui.cpp，再运行 tests/phone_xaml.py。安全区域测试覆盖 320、360、384 和 414 有效像素宽度、顶部状态栏、底部或左右侧导航栏、已经缩进的窗口与空可见区域。XAML 检查包含 Pivot、节点列表的限制高度来源、路由及测速控件、窗口事件的注册与撤销。上述检查不能检测 XAML 的实际像素布局。

可选检查使用 Windows 10 SDK 15063 和 .NET Framework 4.8 的 C# 编译器，只核对 PhoneContracts.cs 涉及的平台成员是否存在。无需运行生成的 DLL。

~~~powershell
$fx = "$env:WINDIR/Microsoft.NET/Framework64/v4.0.30319"
$metadata = "${env:ProgramFiles(x86)}/Windows Kits/10/UnionMetadata/10.0.15063.0/Windows.winmd"
& "$fx/csc.exe" /nologo /target:library /r:"$metadata" /r:"$fx/System.Runtime.dll" /r:"$fx/System.Runtime.WindowsRuntime.dll" /r:"$fx/System.Runtime.WindowsRuntime.UI.Xaml.dll" /r:"$fx/System.Runtime.InteropServices.WindowsRuntime.dll" /out:..\PhoneContracts.dll tests\PhoneContracts.cs
~~~

## 1.0.0.9 证书与单节点检查

按照 .github/workflows/tests.yml 使用 Linux x64 重放。测试通过临时数据库解码合成订阅。anytls-go 使用带 localhost 主机名的测试证书，以独立的本地读取器代替 Windows LocalSettings。错误证书绑定下调用 probe_current 应当返回失败且保留新证书供核对，认证数据不得发出。再将正确证书置于第二个槽位，复测主机名不匹配、错误密码、TCP 和 UDP DNS。Xray 的 --native-ss 用例从混合订阅选出 AES-128-GCM，分块发送 70000 字节，UDP 发包后驱动底层套接字发送队列。测试证书的 Subject 相同但密钥不同，必须观察到独立复验和主机名验证。

## 1.0.0.8 YAML 导入复测

使用应用提交 `d5ecf44` 的 tests.yml 运行合成样例。检查 `mixed_feed_preserves_hints_and_transport`、`invalid_and_ambiguous_yaml_rejected` 与 `PASS YAML AnyTLS preferences reach the selected proxy`。第二轮参考端使用 YAML、显式 SNI 和 ALPN。库测试包含混合 SS 节点和别名去重。沿用下一节的安装包检查命令，将版本号改为 1.0.0.8。核对 APPX 中的 yaml-rust-LICENSE.txt 与 Core 目录下的原文件。

手机端可把 clash.rs 的合成混合样例单独粘贴到本地分组，预期得到两个节点。确认两次导入不会重复添加。检查节点编辑器的 SNI、ALPN 和首页策略说明。样例指向回环地址，仅供解析测试。真实联网须使用自己的可信服务端。请勿将真实订阅提交到仓库或 CI。

## 1.0.0.7 无文件绑定复测

应用源码提交为 `495cb5f`。解压发行包后，可在包含本节说明的分支上用 Python 3.10 或以上执行以下检查。最后一条脚本读取 PE 导入、延迟导入和导出目录，核对随包 OpenSSL 的符号名称。它不检查系统 API 是否可运行。

~~~powershell
python scripts/audit_appx.py ../Ilvaite-1.0.0.7
./scripts/Verify-Phone.ps1 -Folder ../Ilvaite-1.0.0.7
python tests/phone_openssl.py ../Ilvaite-1.0.0.7/Ilvaite_1.0.0.7_ARM.appx
~~~

按 tests.yml 执行协议测试。检查第二轮 anytls-go 测试输出是否包含 `PASS rejected certificate review RPC, selection isolation and capture`。客户端从 OpenSSL 拒绝的连接通过 observed_leaf 取出 DER，和参考服务端文件比较后写入临时目录。后续用这份 DER 模拟手机本机设置，验证实际出站。下方桌面测试可单独检查 WinRT API。

手机测试需用可核对指纹的自签名服务端。按 README 操作，分别测试取消、核对绑定、重启后读取和移除。确认未授权时没有 AnyTLS 认证数据发出，确认绑定后服务端换证会被拒绝。未在真机验证。

## 1.0.0.6 自签名证书复测

在 Linux 上按上文运行 tests.yml。脚本分别运行默认信任及单独绑定模式。后一种测试的 SSL_CERT_FILE 仅包含另一张证书，以验证错误 18 及本地绑定的效果。使用独立测试数据库，证书和密钥随临时目录清理。

Windows 桌面可用以下命令检查手机端用到的 WinRT 证书和指纹 API。需要 .NET Framework 4.8 及 15063 SDK，未启动应用或修改信任库。

~~~powershell
$fx = "$env:WINDIR/Microsoft.NET/Framework64/v4.0.30319"
$metadata = "${env:ProgramFiles(x86)}/Windows Kits/10/UnionMetadata/10.0.15063.0/Windows.winmd"
& "$fx/csc.exe" /nologo /r:"$metadata" /r:"$fx/System.Runtime.dll" /r:"$fx/System.Runtime.WindowsRuntime.dll" /out:..\CertificateTest.exe tests\anytls\CertificateTest.cs
if ($LASTEXITCODE) { throw 'Certificate test compilation failed' }
../CertificateTest.exe
~~~

## R2 的 CA 数据更新和设备依赖检查

签名后运行 `python -B tests/phone_runtime.py ../release`，检查 VCLibs 与 OpenSSL 命名导入、内置证书数据及随包许可。独立测试和设备验证见 [R2](R2.md)。R2 签名包以对应的 r2-preview.1、r2-preview.3、r2-preview.4 或 r2-preview.5 标签为准，按上文命令构建时可在自己的分支签出对应标签。

更新公共信任库由维护者完成。在 [curl CA Extract](https://curl.se/docs/caextract.html) 选择新版快照，核对发布 SHA-256、来源与变更列表，保留 PEM 原始字节和 MPL 许可。替换 Core/ca/cacert.pem 并同步更新 Core/ca/NOTICE.txt、Core/ytflow/src/plugin/tls/mod.rs 的摘要与预期数量、scripts/Pack-Phone.ps1 和 tests/phone_runtime.py 的摘要。运行两个工作流、重新签名并验证安装包后发布。手机通过正常签名升级取得更新。订阅数据不应加入信任库。

## 2.0.0.5 混合订阅回归测试

在 Linux x64 上按 .github/workflows/tests.yml 的 core 任务准备工具链及参考端。任务把 tests/anytls/native_anytls.rs 复制到 ytflow-app-util 的集成测试目录，使用锁定的 Rust 依赖。anytls-go 参考服务端只调整命令行入口的证书来源，提供带 localhost 主机名的测试证书。保持测试脚本和 Rust 测试文件版本一致。要重跑关闭首选服务器后重启测试的场景，请使用 326ace2 的两份测试文件，应用与内核源码同 2.0.0.5。

~~~sh
cd Core
/tmp/xray-tests/bin/python ../tests/anytls/native_anytls.py /tmp/anytls-server
~~~

解压相邻两版签名包后，在仓库根目录检查打包结果。除首页和升级标识外，还要在编译后的资源中找到订阅提示与批量核对控件，并在应用程序中找到两条 RPC 命令。

~~~powershell
python -B tests/phone_xaml.py
python -B tests/phone_runtime.py ../Ilvaite-2.0.0.5
python -B tests/phone_home_package.py ../Ilvaite-2.0.0.4 ../Ilvaite-2.0.0.5
~~~

## 2.0.0.4 首页回归测试

在 2.0.0.4 工作树的根目录执行以下命令。C++ 测试覆盖本地页面和用户操作，Python 静态检查覆盖首页布局与系统连接状态读取的移除。保留断言。

~~~sh
g++ -std=c++17 -Wall -Wextra -Werror tests/phone_status.cpp -o /tmp/phone-status
/tmp/phone-status
python3 tests/phone_xaml.py
~~~

将两份签名 ZIP 分别解压到独立目录。按上文验证签名，核对两个版本的应用及设备标识、依赖、证书和打包后的提示文本。

~~~powershell
python -B tests/phone_home_package.py ../Ilvaite-2.0.0.3 ../Ilvaite-2.0.0.4
~~~

## 2.0.0.3 首页回归测试（历史版本）

以下命令使用对应版本及其补充测试，当前分支的测试已随首页逻辑更新。

Linux 在仓库根目录执行以下命令，使用仓库固定的 RxCpp 提交。运行时请保留 C++ 断言。

~~~sh
git submodule update --init RxCpp
g++ -std=c++17 -pthread -I RxCpp/Rx/v2/src tests/phone_status.cpp -o /tmp/phone-status
/tmp/phone-status
python3 tests/phone_xaml.py
~~~

在包含 [补充测试](https://github.com/Jimmyxiao2009/Project-Ilvaite/commit/efbfbee15b5cd3666bab42b8dc234e29dff30134) 的工作树中，将两版完整 ZIP 分别解压到独立目录。先按上文校验签名，再运行以下检查。脚本对比包标识、手机产品 ID、证书、系统和依赖声明，并查找编译后资源中的首页控件及程序中的加载提示。真实升级与界面显示仍需在手机上验证。

~~~powershell
python -B tests/phone_home_package.py ../Ilvaite-2.0.0.1 ../Ilvaite-2.0.0.3
~~~

## 2.0.0.6 回归

本次 ARM32 与核心流水线使用提交 5f7eba1。bb98b2c 仅增加 Windows Xray 测试，可用该版 tests.yml 重放两平台回归。Windows 作业编译 MSVC 测试、Rust 协议测试程序和固定提交的 anytls-go，校验 Xray ZIP 的 SHA-256 后在回环上运行。Linux 作业先运行带 plugins 的两个库测试，再运行 native_vless 和 native_anytls。后者的 --native-ss 夹具现在会依次验证 SS 路由、VLESS、Trojan、VMess。混合 AnyTLS 测试还检查了负载均衡和 UDP。无需提供真实订阅。

签名后执行以下检查，参数是解压的上版和新版目录。脚本核对包身份、PhoneProductId、最低系统、依赖声明和 CER。请将签名私钥仅保存在原签名账户。
```powershell
python tests/phone_home_package.py ../Ilvaite-2.0.0.5 ../Ilvaite-2.0.0.6
python tests/phone_runtime.py ../Ilvaite-2.0.0.6
python tests/phone_openssl.py ../Ilvaite-2.0.0.6/Ilvaite_2.0.0.6_ARM.appx
```
