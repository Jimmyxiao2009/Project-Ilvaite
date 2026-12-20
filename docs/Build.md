# ARM32 构建和本地签名

从干净目录获取项目并保留两个外部子模块的锁定版本。应用与内核一起提交。

```powershell
git clone --recurse-submodules https://github.com/Jimmyxiao2009/Project-Ilvaite.git
Set-Location Project-Ilvaite
git submodule status
gh workflow run arm.yml -f baseline=true
gh workflow run arm.yml -f baseline=false
```

首次运行构建未修改的 v1.7.4 应用和当时的内核。第二次运行构建 Ilvaite。需要对应仓库的工作流权限。自行构建可在自己的仓库运行相同的工作流。只有第二次的 ARM32 构件用于本地签名。不要混用基线文件。

[工作流](../.github/workflows/arm.yml) 是逐步构建脚本。环境为 Windows Server 2022、VS 2022 v143 C++ UWP ARM、SDK 22621、NuGet、CMake 3.29.6、Rust nightly-2024-02-10 和 rust-src。依赖由 Cargo.lock、packages.config、vcpkg 8d3649ba 及 RxCpp 761b932a 固定。脚本在临时托管机补齐 SDK 26100 缺失的 ARM 库目录映射。实体开发机应直接选择 22621。MSYS2 的 pkgconf 是构建工具。托管镜像和宿主工具更新可能改变二进制，未验证逐字节复现。

```powershell
gh run download <Ilvaite运行编号> -n ARM32 -D staging
$main = Get-ChildItem staging -Recurse -Filter *.appx | Where-Object { $_.FullName -notmatch 'Dependencies' }
if (@($main).Count -ne 1) { throw 'Check main APPX' }
./scripts/Sign-Phone.ps1 -KeyDirectory "$pwd/../private" -OutputDirectory "$pwd/../release" -Appx $main.FullName
Copy-Item -Recurse (Join-Path $main.DirectoryName Dependencies) "$pwd/../release/"
python scripts/audit_appx.py ../release
```

签名脚本使用 Windows PowerShell 7 和 Windows SDK SignTool。开发证书仅用于本机侧载测试，私钥使用当前 Windows 用户的 DPAPI 保护。更新时必须保留同一密钥目录和 Windows 用户，不上传密钥目录。脚本不安装证书或修改信任。Store 上架需使用正式发布身份和平台批准的 VPN 能力。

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
