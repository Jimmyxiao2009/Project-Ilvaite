# Rebuild the unsigned MSBuild layout with the exact libraries used for linking.
param(
    [Parameter(Mandatory)][string]$Appx,
    [Parameter(Mandatory)][string]$RuntimeDirectory,
    [Parameter(Mandatory)][string]$Stage
)
$ErrorActionPreference = 'Stop'
$main = (Resolve-Path -LiteralPath $Appx).Path
$runtime = (Resolve-Path -LiteralPath $RuntimeDirectory).Path
$root = Split-Path $PSScriptRoot
$folder = New-Item -ItemType Directory -Path $Stage
$tool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\makeappx.exe" |
    Sort-Object FullName -Descending | Select-Object -First 1
$layout = Join-Path $folder.FullName 'layout'
& $tool.FullName unpack /p $main /d $layout /o | Out-File "$Stage/unpack.log"
if ($LASTEXITCODE) { Get-Content "$Stage/unpack.log" -Tail 10; throw 'Unpack failed' }
[xml]$xml = Get-Content -Raw "$layout/AppxManifest.xml"
if ($xml.Package.Identity.Name -ne 'MobileCore.Ilvaite' -or
    $xml.Package.Identity.ProcessorArchitecture -ne 'arm' -or
    (Test-Path "$layout/AppxSignature.p7x")) { throw 'Expected unsigned Ilvaite ARM package' }
foreach ($item in 'AppxBlockMap.xml','[Content_Types].xml') {
    $file = Join-Path $layout $item
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
}
$libs = @('libcrypto-3-arm.dll','libssl-3-arm.dll')
foreach ($name in $libs) {
    Copy-Item -LiteralPath (Join-Path $runtime $name) -Destination $layout -Force
}
Copy-Item "$runtime/copyright" "$layout/OpenSSL-LICENSE.txt" -Force
Copy-Item "$root/LICENSE.txt" "$layout/GPL-3.0.txt" -Force
$ca = New-Item -ItemType Directory -Force "$layout/CA"
foreach ($file in 'cacert.pem','NOTICE.txt','MPL-2.0.txt') {
    Copy-Item -LiteralPath "$root/Core/ca/$file" -Destination $ca.FullName
}
if ((Get-FileHash "$layout/CA/cacert.pem").Hash -ne 'e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12') { throw 'CA bundle digest mismatch' }
Copy-Item "$root/Core/yaml-rust-LICENSE.txt" "$layout/yaml-rust-LICENSE.txt" -Force
Copy-Item "$root/Core/LICENSE" "$layout/Apache-2.0.txt" -Force
$packed = Join-Path $folder.FullName 'Ilvaite.appx'
& $tool.FullName pack /d $layout /p $packed /o | Out-File "$Stage/pack.log"
if ($LASTEXITCODE) { Get-Content "$Stage/pack.log" -Tail 10; throw 'Packaging failed' }
$zip = [IO.Compression.ZipFile]::OpenRead($packed)
try {
    foreach ($name in ($libs + @('YtFlowApp.exe','YtFlowVpnTask.dll','OpenSSL-LICENSE.txt'))) {
        $entry = $zip.GetEntry($name)
        if (!$entry) { throw "Missing $name" }
        $stream = $entry.Open()
        try {
            if ((Get-FileHash -InputStream $stream).Hash -ne (Get-FileHash "$layout/$name").Hash) {
                throw "Content mismatch for $name"
            }
        } finally { $stream.Dispose() }
    }
} finally { $zip.Dispose() }
Write-Output $packed
