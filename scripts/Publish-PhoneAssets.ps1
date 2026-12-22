# Publish only the signed main package and its public certificate from an existing ZIP.
# No signing key or account-specific configuration is needed on the runner.
param(
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$')][string]$Repository,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9._-]*$')][string]$Tag,
    [string]$LocalZip,
    [switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'

function Get-PhoneRelease {
    $result = gh api "repos/$Repository/releases/tags/$Tag"
    if ($LASTEXITCODE) { throw 'Cannot read published release' }
    $release = $result | ConvertFrom-Json
    if ($release.draft -or $release.tag_name -cne $Tag) { throw 'Unexpected release' }
    return $release
}

function Test-PhoneAsset($Asset, $Path) {
    return ($Asset.state -eq 'uploaded' -and $Asset.size -eq (Get-Item -LiteralPath $Path).Length -and
        $Asset.digest -eq "sha256:$((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash)")
}

$release = Get-PhoneRelease
$archives = @($release.assets | Where-Object name -cmatch '^Ilvaite-(\d+\.){3}\d+-ARM32\.zip$')
if ($archives.Count -ne 1) { throw 'Expected exactly one Ilvaite ARM32 release ZIP' }
$archive = $archives[0]
$version = $archive.name.Split('-')[1]
$names = @("Ilvaite_$($version)_ARM.appx", 'Ilvaite.cer')
$work = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString()))
try {
    if (!$LocalZip) {
        gh release download $Tag --repo $Repository --pattern $archive.name --dir $work.FullName
        if ($LASTEXITCODE) { throw 'ZIP download failed' }
        $LocalZip = Join-Path $work.FullName $archive.name
    }
    if (!(Test-PhoneAsset $archive $LocalZip)) { throw 'ZIP digest or size mismatch' }
    $zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $LocalZip).Path)
    try {
        foreach ($name in $names) {
            $entries = @($zip.Entries | Where-Object FullName -ceq $name)
            if ($entries.Count -ne 1) { throw "Missing or ambiguous $name" }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entries[0], (Join-Path $work.FullName $name))
        }
    } finally { $zip.Dispose() }

    $cer = Join-Path $work.FullName 'Ilvaite.cer'
    if ([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($cer) -ne 'Cert') {
        throw 'Expected a public DER certificate'
    }
    $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($cer)
    if ($cert.HasPrivateKey -or $cert.Thumbprint -ne '897D13D918617CCB7B053A9DECC4065A585B0391' -or
        [Convert]::ToBase64String($cert.RawData) -cne [Convert]::ToBase64String([IO.File]::ReadAllBytes($cer))) {
        throw 'Unexpected signing certificate'
    }
    & "$PSScriptRoot/Verify-Phone.ps1" -Folder $work.FullName

    $missing = @()
    foreach ($name in $names) {
        $file = Join-Path $work.FullName $name
        $existing = $release.assets | Where-Object name -eq $name
        if (!$existing) { $missing += $file }
        elseif (!(Test-PhoneAsset $existing $file)) { throw "Refusing to replace different asset $name" }
        Write-Output "$name $((Get-FileHash -LiteralPath $file).Hash)"
    }
    if ($CheckOnly) { return }
    if ($missing.Count) {
        gh release upload $Tag --repo $Repository @missing
        if ($LASTEXITCODE) { throw 'Release upload failed' }
    }
    $updated = Get-PhoneRelease
    if ($updated.id -ne $release.id -or !($updated.assets | Where-Object digest -eq $archive.digest)) {
        throw 'Release changed during upload'
    }
    foreach ($name in $names) {
        $asset = $updated.assets | Where-Object name -ceq $name
        if (!(Test-PhoneAsset $asset (Join-Path $work.FullName $name))) { throw "Verification failed for $name" }
        Write-Output $asset.browser_download_url
    }
} finally {
    foreach ($name in ($names + $archive.name)) {
        $path = Join-Path $work.FullName $name
        if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path }
    }
    Remove-Item -LiteralPath $work.FullName
}
