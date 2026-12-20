# Requires PowerShell 7 on Windows. The key stays encrypted for this Windows user.
using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.X509Certificates
param(
    [Parameter(Mandatory)][string]$KeyDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$Appx
)
$ErrorActionPreference='Stop'
$null = New-Item -ItemType Directory -Force $KeyDirectory, $OutputDirectory
$keyPath = Join-Path $KeyDirectory 'Ilvaite.dpapi'
$subject = 'CN=Ilvaite Development'
$scope = [DataProtectionScope]::CurrentUser
if (!(Test-Path -LiteralPath $keyPath)) {
    $rsa=[RSA]::Create(3072)
    $req=[CertificateRequest]::new($subject,$rsa,[HashAlgorithmName]::SHA256,[RSASignaturePadding]::Pkcs1)
    $req.CertificateExtensions.Add([X509BasicConstraintsExtension]::new($false,$false,0,$true))
    $req.CertificateExtensions.Add([X509KeyUsageExtension]::new([X509KeyUsageFlags]::DigitalSignature,$true))
    $oids=[OidCollection]::new()
    $null=$oids.Add([Oid]::new('1.3.6.1.5.5.7.3.3'))
    $req.CertificateExtensions.Add([X509EnhancedKeyUsageExtension]::new($oids,$false))
    $cert=$req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1),[DateTimeOffset]::UtcNow.AddYears(2))
    $pfx=$cert.Export([X509ContentType]::Pfx)
    [IO.File]::WriteAllBytes($keyPath,[ProtectedData]::Protect($pfx,$null,$scope))
    $cert.Dispose()
    $rsa.Dispose()
}
$pfx=[ProtectedData]::Unprotect([IO.File]::ReadAllBytes($keyPath),$null,$scope)
$cert=[X509Certificate2]::new($pfx,'',[X509KeyStorageFlags]::EphemeralKeySet)
if ($cert.Subject -ne $subject -or !$cert.HasPrivateKey -or $cert.NotAfter -lt (Get-Date)) { throw "Invalid signing identity" }
[IO.File]::WriteAllBytes((Join-Path $OutputDirectory 'Ilvaite.cer'),$cert.Export([X509ContentType]::Cert))
$cert | Select-Object Subject,Thumbprint,NotAfter
if (!$Appx) { return }
$zip=[IO.Compression.ZipFile]::OpenRead((Resolve-Path $Appx).Path)
try {
    $reader=[IO.StreamReader]::new($zip.GetEntry('AppxManifest.xml').Open())
    [xml]$doc=$reader.ReadToEnd()
    $reader.Dispose()
    $id=$doc.Package.Identity
    $family=$doc.Package.Dependencies.TargetDeviceFamily
    if ($id.Name -ne 'MobileCore.Ilvaite' -or $id.Publisher -ne $subject -or $id.ProcessorArchitecture -ne 'arm' -or
        $family.Name -ne 'Windows.Mobile' -or $family.MinVersion -ne '10.0.15063.0') { throw 'Unexpected phone identity or architecture' }
} finally { $zip.Dispose() }
$tool=Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" | Sort-Object FullName -Descending | Select-Object -First 1
$target=Join-Path $OutputDirectory ("Ilvaite_{0}_ARM.appx" -f $id.Version)
Copy-Item -LiteralPath $Appx -Destination $target
# SignTool needs a file. Use a temporary random password and remove the protected file immediately.
$token=[Convert]::ToHexString([RandomNumberGenerator]::GetBytes(24))
$tmp=Join-Path $KeyDirectory ([guid]::NewGuid().ToString()+'.pfx')
try {
    $key=[X509Certificate2]::new($pfx,'',([X509KeyStorageFlags]::EphemeralKeySet -bor [X509KeyStorageFlags]::Exportable))
    [IO.File]::WriteAllBytes($tmp,$key.Export([X509ContentType]::Pfx,$token))
    & $tool.FullName sign /fd SHA256 /f $tmp /p $token $target
    if ($LASTEXITCODE) { throw 'SignTool signing failed' }
    Get-FileHash $target
} finally {
    if (Test-Path -LiteralPath $tmp) {Remove-Item -LiteralPath $tmp}
}
