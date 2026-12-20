# Verify signed APPX contents offline without installing a certificate.
param([Parameter(Mandatory)][string]$Folder)
$ErrorActionPreference = 'Stop'
$main = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path "$Folder/Ilvaite.cer").Path)
foreach ($file in Get-ChildItem -LiteralPath $Folder -Recurse -Filter '*.appx') {
    $zip = [IO.Compression.ZipFile]::OpenRead($file.FullName)
    try {
        $stream = $zip.GetEntry("AppxSignature.p7x").Open()
        $memory = [IO.MemoryStream]::new()
        try { $stream.CopyTo($memory); $sig = $memory.ToArray() }
        finally { $memory.Dispose(); $stream.Dispose() }
        if ([Text.Encoding]::ASCII.GetString($sig,0,4) -ne 'PKCX') { throw 'Invalid APPX signature header' }
        $cms = [System.Security.Cryptography.Pkcs.SignedCms]::new()
        $cms.Decode([byte[]]$sig[4..($sig.Length-1)])
        $cms.CheckSignature($true)
        $cert = $cms.SignerInfos[0].Certificate
        if ($file.Name -like 'Ilvaite_*' -and $cert.Thumbprint -ne $main.Thumbprint) { throw 'Wrong signing key' }
        $stream = $zip.GetEntry("AppxBlockMap.xml").Open()
        try {
            $memory = [IO.MemoryStream]::new()
            $stream.CopyTo($memory)
            $bytes = $memory.ToArray()
            $blockHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
            if (![Convert]::ToHexString($cms.ContentInfo.Content).Contains("4158424D$blockHash")) { throw "Block map not covered by signature" }
            [xml]$map = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)
        } finally { $memory.Dispose(); $stream.Dispose() }
        $buffer = [byte[]]::new(65536)
        $sha = [Security.Cryptography.SHA256]::Create()
        foreach ($item in $map.BlockMap.File) {
            $entry = $zip.GetEntry($item.Name.Replace('\','/'))
            if (!$entry -or $entry.Length -ne [long]$item.Size) { throw "Missing or wrong size: $($item.Name)" }
            $stream = $entry.Open()
            try {
                $left = $entry.Length
                foreach ($block in $item.Block) {
                    $count = [int][Math]::Min([long]65536,$left)
                    $stream.ReadExactly($buffer,0,$count)
                    $digest = $sha.ComputeHash($buffer,0,$count)
                    if ([Convert]::ToBase64String($digest) -ne $block.Hash) { throw "Bad block: $($item.Name)" }
                    $left -= $count
                }
                if ($left) { throw 'Missing block' }
            } finally { $stream.Dispose() }
        }
        $sha.Dispose()
        "PASS $($file.Name) signature and listed blocks, signer $($cert.Thumbprint)"
    } finally { $zip.Dispose() }
}
"Certificate chain trust is device-specific and was not checked."

