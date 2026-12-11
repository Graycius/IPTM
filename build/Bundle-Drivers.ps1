$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$dest = Join-Path (Get-Location) 'package\drivers'
New-Item -ItemType Directory -Force $dest | Out-Null
$manifest = @()
function Get-VerifiedFile($url,$name,$hash) {
  $p = Join-Path $dest $name
  Invoke-WebRequest -Uri $url -OutFile $p
  if ((Get-FileHash $p -Algorithm SHA256).Hash.ToLower() -ne $hash) { Remove-Item $p; throw "Hash mismatch: $name" }
  return $p
}
$base = 'https://github.com/OpenSC/OpenSC/releases/download/0.27.1/'
$name = 'OpenSC-0.27.1-Light_x64.msi'
$hash = '2df6fb9078c5a6fc97d221f111158cb3f887e1e3c2dbb6892f58455a7015b5b8'
$p = Get-VerifiedFile ($base+$name) $name $hash
$s = Get-AuthenticodeSignature -LiteralPath $p
if ($s.Status -ne 'Valid') { throw 'OpenSC Authenticode verification failed' }
$null = Get-VerifiedFile ($base+'opensc-0.27.1.tar.gz') 'opensc-0.27.1.tar.gz' '976f4a23eaf3397a1a2c3a7aac80bf971a8c3d829c9a79f06145bfaeeae5eca7'
$manifest += @{name='OpenSC 0.27.1 Light x64';file=$name;sha256=$hash;signer=$s.SignerCertificate.Subject;source=$base+$name}
# Add the full OpenSC variants (more card drivers than Light); verify publisher and official release digest.
$release = Invoke-RestMethod 'https://api.github.com/repos/OpenSC/OpenSC/releases/tags/0.27.1'
foreach ($arch in @('x64','x86')) {
  $full = "OpenSC-0.27.1_$arch.msi"
  $asset = @($release.assets | Where-Object { $_.name -eq $full })
  if ($asset.Count -ne 1 -or $asset[0].digest -notmatch '^sha256:[0-9a-f]{64} fail closed on invalid/missing publisher signature.
$yb = 'https://developers.yubico.com/yubico-piv-tool/Releases/'
$yn = 'yubico-piv-tool-2.7.3-win64.msi'
$ys = 'yubico-piv-tool-2.7.3.tar.gz'
try {
  Invoke-WebRequest -Uri ($yb+$yn) -OutFile (Join-Path $dest $yn)
  $sig = Get-AuthenticodeSignature -LiteralPath (Join-Path $dest $yn)
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(^|,\s*)(O|CN)=Yubico(\s|,|$)') { throw 'Yubico publisher not verified' }
  Invoke-WebRequest -Uri ($yb+$ys) -OutFile (Join-Path $dest $ys)
  $manifest += @{name='Yubico PIV Tool 2.7.3 x64';file=$yn;sha256=(Get-FileHash (Join-Path $dest $yn) -Algorithm SHA256).Hash.ToLower();signer=$sig.SignerCertificate.Subject;source=$yb+$yn}
} catch {
  Remove-Item (Join-Path $dest $yn),(Join-Path $dest $ys) -Force -ErrorAction SilentlyContinue
  Write-Warning ('Yubico not bundled: '+$_.Exception.Message)
}
ConvertTo-Json -InputObject @($manifest) -Depth 4 | Set-Content -Encoding utf8 (Join-Path $dest 'manifest.json')
Copy-Item 'build\DRIVER-LICENSES.txt' $dest
Get-Content (Join-Path $dest 'manifest.json')
) { throw "Missing official digest: $full" }
  $fullHash = $asset[0].digest.Substring(7)
  $pFull = Get-VerifiedFile ($base+$full) $full $fullHash
  $sigFull = Get-AuthenticodeSignature -LiteralPath $pFull
  if ($sigFull.Status -ne 'Valid' -or $sigFull.SignerCertificate.Subject -ne $s.SignerCertificate.Subject) { throw "OpenSC publisher mismatch: $full" }
  $manifest += @{name="OpenSC 0.27.1 Full $arch";file=$full;sha256=$fullHash;signer=$sigFull.SignerCertificate.Subject;source=$base+$full}
}
# Optional additional open-source middleware: fail closed on invalid/missing publisher signature.
$yb = 'https://developers.yubico.com/yubico-piv-tool/Releases/'
$yn = 'yubico-piv-tool-2.7.3-win64.msi'
$ys = 'yubico-piv-tool-2.7.3.tar.gz'
try {
  Invoke-WebRequest -Uri ($yb+$yn) -OutFile (Join-Path $dest $yn)
  $sig = Get-AuthenticodeSignature -LiteralPath (Join-Path $dest $yn)
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(^|,\s*)(O|CN)=Yubico(\s|,|$)') { throw 'Yubico publisher not verified' }
  Invoke-WebRequest -Uri ($yb+$ys) -OutFile (Join-Path $dest $ys)
  $manifest += @{name='Yubico PIV Tool 2.7.3 x64';file=$yn;sha256=(Get-FileHash (Join-Path $dest $yn) -Algorithm SHA256).Hash.ToLower();signer=$sig.SignerCertificate.Subject;source=$yb+$yn}
} catch {
  Remove-Item (Join-Path $dest $yn),(Join-Path $dest $ys) -Force -ErrorAction SilentlyContinue
  Write-Warning ('Yubico not bundled: '+$_.Exception.Message)
}
ConvertTo-Json -InputObject @($manifest) -Depth 4 | Set-Content -Encoding utf8 (Join-Path $dest 'manifest.json')
Copy-Item 'build\DRIVER-LICENSES.txt' $dest
Get-Content (Join-Path $dest 'manifest.json')
