$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
python -c "import struct; assert struct.calcsize('P') == 4"
if ($LASTEXITCODE -ne 0) { throw 'Python x86 required' }
python -m venv .venv32
if ($LASTEXITCODE -ne 0) { throw 'venv32 failed' }
$py = (Resolve-Path '.venv32\Scripts\python.exe').Path
& $py -m pip install --only-binary=:all: 'PyKCS11==1.5.21' 'pyinstaller>=6,<7'
if ($LASTEXITCODE -ne 0) { throw 'Install x86 dependencies failed' }
& $py -m pip check
if ($LASTEXITCODE -ne 0) { throw 'x86 dependencies invalid' }
& $py -m PyInstaller --noconfirm --clean --onedir --console --distpath dist32 --workpath work32 --name UniversalMiddleware32 --collect-all PyKCS11 raw_bridge.py
if ($LASTEXITCODE -ne 0) { throw 'Build x86 worker failed' }
$r = '{"command":"ping"}' | & '.\dist32\UniversalMiddleware32\UniversalMiddleware32.exe' | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or -not $r.ok -or $r.result.bits -ne 32) { throw 'x86 executable smoke test failed' }
Write-Host 'PASS: compiled x86 worker loads PyKCS11'
& $py -m pip freeze | Out-File -Encoding utf8 'dist32\UniversalMiddleware32\DEPENDENCIES-x86.txt'
# Include the original PyKCS11 GPL source archive and license; legal review remains necessary.
$meta = Invoke-RestMethod 'https://pypi.org/pypi/PyKCS11/1.5.21/json'
$sdist = @($meta.urls | Where-Object { $_.packagetype -eq 'sdist' })
if ($sdist.Count -ne 1) { throw 'PyKCS11 source archive not found' }
$source = Join-Path (Resolve-Path 'dist32\UniversalMiddleware32') $sdist[0].filename
Invoke-WebRequest -Uri $sdist[0].url -OutFile $source
if ((Get-FileHash $source -Algorithm SHA256).Hash.ToLower() -ne $sdist[0].digests.sha256) { throw 'PyKCS11 source hash mismatch' }
