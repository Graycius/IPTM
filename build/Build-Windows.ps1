$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
function Run-Python { & $script:Python @args; if ($LASTEXITCODE -ne 0) { throw "Python exit $LASTEXITCODE" } }
$script:Python = 'python'
Run-Python -m venv .venv
$script:Python = (Resolve-Path '.venv\Scripts\python.exe').Path
Run-Python -m pip install -r requirements.txt 'pyinstaller>=6,<7'
Run-Python -m pip check
Run-Python -m compileall -q app.py worker.py middleware.py pdf_engine.py driver_manager.py card_detection.py
Run-Python -m unittest discover -s tests -v
Run-Python -m PyInstaller --noconfirm --clean --onedir --console --name UniversalMiddleware --collect-all pyhanko --collect-all pyhanko_certvalidator --collect-all pkcs11 worker.py
Run-Python -m PyInstaller --noconfirm --clean --onedir --windowed --name UniversalPDFSign app.py
# Keep the separate workers and their own dependency trees to avoid DLL collisions.
New-Item -ItemType Directory -Force package | Out-Null
Copy-Item dist\UniversalPDFSign package\UniversalPDFSign -Recurse -Force
Copy-Item dist\UniversalMiddleware package\UniversalMiddleware -Recurse -Force
Copy-Item README.md package\README.md -Force
& "$PSScriptRoot\Bundle-Drivers.ps1"
Run-Python -m pip freeze | Out-File -Encoding utf8 package\DEPENDENCIES.txt
$ISCC = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if (-not $ISCC) {
  $p = Join-Path "C:\Program Files (x86)\Inno Setup 6" "ISCC.exe"
  if (-not (Test-Path $p)) { throw 'Inno Setup mancante' }
  $isccPath = $p
} else { $isccPath = $ISCC.Source }
& $isccPath build\Installer.iss
if ($LASTEXITCODE -ne 0) { throw 'Compilazione installer fallita' }
Get-ChildItem dist\*Setup.exe | ForEach-Object { "$( (Get-FileHash $_.FullName -Algorithm SHA256).Hash )  $($_.Name)" } | Out-File -Encoding ascii dist\SHA256SUMS.txt
