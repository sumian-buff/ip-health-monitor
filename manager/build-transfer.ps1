param(
  [string]$Python = "",
  [string]$Destination = "",
  [string]$Scratch = ""
)
$ErrorActionPreference='Stop'
$env:PYTHONUTF8='1'
$env:PYTHONDONTWRITEBYTECODE='1'
$base=Split-Path -LiteralPath $PSScriptRoot
if (-not $Python) { $Python=Join-Path $base '.venv\Scripts\python.exe' }
if (-not $Destination) { $Destination=Join-Path $base 'transfer-dist' }
if (-not $Scratch) { $Scratch=Join-Path $base 'transfer-build' }
if (Test-Path -LiteralPath (Join-Path $Destination 'IPHealthUpgrade')) {throw 'Select an unused output directory.'}
Push-Location -LiteralPath $base
try {
  & $Python -m PyInstaller --onedir --windowed --name IPHealthUpgrade --noupx --log-level WARN --icon iphealth.ico --version-file version.txt --workpath $Scratch --specpath $base --distpath $Destination --paths $base --add-data 'legacy.schema.json;.' --add-data 'tests/legacy301.sql;legacy' --add-data 'regions.json;.' --add-data 'config.json;.' --add-data 'config.schema.json;.' --add-data 'schema.sql;.' --add-data 'retention.sql;.' --collect-data jsonschema_specifications --collect-data certifi --hidden-import win32timezone --exclude-module pytest --exclude-module tkinter --exclude-module PySide6 manager\upgrade_tool.py
  if ($LASTEXITCODE -ne 0) {throw 'Offline upgrade tool build failed.'}
} finally { Pop-Location }
