param(
  [string]$Python = "",
  [string]$Destination = "",
  [string]$Scratch = ""
)
$ErrorActionPreference='Stop'
$env:PYTHONUTF8='1'
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
if (-not $Destination) { $Destination = Join-Path $PSScriptRoot 'dist' }
if (-not $Scratch) { $Scratch = Join-Path $PSScriptRoot 'build' }
if (Test-Path -LiteralPath (Join-Path $Destination 'IPHealthMonitor')) {throw 'Select an empty output directory.'}
Push-Location -LiteralPath $PSScriptRoot
try {
  if (-not $Python) {
    $Python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $Python)) {
      & py -3.11 -m venv .venv
      if ($LASTEXITCODE -ne 0) {throw 'Python 3.11 x64 is required.'}
    }
    & $Python -m pip install --disable-pip-version-check --only-binary=:all: -r requirements.txt
    if ($LASTEXITCODE -ne 0) {throw 'Dependency installation failed.'}
  }
  & $Python -m pytest tests -q --disable-warnings
  if ($LASTEXITCODE -ne 0) {throw 'Tests failed.'}
  & $Python makeicon.py
  if ($LASTEXITCODE -ne 0) {throw 'Icon generation failed.'}
  $shield=Join-Path $Scratch "shield-payload"
  & $Python manager\build_shield.py $shield
  if ($LASTEXITCODE -ne 0) {throw 'Protection component build failed.'}
  & $Python -m PyInstaller --paths $shield --hidden-import shield_build --hidden-import win32service --hidden-import win32process --add-data "$shield\IPHealthShield.exe;." --onedir --windowed --name IPHealthMonitor --noupx --log-level WARN --icon iphealth.ico --version-file version.txt --workpath $Scratch --specpath $PSScriptRoot --distpath $Destination --add-data 'handbook.html;.' --add-data 'country.mmdb;.' --add-data 'regions.json;.' --add-data 'Unicode-License.txt;.' --add-data 'legacy.schema.json;.' --add-data 'THIRD-PARTY.txt;.' --hidden-import maxminddb.reader --hidden-import win32pipe --hidden-import win32security --hidden-import win32ts --hidden-import win32api --add-data 'config.json;.' --add-data 'config.schema.json;.' --add-data 'schema.sql;.' --add-data 'retention.sql;.' --collect-data jsonschema_specifications --collect-data certifi --hidden-import win32timezone --exclude-module pytest --exclude-module tkinter --exclude-module PySide6.QtQml --exclude-module PySide6.QtQuick --exclude-module PySide6.QtSql --exclude-module PySide6.QtPdf main.py
  if ($LASTEXITCODE -ne 0) {throw 'Executable build failed.'}
  & $Python manager\build.py $Destination
  if ($LASTEXITCODE -ne 0) {throw 'Graphical installation manager build failed.'}
} finally { Pop-Location }
