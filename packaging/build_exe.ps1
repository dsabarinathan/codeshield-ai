# Build release\CodeShield.exe (Windows). Run from any folder:
#   powershell -ExecutionPolicy Bypass -File packaging\build_exe.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$py = Join-Path $root "backend\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) { throw "Missing backend\.venv. Create it and install backend\requirements-build.txt first." }

Write-Host "1/3 Building the dashboard (React)..."
Push-Location (Join-Path $root "frontend")
if (Test-Path dist) { Remove-Item -Recurse -Force dist }
npm.cmd run build
if ($LASTEXITCODE -ne 0) { throw "Frontend build failed." }
Pop-Location

Write-Host "2/3 Installing build tools..."
& $py -m pip install -q -r (Join-Path $root "backend\requirements-build.txt")
if ($LASTEXITCODE -ne 0) { throw "pip install failed." }

Write-Host "3/3 Packaging CodeShield.exe..."
# Conda-based Pythons keep ffi/ssl/sqlite DLLs in Library\bin, which PyInstaller only finds via PATH.
$base = (& $py -c "import sys; print(sys.base_prefix)").Trim()
$condaBin = Join-Path $base "Library\bin"
if (Test-Path $condaBin) { $env:PATH = "$condaBin;$env:PATH" }
$work = Join-Path $root "build\pyinstaller"
$built = Join-Path $root "build\dist"
$out = Join-Path $root "release"
$icon = Join-Path $root "packaging\codeshield.ico"
$pyiArgs = @(
  "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--console",
  "--name", "CodeShield",
  "--distpath", $built, "--workpath", $work, "--specpath", $work,
  "--paths", (Join-Path $root "backend"),
  "--add-data", "$(Join-Path $root 'frontend\dist');frontend\dist",
  "--add-data", "$(Join-Path $root 'demo_project');demo_project",
  "--add-data", "$(Join-Path $root 'backend\agent_skills');agent_skills",
  "--collect-submodules", "agents",
  "--collect-data", "agents",
  "--exclude-module", "pytest",
  "--exclude-module", "tkinter"
)
if (Test-Path $icon) { $pyiArgs += @("--icon", $icon) }
$pyiArgs += (Join-Path $root "backend\desktop.py")
& $py @pyiArgs
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed." }

# Stage a clean release folder with approved files only. A .env is created on the user's machine at
# first launch; settings and secrets are never bundled or copied here. Run the app from a copy, not from release\.
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory $out | Out-Null
Copy-Item (Join-Path $built "CodeShield.exe") $out
Copy-Item (Join-Path $root "backend\.env.example") (Join-Path $out "settings.example.env")
$unexpected = Get-ChildItem $out -Force | Where-Object { $_.Name -notin @("CodeShield.exe", "settings.example.env") }
if ($unexpected) { throw "Unexpected files in release: $($unexpected.Name -join ', ')" }
Write-Host "Done: $out\CodeShield.exe"
