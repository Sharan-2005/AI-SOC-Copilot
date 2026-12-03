$ErrorActionPreference = "Stop"

$DesktopDir = Split-Path -Parent $PSScriptRoot
$RootDir = Split-Path -Parent $DesktopDir
$BackendDir = Join-Path $RootDir "backend"
$TargetDir = Join-Path $DesktopDir "resources\backend"
$PyBuildDir = Join-Path $BackendDir "build"
$PyDistDir = Join-Path $BackendDir "dist"

Write-Host "[1/3] Cleaning previous PyInstaller backend artifacts..."
if (Test-Path $PyBuildDir) { Remove-Item -Recurse -Force $PyBuildDir }
if (Test-Path $PyDistDir) { Remove-Item -Recurse -Force $PyDistDir }

Write-Host "[2/3] Packaging FastAPI backend with PyInstaller..."
Push-Location $BackendDir
try {
    python -m PyInstaller `
        --noconfirm `
        --clean `
        --onedir `
        --noconsole `
        --name "ai-soc-backend" `
        --specpath $PyBuildDir `
        --paths $BackendDir `
        --hidden-import "uvicorn.logging" `
        --hidden-import "uvicorn.loops" `
        --hidden-import "uvicorn.loops.auto" `
        --hidden-import "uvicorn.protocols" `
        --hidden-import "uvicorn.protocols.http" `
        --hidden-import "uvicorn.protocols.http.auto" `
        --hidden-import "uvicorn.protocols.websockets" `
        --hidden-import "uvicorn.protocols.websockets.auto" `
        --hidden-import "uvicorn.lifespan" `
        --hidden-import "uvicorn.lifespan.on" `
        --hidden-import "psycopg" `
        --hidden-import "psycopg_binary" `
        --hidden-import "sqlalchemy.dialects.postgresql" `
        --hidden-import "sqlalchemy.dialects.postgresql.psycopg" `
        --hidden-import "pydantic_settings" `
        --hidden-import "scapy.all" `
        --hidden-import "scapy.layers.inet" `
        --hidden-import "scapy.arch.windows" `
        --hidden-import "google.genai" `
        --hidden-import "psutil" `
        --hidden-import "multipart" `
        --collect-submodules "app" `
        desktop_entry.py

    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed." }
} finally {
    Pop-Location
}

Write-Host "[3/3] Staging packaged backend to Desktop App/resources/backend..."
if (Test-Path $TargetDir) { Remove-Item -Recurse -Force $TargetDir }
New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
Copy-Item -Recurse -Force (Join-Path $PyDistDir "ai-soc-backend\*") $TargetDir
Write-Host "Packaged backend executable ready at $TargetDir\ai-soc-backend.exe"
