$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$FrontendDir = Join-Path $RootDir "frontend"
$TargetDir = Join-Path (Split-Path -Parent $PSScriptRoot) "resources\frontend-dist"

Write-Host "[1/2] Building React frontend..."
Push-Location $FrontendDir
try {
    $env:VITE_API_URL = ""
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "Frontend Vite build failed." }
} finally {
    Pop-Location
}

Write-Host "[2/2] Copying frontend/dist to Desktop App/resources/frontend-dist..."
if (Test-Path $TargetDir) { Remove-Item -Recurse -Force $TargetDir }
New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
Copy-Item -Recurse -Force (Join-Path $FrontendDir "dist\*") $TargetDir
Write-Host "Frontend bundle prepared at $TargetDir"
