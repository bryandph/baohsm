# Build the x64 release bundle from a Windows x64 MSVC host.
#Requires -Version 7.1
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    $target = 'x86_64-pc-windows-msvc'
    $metadata = cargo metadata --format-version 1 --no-deps --locked | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
    $version = ($metadata.packages | Where-Object name -eq 'baohsm-tool').version
    if (-not $version) { throw 'missing baohsm-tool version' }
    cargo build --release --locked --target $target -p baohsm-tool -p baohsm-pkcs11 -p baohsm-emu -p baohsm-ksp
    if ($LASTEXITCODE -ne 0) { throw 'Windows release build failed' }

    $bin = Join-Path $metadata.target_directory "$target\release"
    $files = 'baohsm.exe', 'baohsm-emu.exe', 'baohsm_pkcs11.dll', 'baohsm_ksp.dll'
    $paths = foreach ($file in $files) { (Get-Item -LiteralPath (Join-Path $bin $file)).FullName }
    $archive = "baohsm_${version}_windows_amd64.zip"
    Compress-Archive -LiteralPath ($paths + @('README.md', 'LICENSE', 'docs')) -DestinationPath $archive -Force
    Write-Host "Built $archive"
} finally {
    Pop-Location
}
