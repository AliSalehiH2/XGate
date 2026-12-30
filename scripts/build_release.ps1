param(
    [Parameter(Mandatory=$true)][string]$Version,
    [string]$Changelog = "In-app delta update",
    [switch]$SkipInstaller
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$pub = Join-Path $root "publish\app_v$($Version.Replace('.',''))"
$dist = Join-Path $root "dist"
New-Item -ItemType Directory -Path $dist -Force | Out-Null

if (Test-Path $pub) { Remove-Item $pub -Recurse -Force }
dotnet publish (Join-Path $root "src\XGate.App\XGate.App.csproj") `
    -c Release -r win-x64 --self-contained true `
    -p:Version=$Version -p:AssemblyVersion="$Version.0" -p:FileVersion="$Version.0" `
    -p:Deterministic=true -p:ContinuousIntegrationBuild=true "-p:PathMap=$root=/src" `
    -p:DebugType=none -p:DebugSymbols=false `
    -o $pub
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Copy-Item (Join-Path $root "assets\*") $pub -Force

# 1. Tiny delta patch zip (~2 MB: only XGate.* app assemblies, no 80 MB .NET runtime!)
$patchStage = Join-Path $dist "patch_stage_$Version"
if (Test-Path $patchStage) { Remove-Item $patchStage -Recurse -Force }
New-Item -ItemType Directory -Path $patchStage -Force | Out-Null
Get-ChildItem $pub -File | Where-Object { $_.Name -match '^XGate(\.Core)?\.(exe|dll|deps\.json|runtimeconfig\.json)$' } | Copy-Item -Destination $patchStage -Force
$patchZip = Join-Path $dist "XGate-Patch-$Version.zip"
if (Test-Path $patchZip) { Remove-Item $patchZip -Force }
Compress-Archive -Path "$patchStage\*" -DestinationPath $patchZip -CompressionLevel Optimal
Remove-Item $patchStage -Recurse -Force

$patchHash = (Get-FileHash $patchZip -Algorithm SHA256).Hash.ToLowerInvariant()
$patchSize = (Get-Item $patchZip).Length

# 2. Optional full Inno Setup installer (version & publish dir passed dynamically — zero hardcoded versions)
$setupSize = 0; $setupHash = ""
if (-not $SkipInstaller) {
    $iscc = Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"
    & $iscc "/DMyAppVersion=$Version" "/DPubDir=$pub" (Join-Path $root "installer\XGate.iss")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $setupExe = Join-Path $dist "XGate-Setup-$Version.exe"
    $setupSize = (Get-Item $setupExe).Length
    $setupHash = (Get-FileHash $setupExe -Algorithm SHA256).Hash.ToLowerInvariant()
}

$manifest = [ordered]@{
    version = $Version
    downloadUrl = "https://github.com/AliSalehiH2/XGate/releases/download/v$Version/XGate-Setup-$Version.exe"
    sizeBytes = $setupSize
    sha256 = $setupHash
    patchUrl = "https://github.com/AliSalehiH2/XGate/releases/download/v$Version/XGate-Patch-$Version.zip"
    patchSizeBytes = $patchSize
    patchSha256 = $patchHash
    changelog = $Changelog
}
$manifestPath = Join-Path $dist "version-$Version.json"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 4), $utf8NoBom)
Write-Host "PATCH: $patchZip ($patchSize B, sha256=$patchHash)"
if (-not $SkipInstaller) { Write-Host "SETUP: $setupExe ($setupSize B, sha256=$setupHash)" }
Write-Host "MANIFEST: $manifestPath"
