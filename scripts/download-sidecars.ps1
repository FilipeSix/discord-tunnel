$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$BinDir = Join-Path $Root "src-tauri\binaries"
$TmpDir = Join-Path $Root ".superpowers\tmp-sidecars"

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

$Headers = @{ "User-Agent" = "discord-tunnel-bootstrap" }

function Download-File($Url, $Dest) {
    Write-Host "Baixando $Url ..."
    Invoke-WebRequest -Uri $Url -OutFile $Dest -Headers $Headers -UseBasicParsing
}

# 1. sing-box v1.14+ (Windows amd64, com suporte nativo a wireguard + openvpn-client)
$SingboxDest = Join-Path $BinDir "sing-box-x86_64-pc-windows-msvc.exe"
if (-not (Test-Path $SingboxDest)) {
    $Rel = Invoke-RestMethod -Uri "https://api.github.com/repos/SagerNet/sing-box/releases/latest" -Headers $Headers
    $Asset = $Rel.assets | Where-Object { $_.name -match "windows-amd64\.zip$" -and $_.name -notmatch "legacy|fips" } | Select-Object -First 1
    if (-not $Asset) { throw "Asset windows-amd64.zip do sing-box nao encontrado" }
    $Zip = Join-Path $TmpDir "sing-box.zip"
    $Extract = Join-Path $TmpDir "sing-box"
    Download-File $Asset.browser_download_url $Zip
    if (Test-Path $Extract) { Remove-Item -Recurse -Force $Extract }
    Expand-Archive -Path $Zip -DestinationPath $Extract -Force
    $Exe = Get-ChildItem -Path $Extract -Recurse -Filter "sing-box.exe" | Select-Object -First 1
    if (-not $Exe) { throw "sing-box.exe nao encontrado dentro do zip" }
    Copy-Item -Path $Exe.FullName -Destination $SingboxDest -Force
    Write-Host "sing-box salvo em $SingboxDest ($($Rel.tag_name))"
} else {
    Write-Host "sing-box ja existe em $SingboxDest"
}

# 2. wintun.dll (amd64, para modo TUN opcional)
$WintunDest = Join-Path $BinDir "wintun.dll"
if (-not (Test-Path $WintunDest)) {
    $Zip = Join-Path $TmpDir "wintun.zip"
    $Extract = Join-Path $TmpDir "wintun"
    Download-File "https://www.wintun.net/builds/wintun-0.14.1.zip" $Zip
    if (Test-Path $Extract) { Remove-Item -Recurse -Force $Extract }
    Expand-Archive -Path $Zip -DestinationPath $Extract -Force
    $Dll = Join-Path $Extract "wintun\bin\amd64\wintun.dll"
    if (-not (Test-Path $Dll)) { throw "wintun.dll amd64 nao encontrado dentro do zip" }
    Copy-Item -Path $Dll -Destination $WintunDest -Force
    Write-Host "wintun.dll salvo em $WintunDest"
} else {
    Write-Host "wintun.dll ja existe em $WintunDest"
}

Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
Write-Host "=== Sidecars prontos ==="
& $SingboxDest version
