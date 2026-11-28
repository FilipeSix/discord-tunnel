$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Root = Split-Path -Parent $PSScriptRoot
$BinDir = Join-Path $Root "src-tauri\binaries"
$TmpDir = Join-Path $Root ".superpowers\tmp-sidecars"

# Pinned versions and verified SHA-256 digests (never fetch mutable /releases/latest)
$SingboxVersion = "1.14.6"
$SingboxUrl = "https://github.com/SagerNet/sing-box/releases/download/v$SingboxVersion/sing-box-$SingboxVersion-windows-amd64.zip"
$SingboxExpectedSha256 = "FC8CCBF26EA9D351EC3D7484E6420427513ACA2B3D9520B5D68F23EFA2F7D419"

$WintunUrl = "https://www.wintun.net/builds/wintun-0.14.1.zip"
$WintunExpectedSha256 = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE"

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

$Headers = @{ "User-Agent" = "discord-tunnel-bootstrap" }

function Verify-Sha256($Path, $Expected, $Label) {
    $Actual = (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToUpperInvariant()
    if ($Actual -ne $Expected.ToUpperInvariant()) {
        Remove-Item -Force -ErrorAction SilentlyContinue $Path
        throw "Falha na verificacao SHA-256 de $Label! Esperado: $Expected | Obtido: $Actual"
    }
    Write-Host "SHA-256 OK: $Label ($Actual)"
}

function Verify-WintunSignature($Path) {
    $Sig = Get-AuthenticodeSignature -FilePath $Path
    if ($Sig.Status -ne "Valid" -or -not ($Sig.SignerCertificate.Subject -match "WireGuard LLC")) {
        Remove-Item -Force -ErrorAction SilentlyContinue $Path
        throw "Assinatura Authenticode invalida para wintun.dll (Status=$($Sig.Status), Subject=$($Sig.SignerCertificate.Subject))"
    }
    Write-Host "Authenticode OK: wintun.dll ($($Sig.SignerCertificate.Subject))"
}

try {
    # 1. sing-box (pinned v1.14.6 + SHA-256)
    $SingboxDest = Join-Path $BinDir "sing-box-x86_64-pc-windows-msvc.exe"
    if (Test-Path $SingboxDest) {
        Verify-Sha256 $SingboxDest $SingboxExpectedSha256 "sing-box v$SingboxVersion"
    } else {
        Write-Host "Baixando $SingboxUrl ..."
        $Zip = Join-Path $TmpDir "sing-box.zip"
        $Extract = Join-Path $TmpDir "sing-box"
        Invoke-WebRequest -Uri $SingboxUrl -OutFile $Zip -Headers $Headers -UseBasicParsing
        if (Test-Path $Extract) { Remove-Item -Recurse -Force $Extract }
        Expand-Archive -Path $Zip -DestinationPath $Extract -Force
        $Exe = Get-ChildItem -Path $Extract -Recurse -Filter "sing-box.exe" | Select-Object -First 1
        if (-not $Exe) { throw "sing-box.exe nao encontrado dentro do zip" }
        Verify-Sha256 $Exe.FullName $SingboxExpectedSha256 "sing-box v$SingboxVersion"
        Copy-Item -Path $Exe.FullName -Destination $SingboxDest -Force
    }

    # 2. wintun.dll (pinned 0.14.1 + SHA-256 + Authenticode)
    $WintunDest = Join-Path $BinDir "wintun.dll"
    if (Test-Path $WintunDest) {
        Verify-Sha256 $WintunDest $WintunExpectedSha256 "wintun.dll 0.14.1"
        Verify-WintunSignature $WintunDest
    } else {
        Write-Host "Baixando $WintunUrl ..."
        $Zip = Join-Path $TmpDir "wintun.zip"
        $Extract = Join-Path $TmpDir "wintun"
        Invoke-WebRequest -Uri $WintunUrl -OutFile $Zip -Headers $Headers -UseBasicParsing
        if (Test-Path $Extract) { Remove-Item -Recurse -Force $Extract }
        Expand-Archive -Path $Zip -DestinationPath $Extract -Force
        $Dll = Join-Path $Extract "wintun\bin\amd64\wintun.dll"
        if (-not (Test-Path $Dll)) { throw "wintun.dll amd64 nao encontrado dentro do zip" }
        Verify-Sha256 $Dll $WintunExpectedSha256 "wintun.dll 0.14.1"
        Verify-WintunSignature $Dll
        Copy-Item -Path $Dll -Destination $WintunDest -Force
    }

    Write-Host "=== Sidecars verificados e prontos ==="
    & $SingboxDest version
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
