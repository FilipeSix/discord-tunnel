param(
    [string]$Country = "AUTO",
    [int]$Port = 10808
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Singbox = Join-Path $Root "src-tauri\binaries\sing-box-x86_64-pc-windows-msvc.exe"
$TmpCfg = Join-Path $env:TEMP "discord-tunnel-spike.json"

if (-not (Test-Path $Singbox)) {
    throw "sing-box nao encontrado em $Singbox. Execute scripts/download-sidecars.ps1 primeiro."
}

Write-Host "1. Buscando servidor gratuito fora do Brasil via VPNGate..."
$r = (Invoke-WebRequest -Uri "https://www.vpngate.net/api/iphone/" -UseBasicParsing -TimeoutSec 15).Content
$lines = $r -split "`r?`n" | Where-Object { $_ -and -not $_.StartsWith("*") -and -not $_.StartsWith("#") }
$pick = if ($Country -ne "AUTO") {
    $lines | Where-Object { ($_ -split ",")[6] -eq $Country.ToUpper() } | Select-Object -First 1
} else {
    $lines | Where-Object { ($_ -split ",")[6] -in @("AR","CL","US","CA","NL","DE") } | Select-Object -First 1
}
if (-not $pick) { $pick = $lines | Where-Object { ($_ -split ",")[6] -ne "BR" } | Select-Object -First 1 }
$cols = $pick -split ","
Write-Host "Servidor selecionado: $($cols[0]) ($($cols[6])) IP=$($cols[1])"

$ovpn = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($cols[14]))
function Extract-Block($text, $tag) { if ($text -match "(?s)<$tag>\s*(.*?)\s*</$tag>") { return $Matches[1].Trim() } return "" }
$proto = if ($ovpn -match "(?m)^proto\s+(tcp|udp)") { $Matches[1] } else { "tcp" }
$remoteHost = $cols[1]; $remotePort = 443
if ($ovpn -match "(?m)^remote\s+(\S+)\s+(\d+)") { $remoteHost = $Matches[1]; $remotePort = [int]$Matches[2] }
$cipher = if ($ovpn -match "(?m)^cipher\s+(\S+)") { $Matches[1] } else { "AES-128-CBC" }
$auth = if ($ovpn -match "(?m)^auth\s+(\S+)") { $Matches[1] } else { "SHA1" }

$cfg = @{
    log = @{ level = "info" }
    inbounds = @(@{ type = "mixed"; tag = "mixed-in"; listen = "127.0.0.1"; listen_port = $Port })
    endpoints = @(@{
        type = "openvpn-client"; tag = "tunnel-out"
        server = $remoteHost; server_port = $remotePort; network = $proto
        data_ciphers = @($cipher); data_ciphers_fallback = $cipher; auth = $auth
        tls = @{ certificate = @(Extract-Block $ovpn "ca"); client_certificate = @(Extract-Block $ovpn "cert"); client_key = @(Extract-Block $ovpn "key") }
    })
    outbounds = @(@{ type = "direct"; tag = "direct-out" })
    route = @{ final = "tunnel-out" }
} | ConvertTo-Json -Depth 10
[System.IO.File]::WriteAllText($TmpCfg, $cfg, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "2. Iniciando sing-box em 127.0.0.1:$Port..."
$Proc = Start-Process -FilePath $Singbox -ArgumentList @("run", "-c", $TmpCfg) -PassThru -NoNewWindow
try {
    Start-Sleep -Seconds 4
    $IpJson = & curl.exe -s --max-time 15 --socks5-hostname "127.0.0.1:$Port" "https://ipinfo.io/json"
    Write-Host "3. IP de saida verificado: $IpJson"

    $DiscordRoot = Join-Path $env:LOCALAPPDATA "Discord"
    $LatestApp = Get-ChildItem -Path $DiscordRoot -Directory -Filter "app-*" | Sort-Object Name -Descending | Where-Object { Test-Path (Join-Path $_.FullName "Discord.exe") } | Select-Object -First 1
    $DiscordExe = Join-Path $LatestApp.FullName "Discord.exe"

    Write-Host "4. Relancando Discord com --proxy-server..."
    taskkill /F /IM Discord.exe 2>$null | Out-Null
    Start-Sleep -Milliseconds 800
    Start-Process -FilePath $DiscordExe -ArgumentList @("--proxy-server=socks5://127.0.0.1:$Port", "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")
    Write-Host "=== SPIKE ATIVO === Pressione ENTER para encerrar."
    Read-Host | Out-Null
} finally {
    if ($Proc -and -not $Proc.HasExited) { Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue }
    Remove-Item $TmpCfg -Force -ErrorAction SilentlyContinue
}
