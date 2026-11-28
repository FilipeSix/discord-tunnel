$ErrorActionPreference = "Stop"
$ProjectRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$Version = (Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $ProjectRoot "package.json") | ConvertFrom-Json).version
$Artifacts = Join-Path $ProjectRoot "release-artifacts"
$Portable = Join-Path $Artifacts "discord-tunnel-$Version-portable"
$AppExe = Join-Path $ProjectRoot "src-tauri\target\release\discord-tunnel.exe"
$Singbox = Join-Path $ProjectRoot "src-tauri\binaries\sing-box-x86_64-pc-windows-msvc.exe"
$Wintun = Join-Path $ProjectRoot "src-tauri\binaries\wintun.dll"
foreach ($Source in @($AppExe, $Singbox, $Wintun)) {
    if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) { throw "Arquivo necessario ausente: $Source" }
}
$BuiltVersion = (Get-Item -LiteralPath $AppExe).VersionInfo.ProductVersion
if ($BuiltVersion -notmatch "^$([Regex]::Escape($Version))(\.|$)") {
    throw "O executavel compilado ($BuiltVersion) nao corresponde a versao $Version. Compile antes de empacotar."
}
New-Item -ItemType Directory -Force -Path $Portable | Out-Null
Copy-Item -LiteralPath $AppExe -Destination (Join-Path $Portable "discord-tunnel.exe") -Force
Copy-Item -LiteralPath $Singbox -Destination (Join-Path $Portable "sing-box.exe") -Force
Copy-Item -LiteralPath $Wintun -Destination (Join-Path $Portable "wintun.dll") -Force
Copy-Item -LiteralPath (Join-Path $ProjectRoot "docs\validacao-manual.md") -Destination (Join-Path $Portable "VALIDACAO.md") -Force
$Instructions = @"
Discord Tunnel $Version - Windows x64, sem instalador

1. Extraia TODOS os arquivos do ZIP para uma pasta.
2. Abra discord-tunnel.exe. Mantenha sing-box.exe e wintun.dll na mesma pasta.
3. Escolha Proxy Leve para conectar sem administrador, ou TUN para encaminhar TCP e UDP do Discord (o Windows solicitara elevacao para o helper).
4. O modo rapido consulta servidores gratuitos do VPNGate. Os perfis WireGuard podem ser importados no aplicativo.
5. Fechar a janela mantem o aplicativo na bandeja. Use Sair no menu da bandeja para encerrar.

Requer Windows 10/11 x64 e Microsoft Edge WebView2 Runtime instalado.
Preferencias e perfis ficam no diretorio de dados do aplicativo no Windows; nenhum perfil pessoal acompanha este pacote.
O teste de tela e audio no Discord deve seguir VALIDACAO.md. O desempenho depende da rede e dos servidores disponiveis.

Componentes de rede:
sing-box: https://github.com/SagerNet/sing-box (versao fixada no script download-sidecars.ps1 do projeto)
Wintun: https://www.wintun.net/
"@
[IO.File]::WriteAllText((Join-Path $Portable "LEIA-ME.txt"), $Instructions, [Text.UTF8Encoding]::new($false))
$Manifest = Get-ChildItem -LiteralPath $Portable -File | Where-Object Name -ne "SHA256SUMS.txt" | Sort-Object Name | ForEach-Object {
    "$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)"
}
[IO.File]::WriteAllLines((Join-Path $Portable "SHA256SUMS.txt"), $Manifest, [Text.UTF8Encoding]::new($false))
$ZipPath = Join-Path $Artifacts "discord-tunnel-$Version-portable.zip"
Compress-Archive -LiteralPath (Join-Path $Portable "discord-tunnel.exe"),(Join-Path $Portable "sing-box.exe"),(Join-Path $Portable "wintun.dll"),(Join-Path $Portable "VALIDACAO.md"),(Join-Path $Portable "LEIA-ME.txt"),(Join-Path $Portable "SHA256SUMS.txt") -DestinationPath $ZipPath -Force
[PSCustomObject]@{ Package = $ZipPath; SHA256 = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash; Bytes = (Get-Item -LiteralPath $ZipPath).Length }
