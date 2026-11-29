# Discord Tunnel

[Histórico completo do projeto: mudanças, versões, testes e pendências](docs/historico-completo-do-projeto.md).

## Downloads atuais (prévias 0.5.0)

O visual compartilhado de Windows e Linux foi renovado com tema azul profundo, botão circular de conexão, globo em SVG e animações curtas em CSS, respeitando movimento reduzido. A mudança acrescenta cerca de 2,7 kB comprimidos ao frontend, sem novas dependências de produção; não altera o funcionamento do túnel. Veja a [mudança integrada](https://github.com/FilipeSix/discord-tunnel/pull/5) e a [validação visual em Chromium e WebKit](https://github.com/FilipeSix/discord-tunnel/actions/runs/46299983225).

Windows e Linux têm releases separadas, com instaladores individuais e `SHA256SUMS.txt` em cada uma.

| Plataforma | Downloads |
| --- | --- |
| Windows 10/11 x64 | [Instalador .exe](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.5.0-windows-preview.3/discord-tunnel-0.5.0-windows-x86_64-setup.exe) · [MSI](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.5.0-windows-preview.3/discord-tunnel-0.5.0-windows-x86_64.msi) · [Release Windows](https://github.com/FilipeSix/discord-tunnel/releases/tag/v0.5.0-windows-preview.3) |
| Linux x86_64 e ARM64 | [Release Linux](https://github.com/FilipeSix/discord-tunnel/releases/tag/v0.5.0-linux-preview.4) — AppImage, .deb, .rpm, .tar.gz com install.sh e pacman |

Se você já usa outra prévia 0.5.0, feche o aplicativo e reinstale o pacote para receber o novo visual: a versão interna continua 0.5.0.

São os mesmos binários da [execução aprovada](https://github.com/FilipeSix/discord-tunnel/actions/runs/46324174106), sem recompilação nesta publicação. Os nomes de download foram simplificados e os hashes conferidos. As releases anteriores continuam disponíveis.

As prévias Windows 3 e Linux 4 corrigem a conexão inicial: aguardam até 40 segundos pelo endpoint ficar utilizável e, no modo gratuito, tentam até três servidores após falhas de resolução/verificação, confirmando o encerramento da tentativa anterior. Cancelamento e erros de autorização interrompem a operação. Veja [o comportamento e os limites](docs/tun-connection-retries.md).

As prévias incluem seleção com três amostras por servidor e comparação de rotas pelo túnel, comparação de perfis WireGuard, aviso de lentidão persistente, seletor manual do Discord e perfis somente nesta sessão. Veja [medições e limites](docs/latency-selection.md) e [continuidade da 0.5.0](docs/continuidade-0.5.0.md).

Para Arch e derivados x86_64, baixe o [pacote nativo .pkg.tar.zst com suporte TUN](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.5.0-linux-preview.4/discord-tunnel-bin-0.5.0-2-x86_64.pkg.tar.zst) e instale com `sudo pacman -U ./discord-tunnel-bin-0.5.0-2-x86_64.pkg.tar.zst`. Há também pacote aarch64 na release; seu payload foi verificado, sem certificação de desktop Arch ARM real. Abra a GUI como usuário comum.

O usuário relatou voz e compartilhamento de tela funcionando em Windows/Linux, incluindo 30 minutos no Arch. A 0.5.0 continua marcada como prévia: faltam registrar os demais ambientes da matriz e confirmar em desktop real esta correção de conexão inicial. Builds Linux usam glibc 2.35 e OpenSSL estático; AppImage permanece em Proxy leve. Consulte [instalação e limitações Linux](docs/linux.md) e [matriz de aceitação](docs/linux-validation.md).

## Recursos da base 0.4.1

- Interface atualizada em React 19 e Lucide, com tema grafite, preferências recolhíveis e um novo ícone em múltiplas resoluções.

- O modo rápido usa **VPNGate/OpenVPN**, executado pelo **sing-box 1.14.6**. O `warp-plus` pertence ao planejamento inicial e não é uma dependência atual.
- O modo WireGuard aceita um perfil `.conf` fornecido pelo usuário. As credenciais persistidas são protegidas pelo Windows DPAPI.
- O Proxy Leve inicia o Discord com um proxy SOCKS5 local, sem elevação. O TUN usa um helper nativo elevado para rotear TCP e UDP por processo.
- O monitor verifica o acesso HTTPS e o país de saída a cada 30 segundos, além de observar o processo. Três verificações consecutivas com falha acionam a recuperação no Proxy, com até três tentativas e intervalos progressivos. Uma falha isolada não interrompe a sessão. O TUN é monitorado e solicita reconexão manual para evitar novas elevações inesperadas.
- Se os verificadores de IP falharem mas o site do Discord continuar respondendo pelo túnel, a sessão é mantida com aviso de país não reconfirmado. Um IP confirmado no Brasil é rejeitado e provoca recuperação sem aguardar três falhas.
- A seleção usa estimativas de latência TCP medidas no computador e histórico local de sucessos/falhas. Até 16 candidatos são sondados, com limite de 4 sondas simultâneas e cache de 3 minutos. Um servidor UDP não é descartado só porque não respondeu à sonda TCP.
- O histórico de até 256 servidores fica em `server-history.json` no diretório de dados do aplicativo. Falhas consecutivas geram uma penalidade e um intervalo de preferência de 1 a 5 minutos. A porta SOCKS5 permanece estável entre tentativas e reconexões.
- É possível cancelar conexões em andamento, consultar diagnósticos com remoção de credenciais e ver um aviso quando o país real difere do solicitado. Falhas ao salvar preferências ou reiniciar o Discord não substituem o estado do túnel.
- Até 20 perfis WireGuard podem ser importados, testados separadamente, selecionados e removidos. Cada teste usa Proxy Leve, dura no máximo 40 segundos e não reinicia o Discord. O perfil anterior é migrado automaticamente. Importar novamente o mesmo nome substitui seu conteúdo.
- Os documentos em `docs/superpowers/` registram o planejamento original; as diferenças atuais estão descritas nesta seção e no código.

A validação automatizada cobre a interface, os parsers, seleção/histórico, cancelamento, monitoramento e configurações geradas, incluindo `sing-box check`. A transmissão de tela real e o isolamento de tráfego no Windows precisam de validação manual conforme [a matriz de aceitação](docs/validacao-manual.md). Latência TCP e acesso HTTPS são indicadores; o app não mede automaticamente upload, perda de pacotes de mídia ou qualidade da transmissão.

Aplicativo desktop **gratuito e open-source** para Windows (Tauri v2 + Rust + `sing-box` v1.14) que oferece *split tunneling* para o Discord, com o objetivo de usar uma saída fora do Brasil preservando a conexão normal dos demais aplicativos. A disponibilidade e a qualidade dependem dos servidores e da rede do usuário.

## Recursos

- **Modo Rápido (1-clique, sem conta):** busca servidores gratuitos fora do Brasil via VPNGate, prioriza nós próximos/rápidos (ex.: Argentina/EUA), mostra lista visual de servidores com Mbps/ping e troca de nó em 1 clique.
- **WireGuard:** importe um `.conf` de um provedor compatível, como o Proton VPN Free, seguindo o guia no app. A criação de uma conta gratuita pode ser necessária.
- **Dois transportes:**
  - **Proxy Leve (sem Admin):** proxy local aplicado ao Discord por parâmetros de inicialização.
  - **TUN Completo (TCP+UDP, Admin):** regras por processo para Discord Normal, PTB e Canary, com tratamento de DNS/IPv6.
- **Uso diário sem dor de cabeça:**
  - Instância única (*Single Instance*) + bandeja do sistema (*System Tray*).
  - Reinicia automaticamente **todos** os Discords abertos (`Normal` + `PTB` + `Canary`) ao conectar/desconectar.
  - Monitoramento periódico e reconexão limitada no Proxy Leve, preservando a porta usada pelo Discord.
  - Opção de iniciar minimizado com o Windows e visualizador de logs do `sing-box`.

## Aviso do Windows SmartScreen (ao instalar)

Por ser um projeto open-source sem certificado pago da Microsoft (*Code Signing*), o Windows Defender SmartScreen pode exibir **"O Windows protegeu o computador"** na primeira execução do instalador:

1. Clique em **Mais informações**.
2. Clique em **Executar assim mesmo**.

Todo o código-fonte é aberto e o instalador é compilado de forma transparente pelo GitHub Actions (`.github/workflows/release.yml`).

## Como desenvolver e gerar o instalador

```powershell
# 1. Instalar dependências e baixar sing-box + wintun.dll
pnpm.cmd install
powershell -ExecutionPolicy Bypass -File scripts/download-sidecars.ps1

# 2. Rodar em modo desenvolvimento
pnpm.cmd tauri dev

# 3. Rodar os testes locais (os testes de rede ficam ignorados por padrão)
pnpm.cmd typecheck
pnpm.cmd test
cargo test --locked --manifest-path src-tauri/Cargo.toml --lib

# 4. Gerar instaladores Windows (.exe / .msi)
pnpm.cmd tauri build
```

Para gerar um pacote sem instalador usando o executável de produção e os sidecars já presentes:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/package-portable.ps1
```

O ZIP em `release-artifacts/` inclui o aplicativo, os dois binários de rede, instruções e hashes SHA-256. Extraia todos os arquivos juntos. Os instaladores MSI/NSIS podem precisar baixar ferramentas de empacotamento durante a primeira compilação; o pacote sem instalador requer o WebView2 já instalado.

Em ambientes restritos, os testes Rust precisam de uma pasta temporária gravável. Se houver `Acesso negado` ao salvar arquivos temporários, execute os testes em uma sessão PowerShell com:

```powershell
New-Item -ItemType Directory -Force .superpowers/test-tmp | Out-Null
$env:TEMP = (Resolve-Path .superpowers/test-tmp).Path
$env:TMP = $env:TEMP
cargo test --locked --manifest-path src-tauri/Cargo.toml --lib
```

## Como publicar uma nova versão no GitHub

Atualize a versão em `package.json`, `src-tauri/Cargo.toml`, `src-tauri/Cargo.lock` e `src-tauri/tauri.conf.json`. Depois crie a tag correspondente (por exemplo, `v0.4.1`) e faça `git push origin v0.4.1`. O workflow em `.github/workflows/release.yml` executa os testes, compila os instaladores `.exe`/`.msi` Windows e os pacotes Linux x64/ARM64 e publica a Release com checksums e provenance. O pacote Arch tem um workflow próprio em `.github/workflows/arch-release.yml`; a prévia Linux publicada e a receita AUR estão descritas em `docs/linux.md`. A prévia 0.5.0 ainda não foi promovida a release final.
