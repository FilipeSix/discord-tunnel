# Continuidade da 0.5.0 — perfis, executável e pacotes

Registro de 29/11/2026. Continua o [histórico completo](historico-completo-do-projeto.md), cujo inventário anterior permanece congelado no commit 4e614d2.

## Estado de estabilidade

Linux continua sendo uma prévia funcional nos cenários automatizados. Há builds x64/ARM64, testes com sing-box real, chaveiro isolado e TUN em namespace. Isso não comprova voz/Go Live por dez minutos em desktops reais, Wayland/GPU nem todas as distribuições. O Windows também mantém cenários de mídia na sua matriz manual.

Não foi criada uma tag estável v0.5.0 nesta etapa. Os binários da release v0.5.0-linux-preview.1 não mudam quando novos fontes são publicados: os novos recursos precisam dos builds desta etapa ou de uma release posterior.

## Git local e origem

No início da etapa, HEAD local, referência origin/main e main consultada no GitHub apontavam para c7ee88e. Havia seis arquivos modificados: Cargo.toml, diagnostics.rs, quality.rs, singbox_config.rs, tun_protocol.rs e wireguard.rs. Foram preservados, com cópia de trabalho, e incorporados ao desenvolvimento.

O comando git fetch origin main foi tentado e bloqueado por falta de permissão de escrita em .git/FETCH_HEAD. A comparação com o upstream foi feita pela API. Publicar commits pela API não atualiza automaticamente os metadados Git locais; isso é uma limitação desta sessão, não uma sincronização concluída do índice/HEAD após os novos commits.

Não foi feito reset --hard, descarte das alterações nem reescrita forçada de histórico.

O script abaixo automatiza a sincronização num terminal normal do Windows, fora desta sessão restrita:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\sync-local-git.ps1
```

Ele exige a main e a origem esperada, faz fetch e recusa divergência de histórico. Uma cópia limpa é atualizada por fast-forward. Se houver alterações locais, só alinha HEAD/índice quando todos os arquivos já correspondem ao upstream; caso contrário, lista os caminhos diferentes e para sem substituir arquivos. O teste de integração usa repositórios descartáveis para esses três cenários.

## Seletor manual do Discord

Em Preferências, “Escolher executável” abre o seletor nativo do sistema. A seleção é validada e salva em customDiscordPath. “Usar detecção automática” remove a preferência.

- Aceita binários nativos Discord, PTB, Canary e Vesktop com nomes reconhecidos.
- Confere caminho absoluto/canônico, comprimento, caracteres de controle, arquivo regular e cabeçalho ELF/MZ; no Linux exige permissão de execução.
- Scripts, atalhos e comandos com argumentos não são aceitos nesse seletor. Flatpak/Snap continuam pela detecção automática.
- Processos Linux são identificados pelo caminho e UID, sem kill por nome genérico.
- O reinício permanece por argv explícito, sem shell.
- O TUN recebe uma regra de caminho exato, inclusive DNS e bloqueio IPv6 quando necessário. O helper elevado nunca executa o binário escolhido; ele só recebe esse caminho como dado de roteamento.
- A mudança fica bloqueada enquanto o túnel está conectado/conectando.

Antes de enviar credenciais ao helper Linux, a GUI confere seu protocolo por uma consulta sem privilégios. Helpers antigos são recusados com orientação para atualizar o pacote nativo; eles não podem ignorar silenciosamente os campos de perfil temporário/caminho manual. O empacotamento verifica a mesma versão de protocolo.

## WireGuard somente nesta sessão

O modal Perfis tem uma escolha explícita “Usar somente nesta sessão”, válida para importação de arquivo ou texto. A opção padrão continua sendo armazenamento protegido por DPAPI/Secret Service.

O modo temporário funciona sem chaveiro. O backend guarda o perfil numa tabela em memória e mantém somente uma referência aleatória no estado da sessão. O DTO público recebe nome, ID e indicação de perfil temporário, sem a configuração completa. O texto que o próprio usuário cola é limpo quando o modal fecha.

Ao salvar preferências, perfis temporários e referências ram: são filtrados. Se o perfil selecionado era temporário, o arquivo de preferências retém somente os perfis persistentes e usa o primeiro deles; a reconexão ao iniciar é desativada nessa situação. O perfil temporário deve ser importado novamente após fechar o aplicativo. O arquivo .conf original escolhido pelo usuário não é apagado.

A configuração gerada é enviada por stdin no Proxy. No TUN temporário Windows/Linux, o helper também alimenta o motor por stdin, sem criar o JSON que contém a chave. Configurações temporárias dos perfis persistentes no TUN continuam protegidas conforme a implementação anterior. Nenhuma chave é acrescentada ao argv.

A remoção/substituição limpa as entradas de memória que não estão mais referenciadas; os bytes da entrada removida são sobrescritos antes da liberação. Trata-se de não persistir o perfil pelo aplicativo, sem promessa de controlar swap, hibernação ou dumps do sistema operacional.

Um perfil temporário pode coexistir com um perfil salvo de mesmo nome. A importação temporária não apaga o perfil persistente nem suas credenciais; uma regressão desse cenário é verificada no teste de importação/remoção.

## Empacotamento adicional

### tar.gz com install.sh

O bundle contém GUI, motor, helper, política Polkit, ícone, arquivo desktop, instruções e checksums internos. O CI também inclui o arquivo no manifesto externo dos artefatos.

Depois de conferir o checksum da release e extrair:

```bash
./install.sh --check
sudo ./install.sh
discord-tunnel
```

O instalador usa caminhos fixos, verifica os arquivos do bundle, rejeita symlinks nos arquivos de entrada/destino e exige diretórios de destino root sem escrita por outros usuários. Instala GUI/sidecar em /usr/local/bin e helper/sidecar protegido em /usr/lib/discord-tunnel. A política Polkit fica em /usr/share/polkit-1/actions. Não executa o helper extraído como root, nem instala serviço root permanente.

O Proxy pode ser iniciado pelo binário do bundle como usuário comum. O TUN depende da instalação protegida, Polkit e /dev/net/tun. GTK3, WebKitGTK 4.1 e glibc >= 2.35 continuam necessários. O instalador não substitui integração de NixOS ou contorna imutabilidade/sandbox. Ele recusa mistura com pacote já presente em /usr/bin/discord-tunnel.

### pacman x86_64 e aarch64

O novo job usa os .deb do build corrente, verifica o payload e produz pacotes binários com makepkg real, sem recompilar/strip dos executáveis. O pkgrel gerado é 2 para não substituir silenciosamente o pacote publicado de pkgrel 1.

- x86_64: instalação no Arch, pacman -Qkk, bibliotecas e helper TUN em rede isolada.
- aarch64: empacotamento de binários do build Linux ARM64, metadados, proprietário/permissões e hashes. A montagem ocorre num contêiner x64; ela não é apresentada como instalação/teste de desktop Arch ARM.
- A receita pública AUR continua fixada nos hashes da prévia já publicada até a próxima release. Não houve publicação no servidor AUR.

## Preparação da release conjunta

release.yml passa a reunir instaladores Windows, AppImage, .deb, .rpm, .tar.gz e pacotes pacman a partir dos jobs aprovados, com SHA256SUMS consolidado e provenance. Jobs de build mantêm contents: read; as actions continuam fixadas por SHA completo.

Tags com sufixo de prévia são marcadas como prerelease. Para a tag estável, check-release-readiness.py exige os resultados reais em release-acceptance.json: estado aprovado, ambiente, data com fuso e referência de evidência. O arquivo permanece com os cenários pendentes. Os testes desse controle usam registros temporários identificados como fixtures; não alteram o registro de aceitação real.

## Validação desta etapa

Localmente, no Windows:

- 60 testes Rust aprovados, dois testes de rede ignorados por padrão.
- 21 testes React aprovados.
- TypeScript, build Vite, cargo fmt e diff sem erros de espaços.
- sing-box real aceitou configurações por stdin e regras de caminho manual.
- Testes de persistência confirmaram a ausência dos perfis temporários em settings.json.

As primeiras falhas de testes locais ocorreram por permissão na pasta temporária padrão. A repetição em uma pasta gravável do projeto passou sem relaxar as asserções.

O [PR #2](https://github.com/FilipeSix/discord-tunnel/pull/2) reúne a implementação e os resultados de CI. Consulte seus checks para o estado atualizado dos builds Windows/Linux e dos pacotes. Os resultados de desktop real continuam pendentes na [matriz Linux](linux-validation.md), na [matriz Windows](validacao-manual.md) e em [release-acceptance.json](release-acceptance.json).
