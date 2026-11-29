# Discord Tunnel — histórico completo do projeto

> Documento consolidado em **29/11/2026**, considerando o horário de Brasília (America/Sao_Paulo).
> Repositório: https://github.com/FilipeSix/discord-tunnel
> Base de código conferida antes deste relatório: [main em 4e614d2](https://github.com/FilipeSix/discord-tunnel/commit/4e614d2d25fb57f3131065ba7f97685839b370f3).
> Este arquivo é um retrato do trabalho realizado até essa conferência. Os links de commit preservam o estado descrito mesmo que a main evolua.

Continuação posterior a este retrato: [perfis de sessão, seletor manual e novos pacotes da 0.5.0](continuidade-0.5.0.md).

## 1. O que existe hoje

O Discord Tunnel é um aplicativo desktop que procura encaminhar o tráfego do Discord por um servidor de saída fora do Brasil, mantendo os demais aplicativos na conexão normal. A motivação inicial foi o relato de restrições regionais no Discord. O projeto não tem backend próprio pago, assinatura obrigatória do aplicativo nem servidores próprios.

O aplicativo usa Tauri 2 e Rust no backend, React 19 e TypeScript na interface e sing-box 1.14.6 como motor de rede. Há dois tipos de conexão: VPNGate/OpenVPN, para uso rápido sem conta, e WireGuard, com um perfil fornecido pelo usuário. Há também dois modos de encaminhamento: Proxy Leve e TUN Completo.

| Item | Situação conferida |
| --- | --- |
| Visibilidade do repositório | Público |
| Branch principal | main |
| Integração das mudanças Linux | PR #1 mesclado na main |
| Código atual | Versão 0.5.0 nos manifestos; Linux ainda tratado como prévia |
| Download Windows mais recente publicado | v0.4.1, pacote ZIP portátil x64 |
| Download Linux publicado | v0.5.0-linux-preview.1 |
| Pacotes Linux | AppImage, .deb e .rpm em x64 e ARM64; pacote pacman em x86_64 |
| Publicação no servidor AUR | Ainda não realizada; receita pronta no repositório |
| Release final conjunta 0.5.0 | Ainda não publicada |
| Testes automatizados | Aprovados nos builds indicados neste relatório |
| Voz e Go Live prolongados em desktop real | Pendentes de validação documentada |

**Código publicado, pacote gerado e uso real aprovado são estados diferentes.** O projeto tem evidências de compilação, testes e instalação; ainda não deve ser apresentado como certificado em todas as distribuições ou como garantia de qualidade de chamadas.

## 2. Como o projeto começou

O planejamento inicial definiu um aplicativo simples para Windows 10/11 x64, com uma tela principal, bandeja do sistema, conexão rápida e importação de WireGuard. A separação do tráfego por processo foi uma meta desde o início: o objetivo não era ligar uma VPN geral para jogos, navegador e todo o computador.

Os documentos originais estão em:

- [Especificação inicial](superpowers/specs/2026-11-28-discord-tunnel-design.md).
- [Plano inicial de implementação](superpowers/plans/2026-11-28-discord-tunnel-plan.md).

Esses arquivos preservam propostas históricas. Algumas não representam a implementação final: warp-plus, Psiphon e limitações antigas atribuídas ao sing-box aparecem no planejamento, mas **o aplicativo atual usa VPNGate/OpenVPN e WireGuard no sing-box 1.14.6**. Não existe dependência atual de warp-plus.

Não foi registrado como concluído o teste inicial de cinco minutos de transmissão real. Preservar essa distinção evita transformar uma intenção do planejamento em resultado de teste.

## 3. Primeira implementação e evolução até a 0.2.0

### 3.1. Estrutura e motor de rede

Foi criada a estrutura Tauri 2 com frontend React/TypeScript e backend Rust. O trabalho incluiu:

- Integração dos comandos nativos com a interface.
- Download dos componentes externos usados pelo aplicativo.
- Parser de arquivos WireGuard .conf.
- Parser do CSV do VPNGate e das configurações OpenVPN.
- Gerador de configurações do sing-box para OpenVPN e WireGuard, em Proxy e TUN.
- Supervisor dos processos de rede.
- Persistência das preferências e gerenciamento dos processos do Discord.
- Testes da interface e das regras de configuração.

No Windows, um Win32 Job Object passou a associar os processos filhos ao ciclo de vida do aplicativo. O objetivo é encerrar o motor de rede quando o processo responsável fecha, inclusive em encerramentos inesperados cobertos por esse mecanismo.

### 3.2. Uso diário

A evolução inicial acrescentou instância única, bandeja, lista de servidores, logs, inicialização automática e reinício de múltiplas instalações do Discord. Normal, PTB e Canary passaram a ser considerados no gerenciamento de processos.

O aplicativo recebeu tratamento de restauração da inicialização do Discord ao desconectar e persistência atômica das preferências. Também houve correção de uma condição na interface em React 19: alterações de modo ou transporte podiam ser revertidas pelo agrupamento de atualizações; o cálculo passou a considerar a referência mais recente das configurações.

### 3.3. TLS e erros de handshake

Foi adotado native-tls, com Schannel no Windows, além de suporte a gzip e tentativas limitadas nas consultas e verificações de saída. Essa decisão trata a compatibilidade TLS do serviço utilizado, sem desativar a validação dos certificados.

A mensagem vista durante o desenvolvimento — falha no teste de conexão com “unexpected EOF during handshake” — indica que uma negociação TLS foi encerrada antes de concluir. Ela, isoladamente, não prova que todo o túnel esteja indisponível: pode refletir o servidor gratuito, o caminho da conexão ou o serviço que verifica o IP. As melhorias seguintes passaram a distinguir melhor a indisponibilidade dos verificadores e a conectividade do Discord.

### 3.4. Publicação 0.2.0

A versão 0.2.0 foi publicada com instaladores Windows .exe e .msi. Essa é uma etapa histórica, anterior ao endurecimento de segurança da 0.3.0.

## 4. Base de segurança 0.3.0

A 0.3.0 consolidou proteções que foram preservadas durante a evolução posterior.

| Proteção | Finalidade |
| --- | --- |
| Helper TUN nativo no Windows | Concentrar operações elevadas no backend nativo |
| Verificação SHA-256 de sidecars | Rejeitar componentes de rede diferentes dos esperados |
| Actions fixadas por SHA completo | Evitar depender de uma referência de action que possa mudar |
| DPAPI no Windows | Proteger credenciais WireGuard persistidas para o usuário do Windows |
| CSP e permissões Tauri restritas | Reduzir a superfície disponível ao WebView |
| APIs Win32 para processos | Evitar gerenciamento de processos por comandos shell montados com texto |
| Validação de endpoints públicos | Rejeitar destinos privados/locais inadequados para o upstream |
| Allowlist OpenVPN | Aceitar apenas cifras e autenticações previstas pelo parser |
| Sonda local autenticada no TUN | Evitar que a porta de teste vire um encaminhador aberto |
| Bloqueio de destinos privados na sonda | Evitar uso da sonda para acessar a rede local |
| Validação de perfis e limites de importação | Rejeitar entradas malformadas e excessivas |

A proteção de credenciais não significa que o motor funcione sem receber segredos em memória. Ele precisa de uma configuração durante a conexão. A distinção é entre armazenamento persistente protegido e configurações efêmeras necessárias à execução; no Linux, estas últimas usam diretórios e arquivos privados, descritos adiante.

A release 0.3.0 mantém os instaladores históricos .exe/.msi e o manifesto SHA256SUMS.txt.

## 5. Confiabilidade e desempenho: ciclo 0.4.0 / publicação 0.4.1

A preocupação com servidores distantes e velocidade levou a melhorar a escolha dos servidores, o monitoramento e a recuperação. Não foram criados servidores próprios nem uma API paga.

### 5.1. Escolha de servidores mais informada

A seleção combina os dados do VPNGate com medições feitas no computador e histórico local:

- Até 16 candidatos são sondados.
- Há no máximo quatro sondas simultâneas.
- As medições têm cache de três minutos.
- O histórico mantém até 256 servidores.
- Sucessos, falhas e latência aproximada entram na classificação.
- Falhas consecutivas geram penalidade e intervalo de preferência de um a cinco minutos.
- Um servidor UDP não é eliminado apenas por não responder à sonda TCP.

Isso melhora a chance de escolher uma conexão útil, mas não cria servidores próximos onde não existem e não garante menor latência. A medida TCP é uma estimativa: não equivale a medir perda de pacotes, upload ou qualidade de mídia.

O histórico é salvo em server-history.json, no diretório de dados do aplicativo.

### 5.2. Monitoramento do túnel

O aplicativo passou a verificar conectividade HTTPS e país de saída periodicamente, além de observar se o motor continua vivo.

- Intervalo normal de verificação: 30 segundos.
- No Proxy, três verificações consecutivas com falha podem iniciar recuperação.
- A recuperação tem até três tentativas, com intervalos progressivos.
- A porta SOCKS local é preservada entre tentativas, para manter compatibilidade com a inicialização do Discord.
- Uma falha isolada não derruba automaticamente a sessão.
- Se os serviços de IP falham, mas o Discord responde pelo túnel, a conexão é preservada com aviso de país não reconfirmado.
- Uma saída confirmada no Brasil é rejeitada sem esperar três falhas.
- No TUN, a interface solicita reconexão manual em vez de provocar novas elevações inesperadas.

### 5.3. Cancelamento, avisos e diagnóstico

Foi acrescentado cancelamento de conexão em andamento e melhor separação entre o estado do túnel e erros secundários. Uma falha ao salvar preferências ou reiniciar o Discord não deve substituir indevidamente o resultado da conexão.

O diagnóstico remove padrões de credenciais, chaves privadas, blocos PEM e endereços de proxy com dados sensíveis. Foram adicionados testes para essa higienização. Isso não substitui revisar relatórios antes de compartilhá-los, especialmente quando contêm dados de rede pessoais.

A interface informa diferenças entre o país solicitado e a saída efetivamente verificada.

### 5.4. Perfis WireGuard

O suporte inicial a um perfil evoluiu para gerenciamento de até 20 perfis:

- Importar, selecionar, substituir pelo mesmo nome e remover.
- Migrar o perfil único anterior.
- Testar um perfil separadamente, com limite de 40 segundos.
- Fazer esse teste em Proxy Leve, sem reiniciar o Discord.
- Manter as credenciais no backend protegido, sem retorná-las à interface como configuração completa.

O aplicativo não fornece automaticamente uma conta ou servidor WireGuard próprio. O usuário precisa de um perfil de um serviço compatível e deve conferir as condições atuais desse serviço. WireGuard é uma alternativa de protocolo; não garante, sozinho, melhor rota ou velocidade.

### 5.5. Resultado publicado para Windows

A 0.4.0 aparece como marco interno de implementação e testes. A publicação feita depois das melhorias visuais foi a **0.4.1**, com um ZIP portátil x64.

O ZIP inclui aplicativo, sing-box, Wintun, instruções e hashes. Todos os arquivos precisam ser extraídos juntos. A release 0.4.1 **não contém um novo MSI ou instalador NSIS**: o download publicado é o pacote portátil.

## 6. Interface e ícone

O pedido foi modernizar a apresentação mantendo o aplicativo direto e sem excesso de elementos decorativos.

Foram atualizados:

- Tela principal, hierarquia visual e apresentação de status.
- Tema grafite e estilos em App.css.
- Preferências recolhíveis.
- Controles de modo e transporte.
- Lista de servidores, logs e gerenciamento WireGuard.
- Mensagens de conexão, cancelamento, avisos e recuperação.
- Navegação dos modais com controle de foco, Tab/Shift+Tab, Escape e retorno do foco.
- Ícone do aplicativo em PNG/ICO e imagem usada na interface.

A interface usa React 19 e Lucide. As versões efetivas ficam registradas no pnpm-lock.yaml; o relatório não depende de afirmar que são as versões mais novas disponíveis no mercado.

A conferência visual histórica foi feita numa prévia Tauri isolada com dados simulados, cobrindo tela principal, preferências, perfis, servidores e estados de conexão. Esse procedimento não abriu túneis nem demonstrou uma chamada real.

## 7. Linux 0.5.0: mesmo repositório e núcleo compartilhado

O suporte Linux foi incorporado ao mesmo código, com adaptadores por plataforma. O núcleo continua compartilhando parsers, configurações do motor, seleção, preferências, diagnóstico e o protocolo do helper.

| Responsabilidade | Windows | Linux |
| --- | --- | --- |
| Inicialização automática | Integração própria do Windows | Arquivo desktop XDG |
| Descoberta e reinício do Discord | APIs e caminhos Windows | Nativo, Flatpak, Snap e runtimes conhecidos |
| Segredos WireGuard | DPAPI | Secret Service por D-Bus |
| Processos filhos | Win32 Job Object | PR_SET_PDEATHSIG e supervisão |
| TUN elevado | Helper nativo/UAC | Helper nativo/Polkit |
| WebView | WebView2 | WebKitGTK |
| Distribuição | Portátil, NSIS/MSI conforme a release/build | AppImage, .deb, .rpm e pacman |

Os builds Windows continuaram sendo verificados no CI durante a adição do Linux. Isso fornece evidência de ausência de regressões nas verificações automatizadas, sem substituir testes manuais de todas as funções.

### 7.1. ABI, OpenSSL e certificados

A base dos builds Linux passou para Ubuntu 22.04, com glibc 2.35. Isso reduz a exigência de uma glibc muito recente e amplia o alcance das distribuições modernas.

No Linux, OpenSSL é compilado de forma estática, evitando depender diretamente da versão de libssl da distribuição. openssl-probe procura o repositório de certificados do sistema antes da inicialização da aplicação.

GTK e WebKitGTK continuam dependências do desktop. O pacote não se torna automaticamente compatível com Alpine/musl, glibc anterior a 2.35 ou qualquer sistema imutável sem integração adequada.

### 7.2. Discord nativo, Flatpak, Snap e Vesktop

A detecção deixou de depender apenas de poucos caminhos fixos. A busca inclui:

- Discord Normal, PTB e Canary em diretórios usuais de pacotes e instalações locais.
- Caminhos em /usr/lib, /usr/lib64, /usr/share e /opt.
- Caminhos XDG, launchers conhecidos do NixOS e runtimes atualizados.
- Deduplicação de symlinks e limites de busca.
- Vesktop nativo.
- Snap em /snap/bin/discord.
- Flatpak com uma lista estrita de IDs.

IDs Flatpak aceitos:

- com.discordapp.Discord
- com.discordapp.DiscordCanary
- dev.vencord.Vesktop

O reinício usa argv explícito, sem sh -c. A identificação dos processos nativos confere caminho e UID; o encerramento Flatpak usa o ID exato permitido. Não é feito encerramento amplo de qualquer processo com um nome parecido.

A descoberta implementada não comprova automaticamente áudio e vídeo em todas essas embalagens. O seletor manual de executável, sugerido como opcional, ainda não foi implementado.

### 7.3. Chaveiro nativo por D-Bus

A primeira prévia Linux utilizava secret-tool. Essa dependência externa foi substituída por Secret Service nativo, usando secret-service com Tokio/OpenSSL e sessão DH.

- Não depende de /usr/bin/secret-tool nem de libsecret-tools.
- Integra com provedores de org.freedesktop.secrets.
- settings.json guarda referências opacas e aleatórias, não o perfil em texto puro.
- Sem um chaveiro disponível/desbloqueado, a importação falha com orientação clara.
- Não existe fallback silencioso para salvar chave privada em arquivo.
- Modo opcional somente em memória ainda não foi adicionado.
- Perfis protegidos por DPAPI no Windows precisam ser importados novamente no Linux.

GNOME Keyring foi usado na validação automatizada isolada. KWallet e KeePassXC são integrações previstas pelo protocolo, mas sua aceitação em desktops reais permanece pendente.

### 7.4. Arquivos privados e ciclo de vida

No Linux, a infraestrutura de arquivos usa diretórios 0700 e arquivos 0600 para dados privados de execução. A abertura de arquivo privado rejeita symlinks.

A criação dos filhos usa PR_SET_PDEATHSIG com SIGKILL, além de supervisão explícita. O código de pre_exec foi estruturado para não executar operações inseguras para esse ponto do ciclo do processo.

Autostart usa o padrão XDG, com escaping do comando e preservação do caminho original do AppImage.

### 7.5. Wayland, NVIDIA, FUSE e bandeja

Foi incluída a flag --software-render. Antes de GTK/Tauri inicializar, ela configura WEBKIT_DISABLE_DMABUF_RENDERER=1. Há também fallback automático quando Wayland e o driver NVIDIA proprietário são detectados, respeitando uma escolha de ambiente já definida pelo usuário.

Isso não desativa o sandbox do WebKit.

A ausência de biblioteca de bandeja é detectada antes de inicializar o backend correspondente. Quando a bandeja não está disponível, a janela continua visível e fechar encerra o aplicativo.

Para AppImage sem FUSE2, foi documentado APPIMAGE_EXTRACT_AND_RUN=1. Extrair o AppImage não libera o TUN: a aplicação mantém a exigência de instalação nativa protegida.

## 8. TUN Completo no Linux

### 8.1. Por que existe separado do Proxy

O Proxy Leve configura o encaminhamento do Chromium/Discord por SOCKS e resolução remota. Ele não garante que todo o tráfego WebRTC UDP de voz e transmissão siga esse caminho.

O TUN aplica regras de processo/caminho para encaminhar TCP e UDP associados ao Discord. Ele foi implementado como a opção destinada a esse cenário, mas a confirmação prática de voz/Go Live ainda depende dos testes reais registrados como pendentes.

### 8.2. Elevação e comunicação

A GUI roda como usuário comum. Os pacotes nativos instalam:

- /usr/lib/discord-tunnel/tun-helper
- /usr/lib/discord-tunnel/sing-box
- /usr/share/polkit-1/actions/com.discordtunnel.desktop.tun.policy

O helper e o sidecar pertencem a root e ficam em caminhos fixos protegidos. A autorização usa pkexec/Polkit, com auth_admin_keep para uma sessão local ativa. Não foi instalado um serviço root permanente.

A configuração e o token são enviados por pipe anônimo herdado. No Linux, eles não são colocados na linha de comando, onde poderiam aparecer em ps ou /proc.

O helper elevado revalida a requisição: endpoint público, campos de WireGuard/OpenVPN, autenticação da sonda, identidade da GUI e integridade dos binários. A identidade e a vida do processo da GUI são acompanhadas com pidfd.

### 8.3. Configuração, rotas e encerramento

- Interface: discord-tun.
- Configuração e log efêmeros: /run/discord-tunnel.
- Diretório root 0700 e arquivos 0600.
- Sonda local autenticada e rejeição de destinos privados.
- Regras por processo/caminho e limitação ao UID da sessão.
- Tabela própria 20235 e prioridades 30235–30245.
- Verificação de colisões antes de iniciar.
- Sem alteração global de DNS do systemd-resolved.
- Higienização e limite de tamanho dos logs.
- STOP, EOF, morte da GUI ou queda do motor iniciam o encerramento supervisionado.
- Tentativa de término limpo antes do SIGKILL.
- Limpeza de configuração, interface e regras nos cenários cobertos pela supervisão.

Um SIGKILL no próprio supervisor ou uma pane de kernel não executa destructors. A recuperação desse caso extremo permanece pendente de teste em VM; não há promessa de limpeza infalível em qualquer interrupção.

### 8.4. Por que o AppImage não ativa TUN

O AppImage pode executar numa montagem FUSE isolada. Elevar seu executável temporário como root não oferece a mesma base de confiança de um helper instalado e protegido.

Por isso, o AppImage mantém Proxy Leve e mostra a necessidade de pacote nativo para TUN. O aplicativo não copia um helper para /tmp para elevá-lo, nem recomenda setcap em executáveis graváveis pelo usuário.

A disponibilidade do TUN também depende de /dev/net/tun, pkexec, helper/sidecar válidos e ausência de sandbox incompatível.

## 9. Empacotamento Linux e ARM64

O download de sing-box 1.14.6 passou a selecionar x86_64 ou aarch64, com SHA-256 pinado para cada arquitetura.

| Formato | Arquiteturas publicadas | Uso |
| --- | --- | --- |
| AppImage | x86_64 e aarch64 | Uso portátil em Proxy |
| .deb | amd64 e arm64 | Instalação nativa, Proxy e infraestrutura TUN |
| .rpm | x86_64 e aarch64 | Instalação nativa, Proxy e infraestrutura TUN |
| .pkg.tar.zst | x86_64 | Pacote nativo pacman para Arch e derivados |

O RPM recebeu um empacotamento específico com rpmbuild a partir do mesmo payload do .deb. Isso evita a dependência exclusiva de bandeja introduzida pelo empacotador padrão, recomenda bibliotecas compatíveis e preserva os executáveis sem strip/relink.

Não existe instalador universal que resolva sozinho as políticas de NixOS, SteamOS, Bazzite e demais sistemas imutáveis. Não foi publicado um .tar.gz com install.sh nem um pacote Flatpak do próprio Discord Tunnel.

### 9.1. Pacote nativo Arch

A necessidade de um instalador nativo para Arch foi resolvida depois da primeira publicação Linux.

O pacote discord-tunnel-bin-0.5.0-1-x86_64.pkg.tar.zst foi criado com makepkg dentro de uma imagem oficial Arch fixada por digest. Os binários vieram do .deb já verificado; não houve recompilação nem strip desses executáveis.

Foram verificados metadados .PKGINFO, .BUILDINFO e .MTREE, instalação com pacman, pacman -Qkk, dependências, resolução de símbolos, dono/permissões e correspondência dos hashes com os binários originais.

O helper instalado foi testado numa rede isolada. Um detalhe corrigido no próprio teste foi a resposta SOCKS otimista: o sucesso do handshake não demonstra acesso ao destino. O teste final acompanha o fluxo de dados e confirma que um destino privado escutando não recebe conexão.

A receita PKGBUILD e a .SRCINFO estão prontas, com hashes reais. Isso **não significa publicação no servidor aur.archlinux.org**. Também não há pacote pacman ARM64 publicado/testado nesta etapa.

## 10. CI, publicação e integração no GitHub

Os workflows passaram a cobrir Windows e Linux no mesmo repositório:

- release.yml: pipeline para builds Windows/Linux e publicação conjunta por tag.
- linux.yml: build/testes Linux x64 e ARM64, reutilizável pelo pipeline de release.
- publish-linux-preview.yml: publicação controlada dos pacotes Linux previamente aprovados.
- arch-release.yml: geração, instalação, testes e publicação do pacote Arch.

As actions permanecem fixadas por SHA completo. Os jobs de build usam contents: read; as permissões de escrita ficam nos jobs de publicação. Os publicadores da prévia/Arch usam artefatos verificados, sem executar novamente código da aplicação no job privilegiado.

A release Linux começou como draft, recebeu os artefatos aprovados e só depois foi publicada. O fluxo foi corrigido para consultar adequadamente os assets do draft. O manifesto SHA256SUMS.txt foi ampliado quando o pacote Arch foi anexado, preservando os seis pacotes originais.

Foram geradas attestations de proveniência da preparação/publicação dos pacotes. Como os seis binários Linux foram reaproveitados do build aprovado, essa attestation não deve ser descrita como uma recompilação na etapa de publicação.

O código foi integrado à main pelo [PR #1](https://github.com/FilipeSix/discord-tunnel/pull/1), no merge 4e614d2. Na conferência anterior a este relatório, os 85 arquivos versionados da pasta correspondiam aos 85 arquivos da árvore publicada.

Dependências instaladas, diretórios de build, configurações pessoais e chaves não são o conteúdo do repositório. Os binários distribuíveis ficam nas Releases; os fontes, scripts e documentação ficam na main.

Os workflows automatizam builds/publicações nos eventos configurados. Não foi implementado um atualizador automático dentro do aplicativo nem uma sincronização contínua de qualquer edição local para o GitHub.

## 11. Evidências e resultados dos testes

Os resultados abaixo são históricos já registrados e reconferidos no GitHub. A criação deste relatório não voltou a executar toda a suíte, pois não altera o funcionamento do aplicativo.

### 11.1. Base Windows 0.4.1

- TypeScript e 17 testes de interface aprovados na etapa visual.
- Base funcional com 52 testes Rust locais aprovados.
- Dois testes de rede ignorados por padrão.
- Configurações OpenVPN/WireGuard, Proxy/TUN, verificadas com o sing-box real.
- Build Windows e pacote portátil gerados.
- A limitação inicial de download das ferramentas MSI/NSIS foi superada posteriormente no CI da etapa Linux.

Consulte [a validação Windows](validacao-manual.md). Os números históricos são diferentes dos atuais porque novos testes foram adicionados.

### 11.2. Build compartilhado Windows/Linux

[Execução 46253286422 — aprovada](https://github.com/FilipeSix/discord-tunnel/actions/runs/46253286422), no código f456b814:

| Verificação | Resultado registrado |
| --- | --- |
| Frontend | 19 testes React; TypeScript e Vite aprovados |
| Formatação Rust | Aprovada |
| Rust Windows | 55 testes aprovados; dois testes de rede ignorados |
| Rust Linux x64 | 55 testes aprovados; três especiais ignorados na suíte principal |
| Rust Linux ARM64 | 55 testes aprovados; três especiais ignorados na suíte principal |
| Testes especiais executados separadamente | TLS VPNGate real e TUN elevado em rede isolada, nas duas arquiteturas |
| Configuração do motor | sing-box check para OpenVPN/WireGuard em Proxy/TUN |
| ABI Linux | glibc até 2.35; sem dependência direta dinâmica do OpenSSL do aplicativo |
| Pacotes Linux | Conteúdo, hashes e permissões .deb/.rpm aprovados |
| Interface Linux | Abertura do AppImage e confirmação do frontend sob Xvfb |
| Empacotamento Windows | NSIS e MSI gerados com sucesso |

Os testes do helper verificaram autenticação, UID, STOP, morte da GUI, queda do motor e limpeza. Teste isolado não equivale a tráfego real de mídia do Discord.

### 11.3. Arch instalado

[Execução 46256283914 — aprovada](https://github.com/FilipeSix/discord-tunnel/actions/runs/46256283914), no código 35733eea:

- Build nativo makepkg e instalação pacman.
- Integridade, permissões, hashes, dependências e ABI.
- Teste real do binário instalado do helper, sem depender de uma simulação de suas respostas.
- Rede do contêiner isolada antes do teste TUN.
- Rejeição de sonda sem autenticação.
- Bloqueio de destino privado verificado no fluxo de dados.
- Ausência dos segredos de teste na linha de comando dos processos e nas saídas conferidas.
- Encerramento por STOP, morte da GUI e queda do motor.
- Limpeza de interface, regras e arquivos efêmeros nos cenários executados.
- Publicação do pacote, atualização dos checksums e provenance.

O teste do helper não automatizou a digitação da senha num prompt Polkit de desktop.

### 11.4. Proveniência publicada

- [Publicação da prévia Linux](https://github.com/FilipeSix/discord-tunnel/actions/runs/46254990586).
- [Attestation da preparação/publicação Linux](https://github.com/FilipeSix/discord-tunnel/attestations/73673495).
- [Attestation da publicação Arch](https://github.com/FilipeSix/discord-tunnel/attestations/73675805).

## 12. O que ainda precisa ser feito ou confirmado

| Pendência | O que falta comprovar |
| --- | --- |
| Voz/Go Live reais | Pelo menos dez minutos com Discord nativo e Flatpak |
| Split tunneling real | Discord no túnel; navegador e outros programas mantendo a saída original |
| Dois desktops Linux diferentes | Abertura, conexão e uso nas distribuições escolhidas |
| Wayland/NVIDIA | Captura, renderização e fallback em hardware real |
| Polkit interativo | Autorização, cancelamento e troca de servidor em sessão gráfica real |
| KWallet/KeePassXC | Importação e uso de perfis em desktops reais com esses provedores |
| Snap e Vesktop | Reinício e conexão reais |
| Desktops mínimos | Ausência de bandeja, agente Polkit e chaveiro, além de autostart |
| Sistemas imutáveis/NixOS | Integração e permissões específicas |
| Interrupções de rede e suspensão | Comportamento em sessões reais prolongadas |
| SIGKILL do supervisor | Recuperação de rotas num ambiente descartável |
| Windows: mídia e isolamento | Concluir a matriz manual de chamadas, transmissão e tráfego por processo |
| AUR público | Publicar e manter a receita no servidor AUR |
| Pacote pacman ARM64 | Gerar e validar em ambiente apropriado |
| Release final 0.5.0 | Decidir a promoção depois da aceitação, sem confundir prévia com estável |
| Seletor manual de Discord | Recurso opcional ainda não implementado |
| WireGuard somente em RAM | Modo opcional ainda não implementado |
| .tar.gz + install.sh | Formato opcional ainda não entregue |

Não há garantia de 1080p60, latência mínima, upload estável ou disponibilidade permanente de servidores gratuitos. O projeto não mede automaticamente qualidade audiovisual, perda de pacotes de mídia ou throughput de upload.

## 13. Como instalar e testar o que já está publicado

### Windows

Baixe a [release 0.4.1](https://github.com/FilipeSix/discord-tunnel/releases/tag/v0.4.1), extraia todos os arquivos do ZIP juntos e abra discord-tunnel.exe. Feche a versão antiga pela bandeja antes de substituir os arquivos. O pacote requer WebView2.

### Ubuntu/Debian e derivados x64

Baixe o .deb e o manifesto da [prévia Linux](https://github.com/FilipeSix/discord-tunnel/releases/tag/v0.5.0-linux-preview.1), abra o terminal no diretório dos downloads e execute:

```bash
sha256sum --check --ignore-missing SHA256SUMS.txt
sudo apt install ./discord-tunnel_0.5.0_amd64.deb
discord-tunnel
```

### Arch e derivados x64

```bash
sha256sum --check --ignore-missing SHA256SUMS.txt
sudo pacman -U ./discord-tunnel-bin-0.5.0-1-x86_64.pkg.tar.zst
discord-tunnel
```

A GUI abre como usuário comum. A autorização de administrador é solicitada para TUN. Um desktop mínimo precisa de agente Polkit e, para guardar WireGuard, de um chaveiro compatível.

### Fedora/openSUSE e ARM64

Os .rpm e .deb ARM64 estão na mesma prévia. Use o arquivo da arquitetura do sistema e o gerenciador da distribuição. A presença do pacote não substitui a aceitação no desktop específico.

### AppImage

```bash
chmod +x ./discord-tunnel-0.5.0-linux-x86_64.AppImage
APPIMAGE_EXTRACT_AND_RUN=1 ./discord-tunnel-0.5.0-linux-x86_64.AppImage
```

Nesse formato, use Proxy Leve. Para TUN, instale o pacote nativo correspondente.

### Testar Linux mantendo o Windows

Uma máquina virtual com Linux permite testar instalação, interface, autorização e conexão sem trocar o sistema principal. O Discord e o Discord Tunnel precisam estar ambos dentro dela.

Para o teste, registre o IP do navegador da máquina virtual antes e durante o túnel, faça uma chamada/transmissão, desconecte e confira se a internet e as rotas voltam ao estado esperado. Testar apenas o navegador do Windows não demonstra o split tunneling dentro da VM.

Depois de desconectar, estes comandos ajudam a conferir o Linux:

```bash
ip link show discord-tun
ip -4 rule
ip -6 rule
ip -4 route show table 20235
ip -6 route show table 20235
```

A interface discord-tun deve estar ausente após o encerramento supervisionado. Compare regras/rotas com o estado anterior; não apague regras de outras aplicações. Virtualização não reproduz todas as condições de GPU, Wayland e captura de tela de um desktop físico.

## 14. Downloads publicados e integridade

A lista abaixo foi obtida dos assets públicos do GitHub no momento deste relatório. Os arquivos de download não são reconstituídos a partir do estado atual da main: cada release mantém seus próprios binários.


### v0.5.0-linux-preview.1

[Ver release](https://github.com/FilipeSix/discord-tunnel/releases/tag/v0.5.0-linux-preview.1). Publicada em 29/11/2026, 08:00, horário de Brasília.

| Arquivo publicado | SHA-256 informado pelo GitHub |
| --- | --- |
| [discord-tunnel-0.5.0-1.aarch64.rpm](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.5.0-linux-preview.1/discord-tunnel-0.5.0-1.aarch64.rpm) | `d779b27e043679b562a4f5082232a3f12c1972e48219b9cd8688a9ddca7b4494` |
| [discord-tunnel-0.5.0-1.x86_64.rpm](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.5.0-linux-preview.1/discord-tunnel-0.5.0-1.x86_64.rpm) | `882a62c86af54c5dfc00d0a94b50ac869204deda9ae233d540b443dde2584924` |
| [discord-tunnel-0.5.0-linux-aarch64.AppImage](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.5.0-linux-preview.1/discord-tunnel-0.5.0-linux-aarch64.AppImage) | `04dbecfb89cbb6492cda5eaa2157d338c27506a696353388c625741df8a15bdf` |
| [discord-tunnel-0.5.0-linux-x86_64.AppImage](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.5.0-linux-preview.1/discord-tunnel-0.5.0-linux-x86_64.AppImage) | `ee9dffe7fb574491b3e605bb95f8955521092b975696280f2f379a5eec2f6e28` |
| [discord-tunnel-bin-0.5.0-1-x86_64.pkg.tar.zst](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.5.0-linux-preview.1/discord-tunnel-bin-0.5.0-1-x86_64.pkg.tar.zst) | `f264a3c4946a19f225750dd5523af1016d807bde8114f6f03a512b38891e5047` |
| [discord-tunnel_0.5.0_amd64.deb](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.5.0-linux-preview.1/discord-tunnel_0.5.0_amd64.deb) | `e31dc39625dfca369d3c0d3acd695455676f449c7643869a67d457eedd5099e9` |
| [discord-tunnel_0.5.0_arm64.deb](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.5.0-linux-preview.1/discord-tunnel_0.5.0_arm64.deb) | `86b9480943a8c5d9d6a7c59579a15b68f1b47803c46440ee42a75245b4d91676` |
| [SHA256SUMS.txt](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.5.0-linux-preview.1/SHA256SUMS.txt) | `dee837bb4db7612239d72f93702abd5c5ed6619ed12b4d0453383f790f84fe5e` |

### v0.4.1

[Ver release](https://github.com/FilipeSix/discord-tunnel/releases/tag/v0.4.1). Publicada em 28/11/2026, 19:31, horário de Brasília.

| Arquivo publicado | SHA-256 informado pelo GitHub |
| --- | --- |
| [discord-tunnel-0.4.1-portable.zip](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.4.1/discord-tunnel-0.4.1-portable.zip) | `962ffb11c34640f66cd13d26ccdfb8f1e41f8bf60994a975faf4bbe39e77bd42` |

### v0.3.0

[Ver release](https://github.com/FilipeSix/discord-tunnel/releases/tag/v0.3.0). Publicada em 28/11/2026, 16:40, horário de Brasília.

| Arquivo publicado | SHA-256 informado pelo GitHub |
| --- | --- |
| [Discord.Tunnel_0.3.0_x64-setup.exe](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.3.0/Discord.Tunnel_0.3.0_x64-setup.exe) | `a9c0e8dc9f490ea475d43ec7bf2423182d0a41dbd5bf08ca7fdfb6acb47c66c1` |
| [Discord.Tunnel_0.3.0_x64_en-US.msi](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.3.0/Discord.Tunnel_0.3.0_x64_en-US.msi) | `2305e42dd4e21963a54e81e835949fb7d3e3940decc3ea3eecec6b82804acbb6` |
| [SHA256SUMS.txt](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.3.0/SHA256SUMS.txt) | `725ca6b6e3982c5f14e1d2f01ac0321f2a161bd89bc25bbf2edb4e8679e9c48c` |

### v0.2.0

[Ver release](https://github.com/FilipeSix/discord-tunnel/releases/tag/v0.2.0). Publicada em 28/11/2026, 16:11, horário de Brasília.

| Arquivo publicado | SHA-256 informado pelo GitHub |
| --- | --- |
| [Discord.Tunnel_0.2.0_x64-setup.exe](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.2.0/Discord.Tunnel_0.2.0_x64-setup.exe) | `47b3bdecbd47ad5bdfc0f6ec278e22ce7148f6a8c8248b2ad84edb0cbbff2827` |
| [Discord.Tunnel_0.2.0_x64_en-US.msi](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.2.0/Discord.Tunnel_0.2.0_x64_en-US.msi) | `bbe3e1a85cebd8f3a9af69096622cdc3addc3331e53f1a233b9f26336c97e2aa` |

## 15. Inventário dos arquivos e mudanças desde a 0.3.0

A comparação [v0.3.0 até a main conferida](https://github.com/FilipeSix/discord-tunnel/compare/v0.3.0...4e614d2d25fb57f3131065ba7f97685839b370f3) registra **68 arquivos com alteração**, sendo **37 adicionados** e **31 modificados**, com **5.643 linhas adicionadas** e **886 removidas** nos diffs textuais do GitHub. Os ícones binários também mudaram, sem contagem textual de linhas.

A árvore anterior ao relatório contém **85 arquivos**. A tabela lista todos, inclusive os já existentes na 0.3.0; “mantido” significa sem alteração no comparativo posterior àquela tag, não ausência de implementação anterior. Este relatório acrescenta mais um documento e um link no README; esses ajustes de documentação não entram nos números do comparativo congelado acima.

| Arquivo | Desde a 0.3.0 | Papel no projeto |
| --- | --- | --- |
| [.github/workflows/arch-release.yml](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/.github/workflows/arch-release.yml) | Adicionado | Build makepkg, instalação/testes Arch e publicação separada do pacote nativo. |
| [.github/workflows/linux.yml](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/.github/workflows/linux.yml) | Adicionado | Build e validação Linux x64/ARM64, ABI, chaveiro e helper. |
| [.github/workflows/publish-linux-preview.yml](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/.github/workflows/publish-linux-preview.yml) | Adicionado | Publicação da prévia a partir dos artefatos aprovados e checksums. |
| [.github/workflows/release.yml](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/.github/workflows/release.yml) | Modificado | Build Windows/Linux e publicação conjunta por tag com provenance. |
| [.gitignore](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/.gitignore) | Modificado | Exclusão de dependências, builds, sidecars locais e dados sensíveis. |
| [README.md](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/README.md) | Modificado | Apresentação, instalação, recursos atuais e comandos de desenvolvimento. |
| [docs/linux-validation.md](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/docs/linux-validation.md) | Adicionado | Resultados automatizados Linux/Arch e matriz de aceitação pendente. |
| [docs/linux.md](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/docs/linux.md) | Adicionado | Instalação Linux, formatos, chaveiro, TUN, desktop e limitações. |
| [docs/superpowers/plans/2026-11-28-discord-tunnel-plan.md](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/docs/superpowers/plans/2026-11-28-discord-tunnel-plan.md) | Modificado | Plano original de execução, preservado com ressalvas de estado atual. |
| [docs/superpowers/specs/2026-11-28-discord-tunnel-design.md](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/docs/superpowers/specs/2026-11-28-discord-tunnel-design.md) | Modificado | Especificação e propostas históricas de arquitetura. |
| [docs/validacao-manual.md](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/docs/validacao-manual.md) | Adicionado | Resultados históricos Windows e procedimentos manuais pendentes. |
| [index.html](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/index.html) | Mantido | Entrada HTML do frontend. |
| [package.json](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/package.json) | Modificado | Versão, scripts e dependências frontend/Tauri. |
| [packaging/aur/.SRCINFO](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/packaging/aur/.SRCINFO) | Adicionado | Metadados gerados pelo makepkg para a receita nativa. |
| [packaging/aur/PKGBUILD](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/packaging/aur/PKGBUILD) | Adicionado | Receita pacman com fontes .deb e SHA-256 fixos. |
| [packaging/linux/com.discordtunnel.desktop.tun.policy](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/packaging/linux/com.discordtunnel.desktop.tun.policy) | Adicionado | Política de autorização Polkit para o helper instalado. |
| [pnpm-lock.yaml](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/pnpm-lock.yaml) | Mantido | Versões resolvidas e integridade das dependências JavaScript. |
| [scripts/build-arch-package.sh](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/scripts/build-arch-package.sh) | Adicionado | Preparação, geração e verificações do pacote em contêiner Arch. |
| [scripts/build-linux.sh](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/scripts/build-linux.sh) | Adicionado | Orquestração do bundle Linux e RPM compatível. |
| [scripts/cargo-test-binary.py](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/scripts/cargo-test-binary.py) | Adicionado | Localização de executáveis de testes via metadados JSON do Cargo. |
| [scripts/check-linux-abi.py](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/scripts/check-linux-abi.py) | Adicionado | Conferência de requisitos de ABI dos binários Linux. |
| [scripts/check-linux-packages.sh](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/scripts/check-linux-packages.sh) | Adicionado | Conteúdo, dono, permissões e integridade dos pacotes. |
| [scripts/download-sidecars-linux.sh](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/scripts/download-sidecars-linux.sh) | Adicionado | Download x64/ARM64 do sing-box com SHA-256 pinado. |
| [scripts/download-sidecars.ps1](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/scripts/download-sidecars.ps1) | Mantido | Download e verificação dos componentes Windows. |
| [scripts/package-linux-rpm.sh](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/scripts/package-linux-rpm.sh) | Adicionado | RPM criado do payload Debian, com bandeja opcional. |
| [scripts/package-portable.ps1](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/scripts/package-portable.ps1) | Adicionado | ZIP portátil Windows com instruções e hashes. |
| [scripts/spike-proxy-test.ps1](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/scripts/spike-proxy-test.ps1) | Mantido | Script histórico de apoio ao teste inicial de Proxy. |
| [scripts/stage-linux-helper.sh](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/scripts/stage-linux-helper.sh) | Adicionado | Preparação de helper, sidecar e política para empacotamento. |
| [scripts/test-arch-package.py](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/scripts/test-arch-package.py) | Adicionado | Verificação de metadados e igualdade do payload Arch/Debian. |
| [scripts/test-arch-tun.py](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/scripts/test-arch-tun.py) | Adicionado | Teste do helper instalado em rede isolada e cenários de limpeza. |
| [scripts/update-aur.py](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/scripts/update-aur.py) | Adicionado | Atualização da receita a partir de um manifesto de release verificado. |
| [src-tauri/Cargo.lock](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/Cargo.lock) | Modificado | Resolução exata das dependências Rust. |
| [src-tauri/Cargo.toml](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/Cargo.toml) | Modificado | Versão, binários e dependências Rust por plataforma. |
| [src-tauri/build.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/build.rs) | Modificado | Integração do build e hashes dos componentes externos. |
| [src-tauri/capabilities/default.json](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/capabilities/default.json) | Mantido | Permissões nativas disponíveis à janela Tauri. |
| [src-tauri/gen/schemas/acl-manifests.json](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/gen/schemas/acl-manifests.json) | Mantido | Schema gerado pelo Tauri para capacidades/permissões e ferramentas. |
| [src-tauri/gen/schemas/capabilities.json](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/gen/schemas/capabilities.json) | Mantido | Schema gerado pelo Tauri para capacidades/permissões e ferramentas. |
| [src-tauri/gen/schemas/desktop-schema.json](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/gen/schemas/desktop-schema.json) | Mantido | Schema gerado pelo Tauri para capacidades/permissões e ferramentas. |
| [src-tauri/gen/schemas/windows-schema.json](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/gen/schemas/windows-schema.json) | Mantido | Schema gerado pelo Tauri para capacidades/permissões e ferramentas. |
| [src-tauri/icons/icon.ico](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/icons/icon.ico) | Modificado | Ícone Windows em formato ICO. |
| [src-tauri/icons/icon.png](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/icons/icon.png) | Modificado | Ícone PNG do bundle. |
| [src-tauri/src/autostart.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/autostart.rs) | Modificado | Inicialização automática Windows. |
| [src-tauri/src/diagnostics.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/diagnostics.rs) | Adicionado | Estado de saúde e higienização de logs. |
| [src-tauri/src/discord.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/discord.rs) | Mantido | Descoberta e gerenciamento seguro de processos Discord no Windows. |
| [src-tauri/src/dpapi.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/dpapi.rs) | Modificado | Proteção/desproteção de credenciais via DPAPI no Windows. |
| [src-tauri/src/helper_main.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/helper_main.rs) | Adicionado | Entrada do binário helper separado. |
| [src-tauri/src/job_object.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/job_object.rs) | Mantido | Win32 Job Object com encerramento dos processos associados. |
| [src-tauri/src/lib.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/lib.rs) | Modificado | Comandos, estado do aplicativo, adaptadores, bandeja e integração Tauri. |
| [src-tauri/src/linux/autostart.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/linux/autostart.rs) | Adicionado | Autostart XDG com escaping e caminho AppImage. |
| [src-tauri/src/linux/bootstrap.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/linux/bootstrap.rs) | Adicionado | Certificados, fallback de renderização e verificação de biblioteca de bandeja. |
| [src-tauri/src/linux/discord.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/linux/discord.rs) | Adicionado | Discord Linux nativo, runtimes, Flatpak allowlist, Snap e Vesktop. |
| [src-tauri/src/linux/process.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/linux/process.rs) | Adicionado | Associação do ciclo dos filhos ao processo pai no Linux. |
| [src-tauri/src/linux/secrets.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/linux/secrets.rs) | Adicionado | Armazenamento no Secret Service por D-Bus e referências opacas. |
| [src-tauri/src/linux/tun_helper.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/linux/tun_helper.rs) | Adicionado | Elevação, IPC por pipe, validação, supervisão e limpeza TUN Linux. |
| [src-tauri/src/main.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/main.rs) | Modificado | Entrada da aplicação e bootstrap por plataforma. |
| [src-tauri/src/private_fs.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/private_fs.rs) | Adicionado | Arquivos/diretórios privados e rejeição de symlinks no Linux. |
| [src-tauri/src/quality.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/quality.rs) | Adicionado | Classificação e histórico local de qualidade dos servidores. |
| [src-tauri/src/settings.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/settings.rs) | Modificado | Preferências, perfis e migração de armazenamento. |
| [src-tauri/src/singbox_config.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/singbox_config.rs) | Modificado | Geração das configurações OpenVPN/WireGuard, Proxy/TUN, DNS e regras. |
| [src-tauri/src/tun_helper.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/tun_helper.rs) | Modificado | Helper elevado Windows e controle do motor. |
| [src-tauri/src/tun_protocol.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/tun_protocol.rs) | Adicionado | Contrato compartilhado e revalidação da requisição no helper. |
| [src-tauri/src/tunnel.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/tunnel.rs) | Modificado | Conexão, seleção, teste de saída, cancelamento, monitor e recuperação. |
| [src-tauri/src/vpngate.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/vpngate.rs) | Modificado | CSV/OpenVPN, classificação básica e validação de endpoints/cifras. |
| [src-tauri/src/wireguard.rs](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/src/wireguard.rs) | Mantido | Parser e validação do perfil WireGuard. |
| [src-tauri/tauri.conf.json](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/tauri.conf.json) | Modificado | Janela, versão, CSP, bundle e configuração comum. |
| [src-tauri/tauri.linux.conf.json](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/tauri.linux.conf.json) | Adicionado | Configuração de bundles Linux e arquivos do helper. |
| [src-tauri/tauri.windows.conf.json](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src-tauri/tauri.windows.conf.json) | Adicionado | Configuração específica do bundle Windows. |
| [src/App.css](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/App.css) | Modificado | Estilos e apresentação visual atualizada. |
| [src/App.test.tsx](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/App.test.tsx) | Modificado | Testes de comportamento e contratos da interface. |
| [src/App.tsx](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/App.tsx) | Modificado | Fluxo principal da interface e preferências. |
| [src/api.ts](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/api.ts) | Modificado | Ponte tipada para comandos/eventos Tauri. |
| [src/assets/app-icon.png](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/assets/app-icon.png) | Adicionado | Ícone exibido na interface. |
| [src/components/LogsModal.tsx](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/components/LogsModal.tsx) | Modificado | Visualização de logs e diagnóstico. |
| [src/components/ModeTabs.tsx](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/components/ModeTabs.tsx) | Modificado | Seleção visual dos modos de conexão. |
| [src/components/ServerListModal.tsx](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/components/ServerListModal.tsx) | Modificado | Lista e escolha de servidores. |
| [src/components/StatusPanel.tsx](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/components/StatusPanel.tsx) | Modificado | Estado da conexão, saúde e ações. |
| [src/components/WireGuardModal.tsx](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/components/WireGuardModal.tsx) | Modificado | Importação, seleção, teste e remoção de perfis. |
| [src/components/useModalFocus.ts](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/components/useModalFocus.ts) | Adicionado | Foco, teclado e fechamento acessível dos modais. |
| [src/main.tsx](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/main.tsx) | Mantido | Inicialização React. |
| [src/setupTests.ts](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/setupTests.ts) | Mantido | Configuração do ambiente de testes frontend. |
| [src/types.ts](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/types.ts) | Modificado | Tipos compartilhados de estado e respostas do frontend. |
| [src/vite-env.d.ts](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/src/vite-env.d.ts) | Adicionado | Declarações de tipos do ambiente Vite. |
| [tsconfig.json](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/tsconfig.json) | Mantido | Configuração TypeScript. |
| [vite.config.ts](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/vite.config.ts) | Mantido | Configuração de desenvolvimento/build do frontend. |
| [vitest.config.ts](https://github.com/FilipeSix/discord-tunnel/blob/4e614d2d25fb57f3131065ba7f97685839b370f3/vitest.config.ts) | Mantido | Configuração dos testes frontend. |

## 16. Linha do tempo completa dos commits publicados até a conferência

A lista abaixo vem do histórico público alcançável pela main. Está em ordem cronológica, com data/hora de Brasília. Os títulos originais foram preservados para permitir procurar cada mudança no GitHub. As seções anteriores explicam em português o efeito de cada grupo de mudanças.

| Data/hora em Brasília | Commit | Registro original |
| --- | --- | --- |
| 28/11/2026, 14:21 | [12dc7eb](https://github.com/FilipeSix/discord-tunnel/commit/12dc7eb2329a143a322191b3521f8e2bb73880d2) | docs: add approved design spec and implementation plan |
| 28/11/2026, 14:29 | [58478d0](https://github.com/FilipeSix/discord-tunnel/commit/58478d0c9c06403399e93fb9940a22be298dfec9) | chore: scaffold tauri v2 project, sing-box v1.14 sidecar bootstrap, and spike script |
| 28/11/2026, 14:34 | [aae64e5](https://github.com/FilipeSix/discord-tunnel/commit/aae64e5fe75a6e51e5fab6d85caa7526832e8e50) | feat: add WireGuard .conf and VPNGate CSV/OpenVPN parsers |
| 28/11/2026, 14:35 | [c0c2795](https://github.com/FilipeSix/discord-tunnel/commit/c0c2795e9518b66d921d49bc1831f4a5d58ab9d9) | feat: add sing-box v1.14+ config generator for WireGuard and OpenVPN in proxy/TUN modes |
| 28/11/2026, 14:37 | [68bf510](https://github.com/FilipeSix/discord-tunnel/commit/68bf510da80a591a9eb30aa36784d7cf6f0a48ea) | feat: add atomic settings persistence and Discord process manager |
| 28/11/2026, 14:39 | [41fac91](https://github.com/FilipeSix/discord-tunnel/commit/41fac9119671b680a27cc9195cdbe611f725e7bd) | feat: add Win32 job object and sing-box tunnel supervisor with VPNGate failover |
| 28/11/2026, 14:42 | [37d3c2f](https://github.com/FilipeSix/discord-tunnel/commit/37d3c2fda19534449ed1225243eb1b6f9703527c) | feat: wire Tauri v2 commands, system tray, and safe Discord restore on disconnect |
| 28/11/2026, 14:46 | [6080d93](https://github.com/FilipeSix/discord-tunnel/commit/6080d93224c6b997c00164bbadbfce8079a94fcb) | feat: add minimalist single-screen UI, Proton Free guide, and Vitest suite |
| 28/11/2026, 14:59 | [8e3dbd9](https://github.com/FilipeSix/discord-tunnel/commit/8e3dbd97e6ed1c4e32ea6ef62bc412a92103b7ab) | fix: harden TUN IPv6/DNS isolation, PowerShell escaping, elevated teardown, concurrency, and WireGuard validation |
| 28/11/2026, 15:08 | [a0f6c46](https://github.com/FilipeSix/discord-tunnel/commit/a0f6c46ef7913bd8494f64bb728275b6bc0cce13) | chore: polish CSV/port parser, bounded import, exit hook, UX details, and README |
| 28/11/2026, 15:21 | [6ae77dd](https://github.com/FilipeSix/discord-tunnel/commit/6ae77dd004d7b7ea92d6d4a8fd4a22dbe420f71f) | fix: use Windows Schannel (native-tls), gzip, and handshake retries for VPNGate + exit-IP probe |
| 28/11/2026, 15:33 | [45f1c5b](https://github.com/FilipeSix/discord-tunnel/commit/45f1c5bb615a0d099c06ce5a0a4eb2168d1a027b) | fix: compute next settings via ref so React 19 batching never reverts transport or mode selection |
| 28/11/2026, 15:55 | [46375bb](https://github.com/FilipeSix/discord-tunnel/commit/46375bb0189e13ce8a797b774c931d90abedafc1) | feat(v0.2.0): single-instance, multi-Discord restart, real ping, server list, logs, auto-reconnect, autostart, and release workflow |
| 28/11/2026, 16:32 | [e6ba03a](https://github.com/FilipeSix/discord-tunnel/commit/e6ba03af450476a1d6ec3325e365918e13d785b2) | security(v0.3.0): native --tun-helper, SHA-256 sidecars, SHA-pinned CI, DPAPI, CSP, Win32 process APIs, and strict VPNGate/proxy hardening |
| 28/11/2026, 19:22 | [935acb0](https://github.com/FilipeSix/discord-tunnel/commit/935acb04eb2d7b5f676ca6ae73458a4ccadc2a61) | feat(v0.4.1): improve tunnel reliability and refresh desktop UI |
| 28/11/2026, 19:43 | [8e5b9c7](https://github.com/FilipeSix/discord-tunnel/commit/8e5b9c7ec92b1cdc4688482f86948c008d2733f4) | feat(linux): add native Discord proxy support and desktop integration |
| 28/11/2026, 19:49 | [b5ba049](https://github.com/FilipeSix/discord-tunnel/commit/b5ba049b23f85ac10f8b473a64d096bc2a4c925a) | fix(linux): reap Discord processes and complete platform regression checks |
| 28/11/2026, 19:56 | [e5b592d](https://github.com/FilipeSix/discord-tunnel/commit/e5b592db04d36fee572ddf9fc85d90dc2fb70619) | fix(linux): correct bundle category and detect updated Discord runtimes |
| 28/11/2026, 20:04 | [62f7f5a](https://github.com/FilipeSix/discord-tunnel/commit/62f7f5a981ecbf9a8bc0190ffc76590db22f47a3) | docs(linux): add verified package startup commands and validation results [skip ci] |
| 28/11/2026, 21:42 | [d105c1c](https://github.com/FilipeSix/discord-tunnel/commit/d105c1cbeaa9ee528ff4cbea521d35a427656d57) | build(linux): resolve vendored TLS and native Secret Service dependencies |
| 28/11/2026, 21:51 | [60acb6a](https://github.com/FilipeSix/discord-tunnel/commit/60acb6ada2ab31cee762c6d927fa4b005118c977) | feat(linux): add native Secret Service, Polkit TUN and multi-distro packages |
| 28/11/2026, 22:00 | [3528543](https://github.com/FilipeSix/discord-tunnel/commit/3528543c028f5d1d3b1efc097bcb80f785d2b2b8) | fix(linux): supervise cancellation and route cleanup; add isolated TUN tests |
| 28/11/2026, 22:03 | [94519c0](https://github.com/FilipeSix/discord-tunnel/commit/94519c02ea9213da087998d9802d40fef9bf53f6) | test(linux): verify rendered AppImage startup and canonical WireGuard fixtures |
| 28/11/2026, 22:08 | [9d23e3d](https://github.com/FilipeSix/discord-tunnel/commit/9d23e3d5351ac247abdc0f270320f7c9af484e8e) | fix(linux): redact privileged diagnostics and scope TUN to the desktop UID |
| 28/11/2026, 22:11 | [2561b0a](https://github.com/FilipeSix/discord-tunnel/commit/2561b0ad4320562d874c4d834dfd62d903f20405) | test(linux): exercise installed helper IPC and GUI crash cleanup in netns |
| 28/11/2026, 22:12 | [b9757a1](https://github.com/FilipeSix/discord-tunnel/commit/b9757a1b9723d23d209b17ef01f61b9ce8a29c7f) | ci(linux): locate test executables with Cargo JSON metadata |
| 28/11/2026, 22:14 | [bc163ce](https://github.com/FilipeSix/discord-tunnel/commit/bc163ce8d52aa5aa160035fe917f635d08c19713) | test(windows): wait for the first health check instead of a fixed delay |
| 29/11/2026, 07:37 | [f456b81](https://github.com/FilipeSix/discord-tunnel/commit/f456b8140381e3a524922e59d002e55abe45a9e0) | fix(linux): package RPM with optional compatible tray libraries |
| 29/11/2026, 07:46 | [0906c45](https://github.com/FilipeSix/discord-tunnel/commit/0906c4558d218b48d94c09654664f01952fa19d3) | docs: record verified multi-platform builds and remaining desktop acceptance [skip ci] |
| 29/11/2026, 07:57 | [6bb7880](https://github.com/FilipeSix/discord-tunnel/commit/6bb7880f40c87e839d547df19f743a68ee7540ee) | release: publish verified Linux 0.5.0 preview packages |
| 29/11/2026, 07:59 | [f25b0a6](https://github.com/FilipeSix/discord-tunnel/commit/f25b0a65a6fcedbdcc09b7740bc66c8ac4b22cf4) | fix(release): inspect draft assets before publishing Linux preview |
| 29/11/2026, 08:01 | [7a0a168](https://github.com/FilipeSix/discord-tunnel/commit/7a0a168b65197232cea4773fdaa282170c3fa489) | docs: link the published Linux preview downloads [skip ci] |
| 29/11/2026, 08:11 | [8946b37](https://github.com/FilipeSix/discord-tunnel/commit/8946b374c6eecef545cd2fb778d6771cb2de964c) | feat(packaging): build and publish a native Arch package with verified TUN helper |
| 29/11/2026, 08:13 | [867d355](https://github.com/FilipeSix/discord-tunnel/commit/867d3552429233606654c23b96dd527379b42f1f) | test(arch): verify private destinations at the data layer after SOCKS handshake |
| 29/11/2026, 08:14 | [35733ee](https://github.com/FilipeSix/discord-tunnel/commit/35733eea3eee4e6f663a2cc4dd120a4e4446a732) | test(arch): handle fragmented SOCKS replies and rejected stream resets |
| 29/11/2026, 08:20 | [4743b87](https://github.com/FilipeSix/discord-tunnel/commit/4743b8777f97338aeab795c007396c944ba44363) | docs(linux): document published Arch package and verified install [skip ci] |
| 29/11/2026, 08:23 | [4e614d2](https://github.com/FilipeSix/discord-tunnel/commit/4e614d2d25fb57f3131065ba7f97685839b370f3) | Merge Windows improvements and Linux multi-distro support |

A etapa final registrada neste relatório integra todas as mudanças à main. O commit que adiciona este próprio documento ocorre depois da base 4e614d2 e não altera o comportamento nem recompila os binários já publicados.

## 17. Referências para continuar o projeto

- [Código atual no GitHub](https://github.com/FilipeSix/discord-tunnel).
- [Releases e downloads](https://github.com/FilipeSix/discord-tunnel/releases).
- [PR Linux integrado](https://github.com/FilipeSix/discord-tunnel/pull/1).
- [Instalação Linux e limitações](linux.md).
- [Matriz Linux/Arch](linux-validation.md).
- [Matriz Windows](validacao-manual.md).
- [README geral](../README.md).

Este documento reúne o histórico registrado no repositório, os assets das Releases, os resultados de CI e as mudanças verificadas na pasta do projeto. Ele não afirma testes de voz, vídeo, hardware ou distribuições que ainda não foram executados/documentados.
