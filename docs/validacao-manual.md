# Validação manual - Discord Tunnel 0.4.1

## Atualização visual 0.4.1

Interface redesenhada e novo ícone, sem alterações na lógica de conexão desta atualização. TypeScript e os 17 testes da interface aprovados. Conferência visual executada em uma prévia Tauri isolada, com dados simulados: tela inicial, preferências, perfis WireGuard, servidores e estados conectando/conectado. Essa prévia não abriu túneis nem reiniciou o Discord.

O registro abaixo corresponde à validação da base 0.4.0. As verificações de chamadas e rede real continuam pendentes.

## Registro desta execução (28/11/2026)

| Verificação | Resultado |
|---|---|
| TypeScript | Aprovado |
| Interface automatizada | 17 testes aprovados |
| Rust local | 52 testes aprovados; 2 testes de rede ignorados na suíte padrão |
| Configurações contra sing-box real | Aprovado nos modos OpenVPN/WireGuard, Proxy/TUN |
| Formatação Rust e diff | Aprovados |
| Build de produção | Executável Windows 0.4.0 compilado |
| Instalador MSI/NSIS | Bloqueado: ferramentas não estavam em cache e o download falhou na resolução de DNS |
| Pacote sem instalador | Gerado pelo script package-portable.ps1 com componentes e hashes |
| Consulta real ao VPNGate | Tentada; falhou na resolução de DNS deste ambiente, antes de conectar ao serviço |
| Inspeção visual da nova interface | Pendente: a instância instalada anterior recebeu a abertura e a prévia local não ficou acessível ao navegador de teste |
| Chamada e transmissão reais | Não executadas |

Os testes automatizados verificam os contratos da interface, configuração do motor, histórico, cancelamento, proteção de credenciais e detecção de falhas. Eles não comprovam a qualidade de uma chamada real nem o isolamento de tráfego em todas as versões do Windows.

## Ambiente de teste

Registrar a versão do Windows, canal do Discord (Normal/PTB/Canary), modo, transporte, país de saída, servidor, tipo de internet e horário. Não incluir chaves WireGuard, senhas ou tokens. Não compartilhar IPs pessoais sem necessidade.

## Matriz de aceitação

| Cenário | Como verificar | Critério | Estado |
|---|---|---|---|
| Chamada de voz | Conversar nos dois sentidos por 5 minutos | Sem interrupções ou perda persistente de áudio | Pendente |
| Transmissão de tela | Compartilhar tela com áudio por 10 minutos, começando em 720p | Outra pessoa confirma imagem e áudio contínuos | Pendente |
| Qualidade mais alta | Repetir em resolução e FPS disponíveis na conta | Registrar travamentos e qualidade; não prometer 1080p60 sem medição | Pendente |
| Proxy Leve | Repetir voz e tela sem elevação | Verificar empiricamente se é suficiente para a restrição observada | Pendente |
| TUN | Repetir voz e tela após elevação | Tráfego do Discord passa pelo túnel; demais aplicativos mantêm saída normal | Pendente |
| Isolamento | Comparar a saída do navegador antes/durante o túnel e o desempenho de um jogo | Saída do navegador normal; registrar diferenças de latência | Pendente |
| Canais do Discord | Repetir com Normal, PTB e Canary, inclusive simultaneamente | Todos os canais detectados são tratados corretamente | Pendente |
| Cancelamento | Cancelar durante busca, conexão e verificação | Estado final desconectado; nenhum sidecar permanece ativo | Automatizado parcialmente; conferência visual pendente |
| Processo encerrado | Encerrar somente o sing-box durante uma sessão de teste | Proxy reconecta usando a mesma porta, com no máximo 3 tentativas | Automatizado parcialmente; sessão real pendente |
| Servidor sem resposta | Simular falha do servidor mantendo sing-box aberto, em ambiente de teste | Degradação detectada; tentativas transitórias não provocam troca imediata | Automatizado parcialmente; sessão real pendente |
| Internet interrompida | Desconectar/reconectar o Wi-Fi durante o teste | Aviso útil e recuperação sem ciclo contínuo de trocas | Pendente |
| Suspensão do Windows | Suspender e retomar durante o teste | Monitor percebe a condição após retomar e permite recuperação | Pendente |
| Encerramento inesperado | Encerrar o aplicativo durante uma sessão de teste | Sidecars terminam; conferir rotas e retorno do Discord à conexão normal | Automatizado parcialmente; sessão real pendente |
| Perfis | Importar, testar, selecionar e remover perfis | Testes não reiniciam o Discord; segredos não aparecem nos diagnósticos | Automatizado; conferência visual pendente |
| Atualização | Instalar sobre 0.3.0 com perfil salvo | Preferências e perfil anterior preservados e migrados | Pendente |
| Acessibilidade | Navegar por teclado, Tab/Shift+Tab e Escape | Foco permanece no modal e retorna ao controle anterior | Pendente |

## Comparação de desempenho

Comparar o mesmo computador, rede e horário aproximado: conexão direta, VPNGate/OpenVPN e WireGuard. Registrar tempo até conectar, latência aproximada exibida, país real, falhas durante 10 minutos, qualidade de áudio e vídeo e impacto observado nos demais aplicativos. Os Mbps informados pelo VPNGate e o teste HTTPS não substituem uma medição de upload ou de qualidade de vídeo.

Não marcar um cenário como aprovado sem executar o procedimento. A gratuidade do app não garante disponibilidade ou desempenho dos servidores de terceiros.
