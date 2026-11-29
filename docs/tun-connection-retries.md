# Tentativas de conexão no modo gratuito

## Falha observada

Em 29/11/2026, o usuário relatou que voz e compartilhamento de tela funcionam
no Windows e no Linux, mas às vezes é necessário clicar novamente para conectar
em TUN. O comportamento ocorre tanto na 0.4.1 quanto na prévia 0.5.0.

O diagnóstico fornecido mostra uma tentativa para um servidor US, seguida de
timeouts de DNS pelo túnel ao consultar ipinfo.io e api.country.is. Os erros
HTTPS incluem EOF no handshake e timeout. Isso comprova a falha da verificação
nessa rota, sem identificar sozinho se a causa final é servidor, DNS remoto ou
rede. O tráfego mostrado de outros aplicativos usa direct-out.

Um segundo diagnóstico, da instalação 0.5.0, registra `endpoint is not ready yet`
em todas as verificações feitas logo após o SOCKS local iniciar. A sonda estar
escutando não comprova que o OpenVPN terminou de negociar. Dois ciclos de falhas
rápidas encerravam a tentativa em poucos segundos, sem aguardar essa prontidão.

O usuário confirmou voz e tela funcionando no Windows e no Linux e informou
Arch Linux com 30 minutos de teste. Desktop, instalação do Discord e transporte
de cada teste não foram especificados. O relato não comprova toda a matriz de
aceitação nem promove automaticamente a versão a estável.

## Comportamento corrigido

- Depois de o SOCKS iniciar, a verificação de saída tem uma janela de até 40
  segundos para o endpoint ficar utilizável, com pausas de dois segundos entre
  falhas rápidas. Uma resposta válida aceita a conexão imediatamente. O limite
  cobre também um verificador que fica pendente; cancelar continua interrompendo
  a operação. Uma saída BR é rejeitada imediatamente, sem consumir essa janela.
- Quick em Proxy e TUN tenta até três candidatos por clique, na ordem selecionada.
- Falha ao resolver o peer ou verificar a saída permite passar ao próximo servidor.
- A saída continua exigindo um IP público fora do Brasil. A verificação não é
  ignorada e o DNS do túnel não passa a usar silenciosamente a conexão direta.
- Depois de uma verificação malsucedida, o processo anterior é encerrado e sua
  saída é confirmada antes de permitir outra tentativa. Se não houver confirmação,
  a operação para em erro, evitando sobrepor helpers/interfaces/regras.
- Cancelar, negar elevação, indisponibilidade do helper e falhas locais interrompem
  a operação. Um helper TUN que termina ou não disponibiliza a sonda antes da
  verificação não abre outra solicitação automática de autenticação.
- Cada tentativa TUN usa o helper existente com suas validações. Windows pode
  pedir UAC novamente para o próximo servidor; Linux segue a política Polkit do
  desktop. Não há novo serviço elevado permanente nem protocolo para executar
  configurações arbitrárias.
- WireGuard mantém o perfil escolhido. A correção não muda automaticamente para
  outro perfil e não reconecta uma chamada TUN já estabelecida.

O limite reduz a necessidade de repetir o clique, mas não conserta um servidor
voluntário indisponível nem garante que haverá algum candidato utilizável.

## Verificação

Regressões automatizadas cobrem rotação após falha de verificação, limpeza do
processo/configuração antes da próxima tentativa, limite de três candidatos,
preservação do último diagnóstico, cancelamento e interrupção em erros de
autorização/configuração. Também cobrem EOFs rápidos seguidos de saída válida,
limite de tempo da inicialização, verificador pendente e rejeição imediata de
saída BR. No Windows, um processo comum descartável também
simula um helper que não confirma encerramento; nenhuma elevação é executada
nesses testes. A matriz de CI continua verificando Windows, Linux x64/ARM64 e
empacotamento nativo.

Depois de instalar o build corrigido, validar em desktop real: falha de um
servidor seguida de sucesso de outro, cancelamento da autorização, cancelamento
durante a verificação e ausência de processos/regras da tentativa anterior.
As releases já publicadas preservam seus binários originais; esta correção exige
um build posterior às prévias Windows 2 / Linux 3.
