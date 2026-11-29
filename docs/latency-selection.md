# Seleção de rotas e medições de latência

O código é compartilhado por Windows e Linux. A seleção automática passa a usar
até três amostras TCP por candidato (16 candidatos, quatro em paralelo), mediana,
variação entre as amostras e penalidade por testes sem resposta. A busca reserva
espaço para países diferentes. Uma porta TCP silenciosa continua sem excluir um
servidor OpenVPN UDP.

O CI do PR preserva os instaladores Windows NSIS/MSI com SHA256SUMS.txt em
`windows-installers-preview`, além dos pacotes Linux x64/ARM64 e pacman. Esses
artefatos são builds de prévia; uma nova release estável não é criada pelo PR.

Antes de uma conexão Quick automática, até três candidatos são comparados usando
túneis Proxy separados, no máximo dois simultaneamente e com orçamento total de
20 segundos. Cada candidato precisa confirmar uma saída fora do Brasil e pelo
menos duas respostas HTTPS ao endpoint público `/api/v10/gateway` do Discord.
Esses testes não reiniciam o Discord nem pedem elevação; o TUN é iniciado somente
para o candidato final. Cancelamento e timeout encerram os motores de teste.
Os peers OpenVPN de teste e do Proxy final são resolvidos, validados como IPs
públicos e fixados na configuração entregue ao motor.
Uma escolha manual de servidor é respeitada e pula a comparação automática.
Se a comparação não produzir resultados suficientes, a ordem TCP continua sendo
o fallback. Falhas dos verificadores não são registradas como perda de pacotes.

A classificação usa mediana + metade da variação + 250 ms por amostra que falhou.
Em resultados próximos de rotas verificadas, TCP recebe um custo adicional de
20 ms para favorecer UDP. Isso não converte protocolos nem garante qualidade de
voz; uma rota TCP significativamente melhor ainda pode ser escolhida.

Medições têm validade de três minutos e são mantidas em memória. O endereço local
escolhido pela rota IPv4 é observado sem enviar datagramas; se mudar, as medições
e penalidades de falhas consecutivas são invalidadas. Isso não detecta todas as
trocas de operadora ou redes que reutilizam o mesmo endereço. A expiração limita
o efeito dessas mudanças não detectadas. Latências de sessões anteriores não são
misturadas às novas amostras TCP para classificar servidores.

O valor conectado é uma mediana HTTPS pelo túnel até o Discord. Se o endpoint
não responder, usa o tempo HTTPS do verificador de saída e continua identificado
como teste HTTPS. Nenhum desses valores é o ping real da voz. O painel de
servidores separa variação e falhas TCP dos Mbps informados pelo VPNGate.

O monitor só avisa sobre lentidão quando três verificações seguidas têm pelo
menos duas amostras válidas e a mediana supera o dobro da inicial e mais 150 ms.
Ele mantém a chamada atual. Não promete existir uma alternativa melhor nem troca
servidores por pequenas oscilações.

Em Perfis WireGuard, “Comparar todos os perfis” testa um perfil por vez, com o
limite existente de 40 segundos por perfil. O usuário escolhe aplicar a melhor
combinação de latência e estabilidade. Cancelar interrompe a fila e resultados
atrasados são descartados. Os testes não alteram a seleção nem persistem chaves.

Não há teste de upload, medição de perda/jitter UDP, ajuste global do sistema,
servidores próprios ou garantia de reduzir a latência de todas as conexões.
Voz/Go Live e a matriz de aceitação de desktop continuam pendentes. Uma eventual
publicação destes builds deve continuar sendo prévia até validar essa matriz.
