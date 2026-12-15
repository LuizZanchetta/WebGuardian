# Notas de atualização do WebGuardian

Cada versão é publicada em [Releases](https://github.com/LuizZanchetta/WebGuardian/releases) com a etiqueta `vX.Y.Z`. Toda versão oficial é assinada digitalmente: a impressão digital precisa ser **`WG-D0C5-ACA9-5777-6D53-ED11`**.

## 2.3.0 — 2026-12-14

**Um "Fui eu" vale para o programa inteiro**

### Uma pergunta por programa, não uma por arquivo
- Um programa baixado traz dezenas de arquivos (bibliotecas, traduções...). Quando eles não têm assinatura digital, o WebGuardian avisava e perguntava um por um. Agora ele reconhece a **pasta do programa** e pergunta **uma vez só**.
- Depois do **Fui eu** (ou de um **Liberar**), a aprovação vale para o programa inteiro por **30 dias**, inclusive quando ele acessa a internet ou inicia com o Windows.
- Arquivo solto, em Downloads ou na Área de Trabalho, continua sendo avaliado sozinho, como antes.

### Nota de confiança de 0 a 100% para cada arquivo
- **70% ou mais:** passa sem perguntar. **De 40% a 69%:** avisa e pergunta só por aquele arquivo. **Menos de 40%:** vai para a quarentena.
- A nota usa o que dá para conferir neste PC: se o arquivo faz parte do pacote, o resultado do antivírus, a assinatura digital, o tipo do arquivo, comandos comuns em ataques, nomes que imitam programas do Windows e se o arquivo apareceu ou mudou depois da aprovação.
- Cada nota vale só para aquele arquivo exato (SHA-256). Se ele for trocado, ganha nota nova.
- **Nunca passam, nem com "Fui eu":** arquivo apontado pelo antivírus e golpe grave, como extensão falsa. Comando com padrão de ataque continua isolado mesmo num programa aprovado.

### Painel e Vigia
- Nova lista **Programas aprovados** no Histórico: até quando vale, quantos arquivos foram conferidos, quais ficaram abaixo de 70% e o botão **Tirar da lista**.
- O Vigia faz a pergunta pelo programa inteiro e responde sozinho as perguntas antigas do mesmo programa.

### Bom saber
- Se você atualizar o programa na mesma pasta mais de 24 h depois de aprovar, os arquivos novos sem assinatura ficam com 65% e são avisados de novo (no máximo 5 avisos). É de propósito: um arquivo estranho colocado depois nessa pasta não passa despercebido.

## 2.2.0 — 2026-11-30

**Verificação própria do WebGuardian, que abre compactados, o Vigia vindo junto e o agente conferindo**

### WebGuardian Vigia agora faz parte do WebGuardian
- O **Vigia** vem no mesmo pacote, assinado com a mesma chave oficial num manifesto à parte, e tem sempre a **mesma versão** do WebGuardian. Ele é **instalado, atualizado e desinstalado junto**. O `VERIFICAR AUTENTICIDADE.bat` confere os dois.
- O Vigia funciona **100% local, sem rede**. Se o WebGuardian falhar, ele religa o monitor; se não voltar, cobre com uma vigilância básica.
- **Conferência à parte:** depois de cada verificação do WebGuardian, e uma vez por dia, o Vigia confere sozinho os lugares de risco com um varredor próprio e a **mesma base do Defender**. Avisa se achar algo que o WebGuardian não apontou, se a verificação dele não terminou direito ou se o WebGuardian ficou 26 h sem verificar. Ele espera o WebGuardian terminar, para os dois não pesarem no PC ao mesmo tempo.
- **O WebGuardian vigia o Vigia de volta:** a cada 10 min confere se ele está instalado, rodando e é a cópia oficial. Se ele sumiu ou foi alterado, reinstala a versão assinada.
- O cofre do Obsidian é opcional: sem ele, o Vigia funciona igual.

### Junto com o Defender
- Nenhum dos dois desliga, restringe ou congela o Defender. O WebGuardian nunca congela os processos do antivírus nem o do Vigia, nem por engano.
- A verificação extra de um programa isolado agora é feita pelo próprio Defender (MpCmdRun), que cuida do arquivo se achar ameaça.
- **Controle Inteligente de Aplicativos (Smart App Control):** com ele ligado, como vem no Windows 11 novo, o Windows bloqueia o `WebGuardian.exe`, que é compilado no seu PC e não tem assinatura de empresa. Agora o WebGuardian coopera, **sem desligar nada**: não compila o app e abre **a mesma janela de aplicativo** (o motor do Microsoft Edge em modo app, com perfil próprio) por um lançador pelo PowerShell do Windows, que é permitido. Os atalhos "WebGuardian", o ícone perto do relógio e o botão do Vigia abrem assim. Se o app for bloqueado por outro motivo, abre pelo lançador em 3 segundos.

### Um só aplicativo
- O Vigia não tem mais atalho nem janela à parte no dia a dia. Os avisos dele saem pelo ícone do WebGuardian, e as perguntas "Foi você?" e os vereditos aparecem no **Resumo do painel**, na seção **Vigia**, com os botões Fui eu, Não fui eu e Não sei. **Fui eu** pede a confirmação do Windows, porque pode fazer o Vigia parar de perguntar sobre aquilo.

### "Fui eu" e Liberar valem no máximo 30 dias
- Um **Fui eu** (no Vigia) ou um **Liberar** (de um programa isolado) só é lembrado quando o arquivo tem **assinatura digital válida** ou vem de **fonte conhecida e confiável** (arquivo do próprio Windows ou instalado na pasta de programas, que só Administradores alteram). Mesmo assim, vale **30 dias**; depois, o WebGuardian e o Vigia pedem a sua avaliação de novo.
- **Sem assinatura válida nem fonte confiável, vale só daquela vez:** na próxima análise (o programa rodou de novo, outro aviso igual), a sua avaliação é pedida outra vez.
- A lista de **programas confiáveis** mostra até quando cada um vale e por quê. Itens de versões anteriores são conferidos uma vez: os assinados valem 30 dias contados de quando foram liberados; os sem assinatura saem da lista.
- **Lista de exceções para programas sem assinatura:** se um programa sem assinatura é seu e você usa sempre, o botão **Exceção** (num item isolado em Decisões ou num programa já liberado no Histórico) o coloca na lista de exceções, com a confirmação do Windows. Ele deixa de ser isolado e perguntado, sem prazo, mas só enquanto for o mesmo arquivo: se for trocado ou atualizado, volta a ser avaliado. A exceção nunca vale contra comandos com padrão de ataque. A lista fica na aba Histórico, com **Tirar da lista**.
- O Vigia também esquece as respostas antigas guardadas sem esse critério (antes, um "Fui eu" num download valia para sempre para qualquer arquivo com o mesmo nome).
- O ícone do Vigia perto do relógio só aparece quando o WebGuardian está fora do ar. É a reserva: aí ele avisa e mostra a janela dele sozinho.
- O Vigia reconhece as mensagens novas da 2.2.0 (verificação que não terminou, conferência do agente, compactados com senha, o WebGuardian cuidando do Vigia) e reclassifica os avisos antigos que tinha marcado como "não conheço". Cada veredito no painel mostra também o aviso original do WebGuardian.

### Painel
- **Camadas de proteção e Ações de emergência no topo** do Resumo, prontas para usar.
- **Suspeitas e alertas, Vigia e Downloads lado a lado**, em blocos compactos com rolagem própria. O Resumo mostra **só o que é suspeito ou potencialmente perigoso**; entradas normais e ações permitidas ficam na aba Atividade.
- **Gráficos:** alertas por hora nas últimas 24 h (atenção e grave) e o que o Vigia concluiu nas últimas 24 h.
- **Agente:** a conversa ocupa metade da tela, e a outra metade traz um resumo em blocos (WebGuardian, antivírus, conexões, decisões, alertas em 24 h, Vigia) com o gráfico.
- Compactados com senha cujo arquivo não existe mais saem da espera sozinhos e podem ser tirados da lista sem confirmação.

### Verificação rápida e completa
- **A verificação agora é do próprio WebGuardian.** Ele abre cada arquivo e confere o conteúdo com a base de vírus do Microsoft Defender (ou do antivírus que estiver no lugar dele), pela interface do Windows feita para isso (AMSI). Não pede mais a verificação do Defender e não aproveita uma que o Defender já fez.
- **Corrigido:** a verificação completa podia aparecer como "concluída, nenhuma ameaça" em segundos sem ter terminado. Agora ela só aparece como concluída quando a base respondeu em todos os arquivos. Se não, aparece "não terminou direito, rode de novo".
- **Porcentagem real**, pelos arquivos conferidos ("250 de 1000 arquivos"), e o tempo que levou no resultado.
- **Vírus renomeado:** além da extensão, o WebGuardian olha o começo de cada arquivo. Um "foto.jpg" que na verdade é um programa ou um compactado também é conferido.
- **Arquivos grandes:** acima de 64 MB, confere o começo (64 MB) e o fim (16 MB). Isso pega o truque de "inflar" o vírus com lixo para o antivírus desistir.
- **Compactados:** abre `.zip` sozinho e confere cada arquivo de dentro, até 2 níveis de zip dentro de zip, com limites contra "zip-bomba". Com o **WinRAR** instalado, abre também `.rar`, `.7z` e `.cab`. Ele só usa o WinRAR de Arquivos de Programas assinado pela win.rar GmbH e extrai numa pasta protegida, apagada logo depois.
- **Compactados com senha ficam por último:** no fim da verificação, o WebGuardian pede a senha numa janela do Windows, um compactado por vez, com "Pular este" e "Pular todos". A senha não fica gravada. Os que você pular continuam na aba Antivírus, em "Compactados com senha".
- Confere 3 arquivos ao mesmo tempo, com prioridade baixa, para não pesar no PC.
- A verificação automática diária roda sempre, mesmo que o Defender tenha feito a dele.

### Agente
- **Peça pela conversa:** "faz uma varredura rápida", "faz uma varredura completa", "roda o antivírus", "verifica tudo". Se você disser que acha que foi invadido, ele oferece a verificação. Sozinho, ele não inicia nenhuma.
- **No fim de toda verificação, o agente confere também:** se ela foi até o fim, entradas pela rede, senhas erradas, programas suspeitos conectados, acesso remoto aberto, itens isolados e compactados com senha ainda sem conferir.

### Segurança do painel
- Reiniciar para a verificação offline, limpar a lista de ameaças, limpar o histórico e tirar um compactado com senha da lista agora pedem a confirmação do Windows.
- Depois de cada pedido não confirmado, novos pedidos são recusados por um tempo que dobra (30 s, 60 s… até 10 min). Assim um programa não consegue abrir janelas sem parar até alguém clicar errado.

### Limites
- A completa confere os tipos de arquivo que podem levar vírus (programas, scripts, documentos, compactados, PDF…), escolhidos pela extensão ou pelo conteúdo. Fotos e vídeos de verdade ficam de fora.
- O meio de arquivos enormes (acima de 80 MB) fica só com a proteção em tempo real.
- Arquivos que estão só na nuvem do OneDrive não são baixados para conferir.

## 2.1.1 — 2026-11-26

**Converse com o agente de qualquer aba, pelo ícone flutuante**

### Novidade
- **Ícone flutuante do agente** no canto inferior direito do painel, em todas as abas (na aba Agente IA ele some, porque a conversa já está ali). Um clique abre uma conversa compacta por cima da tela em que você está.
- É **a mesma conversa** da aba Agente IA: o que você perguntou num lugar aparece no outro, e perguntas de seguimento ("e ontem?", "por quê?", "fui eu") funcionam nos dois.
- Um **número vermelho** no ícone mostra quantas recomendações do agente esperam você. Com o agente pausado, o ícone fica cinza.
- Na conversa compacta: **Nova conversa**, **Abrir na aba Agente IA** e **Fechar** (a tecla Esc também fecha).
- Os avisos na tela sobem um pouco para não ficar por cima do ícone.
- Continua tudo só no seu PC, sem internet.

## 2.1.0 — 2026-11-26

**Agente no painel, que conversa e entende o contexto, e correção dos alarmes falsos da 2.0**

A 2.1 traz um agente que acompanha o WebGuardian: explica cada alerta, recomenda o que fazer com cada item isolado e conversa com você. **Ele funciona só no seu PC, por regras, sem internet:** não usa modelo de IA na nuvem, não tem chave de API e não envia nada, nem metadados.

### Agente no painel (aba nova "Agente IA", tecla `7`)
- **Análise de cada item isolado:** dentro de cada item em Decisões aparece o veredito (provável ameaça, suspeito ou provável alarme falso), a confiança, o que o agente viu e a recomendação (apagar, liberar ou manter isolado). O botão **Perguntar ao agente** abre a conversa sobre aquele item.
- **Conversa que entende o contexto.** Pergunte do seu jeito, com erro de digitação ou abreviação ("qem entrou no pc hj?"), ou várias coisas numa mensagem só ("está tudo bem? e o antivírus?"). O agente acompanha a conversa: entende "e ontem?", "e às 14h?", "por quê?", "mais detalhes", "fui eu", "não fui eu", "posso liberar ele?" e responde "sim" quando ele oferece algo. Sabe falar de um programa pelo nome ("o anydesk está aberto?"), de um IP ou de um item pelo número ("#3"), e confere com você o que fazer se você achar que foi invadido. Depois de cada resposta aparecem sugestões para continuar.
- **Resumo do dia** às 12h (ou quando você pedir), com o que merece atenção.
- **Regras de emergência**, cada uma pode ser desligada: desconectar da internet em logon remoto bem-sucedido vindo de fora; congelar programa sem assinatura enviando dados com confiança acima de 90%; bloquear IP com tentativas de senha em massa quando o WebGuardian está só alertando.
- **Autonomia:** "Só sugere", "Age em emergência" (padrão) ou "Automático", que também mantém isolado sozinho o que tem confiança muito alta. **Liberar e apagar continuam sempre com você.** Tudo o que o agente faz sozinho aparece em Ações automáticas e pode ser desfeito.
- Pausar o agente, desligar uma regra, voltar para "Só sugere" e desfazer uma ação dele pedem a confirmação do Windows, como as outras ações sensíveis.

### Correções
- **Janela preta ao ligar o PC:** o monitor agora inicia pelo console do Windows sem janela (`conhost --headless`). A atualização troca a tarefa de quem já tinha a 2.0; se a versão nova não subir, a volta automática restaura também a forma antiga.
- **"Teclado novo" crítico quando o mesmo teclado muda de porta USB:** o WebGuardian agora reconhece o aparelho pelo modelo (fabricante e produto), não só pela porta. O mesmo modelo em outra porta vira só registro; modelo nunca visto continua **alerta crítico**. O aviso mostra o fabricante (Dell, Logitech…). A lista de aparelhos conhecidos é migrada sem perder nada. **Limite:** um pendrive malicioso pode imitar o modelo de um teclado que você já usa; por isso desconfie de qualquer "teclado" que você não ligou.
- **"O arquivo indicado não existe" em driver do Windows:** caminhos de driver como `\SystemRoot\...`, `System32\drivers\...` e `\??\C:\...` agora são entendidos. O driver de pendrive do Windows (`WUDFRd.sys`, assinado pela Microsoft) deixou de dar alerta.

## 2.0.0 — 2026-11-24

**Visual novo, mais segurança e novas vigilâncias**

A versão 2 traz o painel redesenhado e fecha este ciclo com uma revisão de segurança completa. As próximas atualizações virão com o tempo.

### Segurança (correções da revisão)
- **Confirmação pelo Windows nas ações sensíveis.** Liberar itens isolados, reconectar a internet e baixar proteções do Defender agora pedem confirmação numa janela do Windows aberta pelo próprio WebGuardian, que roda como Administrador. Antes, um programa comum no seu usuário conseguia a chave do painel e poderia, por exemplo, liberar a si mesmo. O Windows não deixa um programa comum clicar numa janela de Administrador. Sem resposta em 1 minuto, a janela cancela; Enter e Esc também cancelam.
- **Atualização conferida pela cópia instalada.** O `ATUALIZAR WEBGUARDIAN.bat` agora só deixa um pedido: quem confere a assinatura da versão nova é o WebGuardian já instalado, numa pasta protegida, com a chave oficial dele. A cópia é conferida de novo depois de copiada, e você confirma numa janela do Windows. Uma cópia adulterada é recusada sem nem perguntar.
- Pedidos grandes demais ao painel são recusados, e apagar uma ameaça não trava mais o monitor.

### Vigilância nova
- **Truques de golpe na configuração:** proxy configurado, linhas novas no arquivo **hosts**, **DNS** trocado à mão e **acesso remoto (RDP)** ligado. A mudança é desfeita na hora e vira decisão: **Liberar** aceita, **Apagar** mantém desfeita. Placas de rede novas (como a de uma VPN) não geram alarme.
- **Firewall:** regra nova liberando entrada para um programa suspeito é desativada.
- **Extensões novas** no Edge, Chrome, Brave, Opera, Opera GX e Firefox: alerta com o nome da extensão.
- **Pendrive, celular, placa de rede USB e teclado novos:** alerta. Teclado novo é **alerta crítico**, porque pode ser um pendrive que digita comandos sozinho.

### Mais praticidade
- **Aviso de versão nova:** uma consulta por dia às Releases do GitHub oficial. O WebGuardian só avisa (no painel e na tela); quem decide atualizar é você.
- **Programas confiáveis:** o que você libera entra numa lista, na aba Histórico, e não é isolado de novo. Vale só para o mesmo arquivo (conferido pela "digital" SHA-256): se ele for trocado, volta a ser vigiado. Dá para tirar da lista.
- **Exportar relatório:** gera na Área de Trabalho um relatório (abre no navegador; Ctrl+P salva em PDF) e uma planilha com as decisões, para guardar ou mostrar a um técnico.
- **Avisos que levam direto às Decisões:** clicar no aviso abre o app já na aba Decisões quando há algo esperando você.

### Visual
- **Painel redesenhado**, com cara de console: barra superior com o caminho da aba, o estado "Ao vivo", o atalho para as decisões e o botão **Desconectar da internet** sempre à mão.
- Aba do antivírus agora se chama **Antivírus** (pode ser o Defender ou outro, como o Avast); botão de **ajuda** com os atalhos; modo claro e escuro; adapta-se a telas pequenas.
- Continua um arquivo único que roda só no seu PC: nada é carregado da internet.

## 1.9.1 — 2026-11-23

**Detecção de conexões mais completa e sem alarmes falsos com a rede de casa**

Uma revisão da detecção de conexões (programa sem assinatura, em pasta suspeita, falando com a internet) achou brechas e alarmes falsos possíveis. Todos foram corrigidos.

- **Porta dos fundos:** programa sem assinatura em pasta suspeita que deixa uma porta **aberta esperando conexões de fora** agora é congelado e bloqueado, mesmo antes de alguém se conectar.
- **Tentativas de conexão:** programa suspeito **tentando** falar com a internet (por exemplo, com um servidor do invasor fora do ar) agora é pego, não só depois que a conexão abre.
- **Número de processo reaproveitado:** o Windows reutiliza esses números; antes, um programa novo que recebesse o número de um já isolado passava sem conferência. Agora cada programa é identificado pelo caminho e pela hora em que começou.
- **Programa trocado no mesmo lugar:** se um programa assinado for substituído por outro sem assinatura no mesmo caminho, a assinatura é conferida de novo.
- **Sem alarme falso com a rede de casa:** endereços da rede local escritos no formato `::ffff:192.168…` deixaram de ser tratados como internet (TV, impressora, celular na mesma rede).
- **Sem alarme falso com VPN/operadora:** a faixa `100.64.0.0/10` (ex.: Tailscale, rede da operadora) não é mais tratada como internet.
- Com outro antivírus no lugar do Defender (Avast etc.), o programa congelado agora é conferido **por esse antivírus**.
- Conferido nas conexões reais de um PC: 125 conexões e portas avaliadas, nenhum alarme falso.

## 1.9.0 — 2026-11-23

**Ameaças do antivírus na aba Decisões: você decide pelo WebGuardian**

Antes, quando o Windows Defender pegava uma ameaça, ela só aparecia como "Neutralizada" na aba Defender, e para decidir o que fazer era preciso abrir a Segurança do Windows. Agora a decisão é feita direto no WebGuardian.

- **Toda ameaça que o Defender detecta num arquivo vira uma decisão** na aba Decisões, com aviso na tela. Ela aparece em até 1 minuto depois da detecção, mesmo com o app fechado.
- **Liberar** (alarme falso): o Defender passa a permitir aquela ameaça neste PC, como o "Permitir no dispositivo" da Segurança do Windows, e devolve o arquivo da quarentena dele para o lugar de antes. O painel pede confirmação com aviso.
- **Apagar ameaça**: se a ameaça ainda estiver ativa, o Defender a remove (e o que sobrar do arquivo é apagado). Se ela já estiver na quarentena do Defender, continua presa lá, criptografada e sem poder rodar, até o Defender apagá-la sozinho. O painel explica isso, sem fingir que apagou.
- **Ameaça ativa** (que o Defender não conseguiu neutralizar) aparece como **Severidade crítica**, no topo da fila.
- **Uma decisão por ameaça e arquivo**: várias detecções do mesmo arquivo não viram várias decisões. Se a mesma ameaça voltar depois de você decidir, ela vira uma decisão nova.
- Ao atualizar, as detecções dos **últimos 7 dias** também entram na fila (as escondidas pelo "Limpar lista" continuam escondidas).
- Bloqueios só na memória (um script barrado antes de rodar) não têm arquivo para decidir e continuam como alerta.
- Ameaças apontadas pelo **Avast e outros antivírus** em downloads e verificações pedidas pelo WebGuardian já iam para Decisões e continuam indo.

## 1.8.2 — 2026-11-23

**Verificação pelo antivírus ativo, sem abrir a tela dele**

Com o Avast (ou AVG, Kaspersky, ESET…) ligado, o WebGuardian agora pede ao próprio antivírus que confira os arquivos, pela interface oficial do Windows para isso (AMSI). Não precisa abrir o app do antivírus.

- **Downloads verificados de verdade pelo outro antivírus**: "Limpo" quando ele confere e não acha nada; se ele apontar uma ameaça, o WebGuardian **isola o arquivo** até você decidir.
- **Verificação rápida e completa pelo outro antivírus**, direto do painel ou pelo atalho de emergência, com **porcentagem real** (arquivos conferidos de um total).
- **Verificação rápida automática uma vez por dia**, em segundo plano, 20 minutos depois de ligar o PC. Você só é avisado se algo for encontrado. Com o Defender, ela é pulada se ele já fez a dele nas últimas 24 h.
- Se o outro antivírus não atender pedidos pelo AMSI, o WebGuardian não afirma "Limpo": mostra "Sem bloqueio" e orienta a usar a tela dele.- GitHub: link **Baixar o WebGuardian** no topo da página principal, sempre com a versão mais recente.

## 1.8.1 — 2026-11-23

**Compatível com outros antivírus (Avast, AVG, Norton, Kaspersky…)**

Quando outro antivírus está ligado, o próprio Windows desliga a proteção em tempo real do Defender. Antes o WebGuardian tratava isso como problema; agora ele reconhece o outro antivírus como a proteção do PC.

- **Sem alarme falso** de "Defender desligado": o painel mostra qual antivírus protege o PC.
- **Alerta crítico se nenhum antivírus estiver ligado**, e aviso se a base do outro antivírus estiver desatualizada.
- **Downloads:** com outro antivírus no lugar, quem confere o arquivo é ele, em tempo real. O painel mostra **Sem bloqueio** (não "Limpo", porque não dá para perguntar o resultado ao outro antivírus). As regras contra golpes e a conferência de assinatura digital continuam valendo.
- Programa que some logo depois de baixado aparece como **provavelmente bloqueado** pelo outro antivírus.
- Verificações rápida e completa: o painel orienta a usar a tela do outro antivírus.
- README: seção sobre outros antivírus e o que fazer em caso de alarme falso (ex.: "IDP" do Avast).

## 1.8.0 — 2026-11-23

**Primeira versão pública, assinada digitalmente**

- Assinatura digital oficial (RSA-3072) em toda versão: pasta `ASSINATURA` com a "digital" (SHA-256) de cada arquivo.
- **`VERIFICAR AUTENTICIDADE.bat`**: confere se a cópia é a oficial antes de instalar (sem Administrador) e aponta programas a mais na pasta.
- Instalar e Atualizar **recusam uma cópia alterada**.
- Depois de instalado, o WebGuardian confere os próprios arquivos a cada 10 minutos e dá **alerta crítico** se alguém ou algum programa os alterar.
- Selo **Versão oficial** no rodapé do painel e aviso vermelho se algo não conferir.
- Conferência independente pelo PowerShell, explicada no README.

## 1.7.1

- Atividade por sessão: a cada PC ligado a atividade começa do zero (a anterior é arquivada) e mostra quem entrou na máquina, desbloqueios e senhas erradas.
- Botão **Limpar lista** em ameaças detectadas e no histórico de decisões.

## 1.7.0

- Novo nome **WebGuardian**.
- Regras contra truques de golpe em downloads, com quarentena de arquivos.
- Base do Defender atualizada a cada 3 horas; proteções extras do Defender no painel.
- Botão para limpar a lista de downloads; barra de verificação fecha ao terminar.

## 1.6.1

- Verificação automática de todo download, inclusive instaladores.
- Porcentagem das verificações rápida e completa.

## 1.6.0

- App com janela própria; painel em abas com teclas de emergência.

## 1.5.0

- Classificação por assinatura digital (menos alarmes falsos); atualizador. 