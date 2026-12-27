# Reconta, versão 0.30

**Entenda o que o nmap respondeu, em português.** Para quem está começando no Kali: selecione o resultado no terminal, clique no ícone e leia a explicação.

Ele não roda os seus comandos, não toca no alvo e não explora falhas. É grátis para estudar.

![Terminal do Kali com o resultado de um nmap. Ao lado, o balão do Reconta explica cada porta em uma frase e avisa que a versão do Apache pode ter uma falha grave](imagens/reconta.png)

## Instalar

    git clone https://github.com/Gabriel-Triceri/reconta.git
    cd reconta
    bash instalar.sh

Depois, procure por **Reconta** no menu do Kali e clique em **Ver um exemplo**. O exemplo funciona sem internet e sem alvo.

O comando `reconta` no terminal pode só funcionar depois que você sair da sessão e entrar de novo.

[![Testes](https://github.com/Gabriel-Triceri/reconta/actions/workflows/testes.yml/badge.svg)](https://github.com/Gabriel-Triceri/reconta/actions/workflows/testes.yml)

## Praticar no laboratório

Ainda não tem um alvo seu? No balão, abra **Mais**, **Praticar no laboratório** e clique em **Criar laboratório**. O Reconta liga uma máquina de mentira, que só imita as respostas, dentro de um espaço fechado do próprio Linux.

- Nada é instalado e não precisa de senha de administrador.
- O terminal aberto pelo botão **Abrir terminal do laboratório** não tem rede: o nmap e o curl só chegam à máquina de mentira. Use só essa janela, porque uma aba nova fica fora do laboratório.
- A máquina de mentira some quando você clica em **Terminar** ou fecha o Reconta. Os arquivos são os seus de verdade: o que você salvar ali fica, e o que apagar some mesmo.
- Se o sistema não deixar criar o espaço fechado, nada é ligado e o Reconta explica.

São 4 laboratórios, do mais fácil ao mais difícil, sempre com o mesmo servidor de mentira. Portas, versões e nomes mudam a cada partida.

| Laboratório | O que se pratica |
|---|---|
| **1. O servidor da escola** | Achar portas, ver versões, achar uma porta escondida e ler os cabeçalhos do site |
| **2. O site esquecido** | Seguir as pistas do site: título, `robots.txt`, pasta aberta e um painel antigo |
| **3. As portas que enganam** | Serviços em portas trocadas e portas UDP |
| **4. O caso completo** | Junta tudo, e a dica só aparece depois da primeira tentativa |

Você roda o comando, seleciona o resultado e clica no ícone para o Reconta conferir. Se travar, peça uma dica.

## Atualizar

Já tem uma versão? Feche o programa (botão direito, **Sair**), entre na pasta do projeto e rode:

    git pull
    bash instalar.sh

Até a versão 0.4, o nome era Robozinho. O instalador traz as suas preferências, a chave da IA e as anotações.

## Usar

1. Selecione um comando ou resultado no terminal.
2. Clique no ícone.
3. Para outro texto, selecione e clique de novo. Clicar sem trocar o texto fecha o balão.

Prefere o teclado? Ligue o **Atalho Ctrl+Alt+E** nas configurações. Depois, é só selecionar o texto e apertar o atalho. Se essa combinação já estiver em uso, ele avisa e não muda nada.

**Alvo fixo:** depois de um resultado, clique em **Fixar** para dizer qual máquina você está estudando. Ela já entra nos comandos prontos, e o Reconta avisa quando um comando selecionado é para outra. O aviso não bloqueia nada. O alvo some quando você fecha o programa ou clica em **Soltar**.

**Montar um comando:** não sabe por onde começar? Clique em **Montar um comando**, diga se vai analisar uma rede, uma máquina, um site ou um domínio, e escolha o que quer descobrir. Você recebe o comando pronto e explicado, para copiar. Se a ferramenta não estiver instalada, ele mostra outra parecida que esteja.

**Código-fonte de uma página:** salve com `curl -sL http://site -o pagina.html` ou pelo navegador, clique com o botão direito no ícone e escolha **Abrir scan ou página salva**. O Reconta não acessa o site: lê só o arquivo.

**Scan salvo:** fica no mesmo lugar, **Abrir scan ou página salva**. Serve para `.nmap` (`-oN`), `.xml` (`-oX`) e `.gnmap` (`-oG`). Prefira o `.xml`: o `.gnmap` não guarda as respostas dos scripts. Também abre o que o `masscan` salva com `-oL`, `-oG`, `-oJ` e `-oX`.

**Acompanhar a seleção:** ligue nas configurações. Com o balão aberto, selecionar outro texto já troca a explicação.

**Configurações:** clique na engrenagem ⚙ no topo do balão. Cada linha mostra como está agora e abre a tela do assunto: inteligência artificial, aparência, internet, como abrir e sobre o Reconta.

**Primeira tela:** em um resultado de portas, cada porta vem explicada em uma frase, com o próximo comando. Em uma rede, o Reconta diz por qual máquina começar. **Detalhes** abre as abas com o resto: portas, mapa, falhas e trilha. **Resumo** volta para a primeira tela.

**Perguntas:** escreva "o que é porta", "o que é firewall" ou "porta 445" e receba uma resposta curta.

![Três telas do Reconta: a primeira tela de uma rede, com a falha grave e a máquina por onde começar; um achado com o que já se sabe e como confirmar; e a lista de achados no tema escuro](imagens/telas.png)

*As imagens usam um resultado de exemplo, com IP de laboratório.*

## Ferramentas que ele entende

| Assunto | Ferramentas |
|---|---|
| Domínio e nomes | `whois`, `subfinder`, `theHarvester`, `amass` |
| DNS | `dig`, `host`, `nslookup`, `dnsrecon` |
| Rede | `nmap`, `arp-scan`, `rustscan`, `masscan` |
| Rede Windows e SNMP | `nbtscan`, `smbclient`, `enum4linux`, `enum4linux-ng`, `snmpwalk` |
| Sites | `curl`, `whatweb`, `wafw00f`, `sslscan`, `httpx` (no Kali, `httpx-toolkit`) |

## O que ele mostra

- **Resumo** em uma linha, no topo
- **Explicação** da linha inteira, inclusive `| grep`, `>` e `&&`, com erros comuns e o **comando já corrigido**
- **Aviso de comando pesado:** diz se ele pode demorar, chamar atenção ou errar, e mostra uma versão mais leve
- **Trilha:** em qual das 6 etapas do reconhecimento você está e qual é a próxima
- **Nível de contato:** verde (passivo), amarelo (leve) ou vermelho (ativo)
- **O que fazer agora:** próximo comando com o alvo preenchido, para copiar
- **Visão de defesa:** como aquilo aparece para o alvo e como se proteger
- **Atenção:** o que os scripts do nmap (`-sC`) acharam de importante, como FTP sem senha, e como corrigir
- **Serviço não identificado:** o que quer dizer `tcpwrapped`, `unknown` ou `http?`, e o que fazer
- **Chaves de API** do theHarvester e do subfinder: quais fontes foram puladas, onde fica o arquivo e como preencher
- **O que vem antes do comando:** `sudo`, `time`, `timeout` e `proxychains`, com aviso quando a ferramenta não passa pelo proxy
- **Falha famosa:** avisa, sem internet, quando a versão está na faixa de uma falha já usada em ataques. A lista é curta, conferida toda semana no NVD e na CISA, e chega sozinha uma vez por dia. Sem aviso não quer dizer seguro
- **Falhas conhecidas** de Apache, nginx, IIS, Tomcat, PHP, WordPress, OpenSSH, vsftpd, ProFTPD, Samba, MySQL e MariaDB
- **Mudou:** compara dois resultados do nmap do mesmo alvo, enquanto o programa está aberto
- **De quem é este IP:** empresa que cuida da rede, portas já vistas na internet e aviso de CDN, sem tocar no alvo. Só para IP público, e só quando você clica
- **Investigar um domínio:** junta registro, nomes, IPs, proteção do e-mail e serviços de fora em uma ficha, só com fontes públicas e sem tocar no site. Aparece quando há um domínio no texto. Também dá para escrever só o domínio
  - **uma lista só de nomes:** selecione o resultado do subfinder, do amass ou do theHarvester, e os nomes entram na ficha, sem repetir e com quem achou cada um
  - **antes do primeiro scan:** mostra o que falta saber, separa os IPs de CDN, de serviços e de hospedagem, e monta o comando só com o resto. O dono da rede é uma pista: confira na lista que o cliente autorizou
- **Relatório de reconhecimento:** clique em **Começar investigação** e dê um nome. Cada resultado que você explicar entra sozinho, e você pode tirar itens e escrever notas. No fim, salve em `.pdf`, `.html` ou `.md`. As portas também saem em planilha (`.csv`). O relatório segue a ordem dos relatórios profissionais:
  - capa, resumo executivo, escopo e limitações
  - tabela de achados com severidade sugerida, que não é uma nota CVSS
  - a certeza de cada achado: confirmado, provável ou só uma pista, com o que fazer para confirmar
  - cada achado com risco, evidência, recomendação e códigos CWE e WSTG, quando há um que sirva
  - aviso, antes de salvar, dos programas com falhas ainda não consultadas
  - anexos com linha do tempo, máquinas da rede, portas, o que falta testar e os resultados completos
- **Comparar dois scans:** escolha um scan de antes e um de depois. O Reconta mostra máquinas novas, portas que abriram ou fecharam e versões que mudaram. Se os dois scans não testaram as mesmas coisas, ele avisa e mostra o comando para refazer igual, em vez de adivinhar
- **Conferir de novo:** abra um relatório salvo e rode os mesmos comandos. O Reconta mostra o que ainda aparece, o que não aparece mais e o que falta conferir. Ele só conclui quando o comando é igual e a máquina respondeu. Abra só relatórios seus ou de alguém de confiança: o arquivo sugere comandos
- **Cabeçalhos do site:** com o resultado do `curl -I`, mostra versões, proteções que faltam e para que serve cada cookie, sem mostrar o valor dele
- **Código-fonte:** aponta senha em comentário, login sem HTTPS, versões, caminhos esquecidos e scripts de outros sites, com a linha de cada um. São sinais, e não provas
- **Rede interna:** mostra os nomes, as pastas compartilhadas e o que cada máquina conta sem senha, e como fechar isso. Dos usuários, mostra só a quantidade
- **Mapa da rede:** com duas máquinas ou mais, a aba **Mapa** desenha a rede: endereço, nome, tipo provável e portas de cada máquina. **Ver grande** abre uma janela, com modo apresentação. Dá para salvar a imagem, com ou sem os IPs, e o mapa entra no relatório em PDF e HTML. As linhas dizem só que as máquinas estão na mesma faixa de endereços, e não mostram cabos
- **Certeza dos achados:** na investigação, **Ver achados** mostra a gravidade e a certeza de cada ponto, o que já se sabe e como confirmar com quem cuida do servidor. O Reconta não testa a falha. Você pode marcar **Já confirmei** ou **Não se aplica**, e o relatório conta isso. Em **Não se aplica** dá para anotar o motivo, quem decidiu e até quando vale: depois desse dia, o achado volta à lista. **Copiar chamado** monta um texto pronto para quem vai corrigir
- **O que já foi visto e o que falta:** no mapa, o anel verde mostra quanto de cada máquina já foi testado, e o Reconta sugere o próximo comando. Só conta o que você mostrou a ele. O que foi feito fora pode ser marcado à mão
- **Pedir ajuda:** escreve o resultado sem endereços nem nomes, para você mandar a um colega
- **Ver por serviço:** com duas máquinas ou mais, a aba **Portas** mostra cada serviço, como SMB ou SSH, e em quais máquinas ele está aberto. Traz também um comando para ver a versão em todas
- **Tipo provável da máquina:** servidor, computador Windows, impressora, roteador ou câmera, sempre com o motivo
- **Limite de acesso:** quando o site responde 429, explica e sugere ir mais devagar
- **Seleção incompleta:** diz qual linha faltou selecionar
- **Copiar resumo:** alvo, portas, versões, falhas e correções, para colar no relatório da aula
- **Curiosidade:** pesquisa sozinho se a versão ainda recebe correções e quem registrou o domínio
- **Isso não ajudou:** anota o que faltou, só no seu computador

## No terminal

Para usar por SSH ou sem área de trabalho:

    reconta "nmap -sV 192.168.56.101"
    reconta scan.xml
    reconta --conferir relatorio.html
    reconta --comparar antes.xml depois.xml
    nmap 192.168.56.101 | reconta

Ele não roda o comando que recebe e não usa a internet. Veja as opções com `reconta --ajuda`.

## De onde vêm as informações

| Informação | Fonte | Atualização |
|---|---|---|
| Opções de cada ferramenta | A ajuda instalada no seu Kali | Junto com o Kali |
| Explicações em português | Arquivos da pasta `reconta/dados` | Neste repositório, pelo autor |
| Falhas conhecidas | NVD e EPSS | Na hora da consulta |
| Aviso de falha famosa | Lista deste repositório. Um robô confere no NVD e na CISA toda semana, e o autor aprova | Uma vez por dia. Sem internet, vale a última |
| Fim do suporte de cada versão | endoflife.date | Na hora, sozinho |
| Quem cuida da rede de um IP | RIPEstat | Na hora, quando você clica |
| Portas já vistas em um IP | Shodan InternetDB, grátis para uso não comercial | Na hora, quando você clica. A base muda uma vez por semana |
| Registro de domínios | RDAP, do órgão que cuida do domínio | Na hora, sozinho |
| IPs, proteção do e-mail e serviços de um domínio, e o endereço de até 30 nomes dele | DNS do Google | Na hora, quando você clica em **Investigar** |
| Nomes de um domínio | Certificados públicos, pelo Cert Spotter (cerca de 10 domínios por hora) ou pelo crt.sh, se ele falhar | Na hora, quando você clica em **Investigar** |

O que uma fonte pública informa, o Reconta consulta. No projeto ficam só as explicações em português.

Se uma opção não tem explicação em português, ele mostra o texto original do manual.

## IA opcional

Quando o Reconta não sabe algo, aparece **Perguntar à IA**. Escolha qual IA usar na engrenagem ⚙, em **Inteligência artificial**. Cada pessoa deve usar a própria chave.

| IA | Precisa de chave | O que acontece com o texto |
|---|---|---|
| Groq | Sim, gratuita | Vai para o Groq |
| Gemini | Sim, gratuita, só para maiores de 18 anos | Vai para o Google, que usa o plano gratuito para melhorar os produtos dele |
| OpenRouter | Sim, gratuita, com 50 perguntas por dia | Vai para uma empresa diferente a cada pergunta, cada uma com a própria regra |
| Ollama | Não | Não sai do seu computador. Os modelos de nuvem do Ollama são ignorados |

Se a IA citar um trecho do manual, o Reconta confere se ele existe mesmo na ajuda instalada no seu Kali e avisa quando não existe.

## Privacidade

- Ele só lê o texto selecionado quando você clica. Não vigia a tela. Com **Acompanhar a seleção** ligado, lê também cada texto novo que você selecionar, mas só com o balão aberto.
- **Senhas e chaves:** se vierem na seleção, ele as esconde antes de mostrar, guardar ou enviar. Reconhece chaves privadas, tokens, cookies, textos como `senha=…` e as senhas nas opções do `curl`, `smbclient`, `enum4linux` e `snmpwalk`. Uma senha solta, ou com um nome pouco comum, como `pass: valor`, ele não reconhece: confira antes de enviar um relatório.
- O montador só escreve o comando. Quem roda é você. Para alvo da internet em contato ativo, ele pede antes a confirmação de que há autorização.
- Sem você pedir, ele roda apenas pedidos de ajuda, como `nmap --help`, e `ip addr`, para saber a rede da VM. Se você ligar o atalho, usa também `xfconf-query`. O laboratório só é ligado quando você clica em **Criar laboratório**, com `unshare`, `nsenter` e a máquina de mentira do próprio projeto. O comando da missão, quem roda é você.
- **Curiosidades:** ao explicar um texto, envia sozinho o nome do programa ao endoflife.date e o domínio principal ao órgão que o registra. Não envia IPs, versões nem nomes internos, como `.local`. Para desligar: engrenagem ⚙, **Internet**. Desligue se o domínio do seu trabalho for confidencial.
- **Versão nova e lista de falhas:** uma vez por dia, baixa dois arquivos deste repositório. Não envia nada seu. Para desligar: engrenagem ⚙, **Internet**.
- **Falhas:** só quando você pede, envia ao NVD o nome e a versão da tecnologia, e ao EPSS os números das falhas.
- **IP:** só quando você clica, envia o IP público ao RIPEstat e ao Shodan InternetDB. IP interno, como `192.168…`, nunca é enviado.
- **Investigar um domínio:** só quando você clica, envia o domínio principal ao órgão de registro, ao DNS do Google e ao Cert Spotter, ou ao crt.sh se ele falhar. Até 30 nomes da lista, incluindo os que você achou com as ferramentas, vão ao DNS do Google, que pode perguntar ao servidor DNS do domínio. Vai também um nome inventado, para saber se o domínio responde a qualquer nome. Os IPs públicos achados vão ao RIPEstat. Nomes internos, como `.local`, nunca são enviados.
- **Relatório:** a investigação fica só na memória. O arquivo é criado apenas quando você salva, e só o seu usuário pode abrir. As senhas e chaves que o Reconta reconhece não entram. Confira nomes de pessoas antes de enviar.
- **IA:** mostra o texto antes de enviar e troca IPs, domínios, e-mails, endereços físicos e usuários da rede Windows por nomes falsos. Nomes curtos de máquina, como `DC01`, podem ficar. Confira sempre: nomes de pessoas ou empresas escritos no meio do texto não são trocados.
- A chave de cada IA fica em `~/.config/reconta`, em um arquivo que só o seu usuário lê. Ela não é criptografada.
- As anotações ficam em `~/.local/share/reconta-dados`, também com os dados trocados.

## Limites

- "Possivelmente afetado" não quer dizer vulnerável, e "nenhuma falha encontrada" não quer dizer seguro.
- As respostas da IA podem ter erros.
- Feito para a área de trabalho padrão do Kali (Xfce).

## Organização do código

| Arquivo em `reconta/` | O que faz |
|---|---|
| `reconta.py` | Abre o programa: ícone, menu e posição na tela |
| `balao.py`, `painel_*.py`, `estilo.py` | Balão de resposta e aparência |
| `motor.py` | Ponto de entrada da análise: recebe o texto e junta as respostas |
| `nmap.py`, `comandos.py` | Explicam comandos: do nmap e das outras ferramentas |
| `resultados.py`, `leitor_*.py` | Reconhecem e explicam resultados e scripts do nmap. O `leitor_portas.py` converte `rustscan` e `masscan` para o formato do nmap |
| `linha.py` | O comando `reconta` no terminal |
| `scan_salvo.py` | Lê arquivos `-oN`, `-oX` e `-oG` |
| `segredos.py`, `atualizacao.py` | Esconde senhas e confere se há versão nova |
| `terminal.py` | Explica o que não é da ferramenta: `\|`, `&&`, `>`, `grep` |
| `comparar.py`, `relatorio.py` | O que mudou entre dois resultados e o resumo para copiar |
| `tipo_maquina.py` | Supõe se a máquina é servidor, impressora ou roteador, com o motivo |
| `pagina.py` | Lê o código-fonte de uma página salva |
| `montador.py` | Monta comandos a partir do alvo, do objetivo e da velocidade |
| `investigacao.py`, `relatorio_arquivo.py`, `relatorio_pdf.py` | Itens, severidades e provas de uma investigação, o conteúdo do relatório e o desenho do PDF |
| `primeira_tela.py`, `painel_primeira.py`, `painel_perguntas.py` | Uma frase para cada porta, por onde começar, o aviso de falha famosa e as perguntas simples |
| `certeza.py`, `painel_achados.py` | Quanto dá para confiar em cada achado, e a tela que mostra |
| `mapa_rede.py`, `desenho_mapa.py` | Monta e desenha o mapa da rede |
| `painel_mapa.py`, `janela_mapa.py` | Aba Mapa e janela grande |
| `progresso.py` | Diz o que já foi visto de cada máquina e o que falta |
| `anonimo.py`, `painel_ajuda.py` | Texto sem endereços nem nomes, para pedir ajuda |
| `por_servico.py`, `painel_portas.py` | Portas por máquina ou por serviço |
| `alvo_fixo.py`, `painel_alvo.py` | A máquina que você está estudando e o aviso de alvo diferente |
| `comando_nmap.py` | Entende o comando gravado em um scan: opções, alvos e portas testadas |
| `dois_scans.py` | Compara dois scans do nmap salvos e diz o que mudou |
| `painel_comparar.py` | Telas de Comparar dois scans |
| `reteste.py` | Lê um relatório salvo e compara com os resultados novos |
| `correcao.py`, `ritmo.py`, `sugestoes.py`, `trilha.py`, `duvidas.py` | Comando corrigido, aviso de comando pesado, próximo comando, trilha e dúvidas |
| `famosas.py`, `../manutencao/atualizar_famosas.py` | Lista de falhas já usadas em ataques e o robô semanal que a confere |
| `chamado.py`, `planilha.py` | Texto de um achado para quem vai corrigir e portas em CSV |
| `rede.py`, `falhas.py`, `ip_publico.py`, `dominio.py`, `curiosidades.py`, `ia.py` | Consultas à internet: base comum, NVD e EPSS, dono do IP, ficha do domínio, curiosidades e IA |
| `superficie.py`, `painel_superficie.py` | Lista única de nomes, serviços de fora e o que falta antes do primeiro scan |
| `servicos.py`, `enderecos.py` | Serviço de cada porta e IPs que aparecem no texto |
| `regras_nmap.py` | Valores e combinações que o nmap recusa |
| `manual.py`, `atalho.py`, `inicio.py`, `config.py` | Ajuda instalada, atalho, início automático e preferências |
| `laboratorio.py` | Missões do laboratório: sorteia portas e versões e confere os resultados |
| `lab_fechado.py`, `lab_servidor.py` | Cria o espaço fechado e liga, dentro dele, a máquina de mentira |
| `lab_terminal.py` | Terminal que entra no laboratório |
| `painel_laboratorio.py` | Telas do laboratório |
| `dados/site_escola/` | O site de mentira do laboratório, igual em todas as fases |
| `dados/*.json` | Todos os textos em português, separados do código |

O GitHub roda os testes sozinho a cada envio, dentro de um Kali Linux. Nenhum teste acessa a internet nem escaneia nada.

Rodar os testes no seu computador:

    python3 -m unittest discover -s testes

Conferir o estilo, com o [Ruff](https://docs.astral.sh/ruff/) instalado:

    ruff check . && ruff format --check .

## Sugerir melhorias

Achou um erro ou falta uma explicação? Abra uma **issue** neste repositório e conte o que aconteceu. Não cole IPs, domínios nem dados de outras pessoas.

## Remover

    bash desinstalar.sh

Use as ferramentas só em alvos seus ou com autorização por escrito.

This product uses the NVD API but is not endorsed or certified by the NVD.

## Licença



Uso gratuito para fins **não comerciais**, pela [PolyForm Strict License 1.0.0](LICENSE.md). Em resumo:

- **Pode:** usar para estudo, pesquisa e projetos pessoais, e em escolas, universidades e órgãos públicos.
- **Não pode:** vender, usar comercialmente, modificar ou redistribuir. Para compartilhar, envie o link deste repositório.

O texto em inglês de `LICENSE.md` é o que vale. **Quer usar em um trabalho pago?** Abra uma *issue* neste repositório e conte como pretende usar. O autor responde caso a caso, e só vale com autorização por escrito.
