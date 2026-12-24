# Reconta, versão 0.5

Um assistente que fica no canto da tela do Kali e explica, em português, comandos e resultados de ferramentas de **reconhecimento**.

Ele informa e ensina. Não ataca, não explora falhas e não roda o comando que você selecionou.

| Assunto | Ferramentas |
|---|---|
| Domínio e nomes | `whois`, `subfinder`, `theHarvester` |
| DNS | `dig`, `host`, `nslookup`, `dnsrecon` |
| Rede | `nmap`, `arp-scan` |
| Sites | `whatweb`, `wafw00f`, `sslscan` |

## Instalar ou atualizar

    git clone https://github.com/Gabriel-Triceri/reconta.git
    cd reconta
    bash instalar.sh

Já tem uma versão? Feche o programa (botão direito, **Sair**), entre na pasta do projeto e rode:

    git pull
    bash instalar.sh

Até a versão 0.4, o nome era Robozinho. O instalador traz as suas preferências, a chave da IA e as anotações.

Procure por **Reconta** no menu do Kali.

## Usar

1. Selecione um comando ou resultado no terminal.
2. Clique no ícone.

Prefere o teclado? Botão direito nele, **Atalho Ctrl+Alt+E**. Depois, é só selecionar o texto e apertar o atalho. Se essa combinação já estiver em uso, ele avisa e não muda nada.

O balão começa claro. Para trocar: botão direito, **Balão escuro**.

O que ele mostra:

- **Resumo** em uma linha, no topo
- **Explicação** de cada parte, com erros comuns e o **comando já corrigido**
- **Aviso de comando pesado:** diz se ele pode demorar, chamar atenção ou errar, e mostra uma versão mais leve
- **Trilha:** em qual das 6 etapas do reconhecimento você está e qual é a próxima
- **Nível de contato:** verde (passivo), amarelo (leve) ou vermelho (ativo)
- **O que fazer agora:** próximo comando com o alvo preenchido, para copiar
- **Visão de defesa:** como aquilo aparece para o alvo e como se proteger
- **Falhas conhecidas** de Apache, nginx, OpenSSH, PHP e WordPress
- **Isso não ajudou:** anota o que faltou, só no seu computador

## De onde vêm as informações

| Informação | Fonte | Atualização |
|---|---|---|
| Opções de cada ferramenta | A ajuda instalada no seu Kali | Junto com o Kali |
| Explicações em português | Arquivos da pasta `reconta/dados` | Neste repositório, pelo autor |
| Falhas conhecidas | NVD e EPSS | Na hora da consulta |

Se uma opção não tem explicação em português, ele mostra o texto original do manual.

## IA opcional

Quando o Reconta não sabe algo, aparece **Perguntar à IA**. Ela usa o plano gratuito do Groq, com a **sua** chave, criada em console.groq.com/keys. Cadastre em botão direito, **Chave da IA (Groq)**. Cada pessoa deve usar a própria chave.

## Privacidade

- Ele só lê o texto selecionado quando você clica. Não vigia a tela.
- Ele roda sozinho apenas pedidos de ajuda, como `nmap --help`, e `ip addr`, para saber a rede da VM. Se você ligar o atalho, usa também `xfconf-query`.
- **Falhas:** envia ao NVD o nome e a versão da tecnologia, e ao EPSS os números das falhas.
- **IA:** mostra o texto antes de enviar e troca IPs, domínios, e-mails e endereços físicos por nomes falsos. Confira sempre: nomes de pessoas ou empresas escritos no meio do texto não são trocados.
- A chave fica em `~/.config/reconta/chave_groq`, que só o seu usuário lê. Ela não é criptografada.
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
| `resultados.py`, `leitor_*.py` | Reconhecem e explicam resultados |
| `correcao.py`, `ritmo.py`, `sugestoes.py`, `trilha.py`, `duvidas.py` | Comando corrigido, aviso de comando pesado, próximo comando, trilha e dúvidas |
| `manual.py`, `falhas.py`, `ia.py`, `atalho.py`, `config.py` | Ajuda instalada, NVD e EPSS, IA, atalho e preferências |
| `dados/*.json` | Todos os textos em português, separados do código |

Rodar os testes:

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

Copyright (c) 2026 Gabriel Tricerri Andre Niacaris.

Uso gratuito para fins **não comerciais**, pela [PolyForm Strict License 1.0.0](LICENSE.md). Em resumo:

- **Pode:** usar para estudo, pesquisa e projetos pessoais, e em escolas, universidades e órgãos públicos.
- **Não pode:** vender, usar comercialmente, modificar ou redistribuir. Para compartilhar, envie o link deste repositório.

O texto em inglês de `LICENSE.md` é o que vale. Para outros usos, fale com o autor.
