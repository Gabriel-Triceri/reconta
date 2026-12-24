# Robozinho (nome provisório), versão 0.3.1

Um robozinho que fica no canto da tela do Kali e explica, em português, comandos e resultados de ferramentas de **reconhecimento**: `nmap`, `whois`, `dig`, `subfinder`, `theHarvester` e `whatweb`.

Ele informa e ensina. Não ataca, não explora falhas e não roda o comando que você selecionou.

## Instalar ou atualizar

Feche o robozinho, se estiver aberto (botão direito, **Sair**). Depois, na pasta do projeto, rode:

    bash instalar.sh

Procure por **Robozinho** no menu do Kali.

## Usar

1. Selecione um comando ou resultado no terminal.
2. Clique no robozinho.

Prefere o teclado? Botão direito nele, **Atalho Ctrl+Alt+E**. Depois, é só selecionar o texto e apertar o atalho. Se essa combinação já estiver em uso, ele avisa e não muda nada.

O que ele mostra:

- **Resumo** em uma linha, no topo
- **Explicação** de cada parte e erros comuns no comando
- **Nível de contato:** verde (passivo), amarelo (leve) ou vermelho (ativo)
- **O que fazer agora:** próximo comando com o alvo preenchido, para copiar
- **Visão de defesa:** como aquilo aparece para o alvo e como se proteger
- **Falhas conhecidas** de Apache, nginx, OpenSSH, PHP e WordPress
- **Isso não ajudou:** anota o que faltou, só no seu computador

## De onde vêm as informações

| Informação | Fonte | Atualização |
|---|---|---|
| Opções de cada ferramenta | A ajuda instalada no seu Kali | Junto com o Kali |
| Explicações em português | `conhecimento.json` e `ferramentas.json` | Neste repositório |
| Falhas conhecidas | NVD e EPSS | Na hora da consulta |

Se uma opção não tem explicação em português, ele mostra o texto original do manual.

## IA opcional

Quando o robozinho não sabe algo, aparece **Perguntar à IA**. Ela usa o plano gratuito do Groq, com a **sua** chave, criada em console.groq.com/keys. Cadastre em botão direito, **Chave da IA (Groq)**. Cada pessoa deve usar a própria chave.

## Privacidade

- Ele só lê o texto selecionado quando você clica. Não vigia a tela.
- Ele roda sozinho apenas pedidos de ajuda, como `nmap --help`, e `ip addr`, para saber a rede da VM. Se você ligar o atalho, usa também `xfconf-query`.
- **Falhas:** envia ao NVD o nome e a versão da tecnologia, e ao EPSS os números das falhas.
- **IA:** mostra o texto antes de enviar e troca IPs, domínios, e-mails e endereços físicos por nomes falsos. Confira sempre: nomes de pessoas ou empresas escritos no meio do texto não são trocados.
- A chave fica em `~/.config/robozinho/chave_groq`, que só o seu usuário lê. Ela não é criptografada.
- As anotações ficam em `~/.local/share/robozinho-dados`, também com os dados trocados.

## Limites

- "Possivelmente afetado" não quer dizer vulnerável, e "nenhuma falha encontrada" não quer dizer seguro.
- As respostas da IA podem ter erros.
- Feito para a área de trabalho padrão do Kali (Xfce).

## Melhorar as explicações

Edite `conhecimento.json` (nmap e resultados) ou `ferramentas.json` (as outras) e confira com `python3 testes.py`. Depois rode `bash instalar.sh` de novo.

## Remover

    bash desinstalar.sh

Use as ferramentas só em alvos seus ou com autorização por escrito.

This product uses the NVD API but is not endorsed or certified by the NVD.
