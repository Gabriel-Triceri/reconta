# Robozinho (nome provisório), versão 0.1

Um robozinho que fica no canto da tela do Kali e explica, em português, comandos e resultados do `nmap`.

## Instalar

Dentro da VM, abra o terminal na pasta e rode:

    bash instalar.sh

Depois, procure por **Robozinho** no menu do Kali.

## Usar

1. Selecione um comando ou resultado do `nmap` no terminal.
2. Clique no robozinho.

Botão direito nele: iniciar com o Kali, limpar, esconder ou sair. Arraste para mudar de lugar.

## Privacidade

- Ele só lê o texto selecionado quando você clica. Não vigia a tela e não executa comandos.
- Só a consulta de falhas usa a internet. Ela envia ao NVD o nome e a versão da tecnologia, e ao EPSS os números das falhas.
- Em disco, ele guarda apenas a posição na tela.

## Limites

- Entende só o `nmap`.
- Consulta falhas de Apache, nginx, OpenSSH, PHP e WordPress.
- "Possivelmente afetado" não quer dizer vulnerável, e "nenhuma falha encontrada" não quer dizer seguro.

## Melhorar as explicações

Edite `conhecimento.json` e confira com `python3 testes.py`. Não precisa programar para mudar os textos.
Depois rode `bash instalar.sh` de novo.

## Remover

    bash desinstalar.sh

Use o `nmap` só em máquinas suas ou com autorização por escrito.

This product uses the NVD API but is not endorsed or certified by the NVD.
