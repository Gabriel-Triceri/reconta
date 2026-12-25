"""Explica o serviço de uma porta, inclusive quando o nmap não conseguiu identificar o programa."""

import re

from comum import BASE, bloco

POUCO_CLAROS = BASE["pouco_claros"]
COM_VERSAO = re.compile(r"^PORT\s+STATE\s+SERVICE\s+(?:REASON\s+)?VERSION|Service detection performed", re.M)
MUITAS = 4  # a partir daqui, tcpwrapped parece vir de um firewall, e não de cada programa


def ja_usou_sv(texto):
    """Diz se o resultado veio de um nmap que tentou descobrir as versões (-sV ou -A)."""
    # o nmap só escreve tcpwrapped e a interrogação depois do nome quando tenta descobrir a versão
    return bool(COM_VERSAO.search(texto) or re.search(r"^\d+/\w+\s+\S+\s+(?:tcpwrapped|\S+\?)", texto, re.M))


def explicar(servico, versao, estado, tentou):
    """Devolve (frase sobre o serviço, próximo passo ou None para manter o passo do estado)."""
    nome = servico.rstrip("?")
    descricao = BASE["servicos"].get(nome)
    frase = f"Serviço: {nome}" + (f", {descricao}." if descricao else ".")
    if nome == "tcpwrapped":
        caso = POUCO_CLAROS["tcpwrapped"]
    elif nome in ("", "unknown"):
        frase = "Serviço: desconhecido."
        caso = POUCO_CLAROS["sem_nome"] if tentou and not versao else None
    elif versao:
        return frase, None
    elif servico.endswith("?") or not tentou:
        frase += " É um palpite pelo número da porta."
        caso = POUCO_CLAROS["palpite"] if tentou else None
    else:
        caso = POUCO_CLAROS["sem_versao"]
    if not caso or estado != "open":
        return frase, None
    return f"{frase} {caso['texto']}", caso["passo"]


def muitas_fechadas_na_hora(texto):
    """Bloco para quando quase todas as portas abertas aparecem como tcpwrapped, ou None."""
    abertas = re.findall(r"^\d+/tcp\s+open\s+(\S+)", texto, re.M)
    n = abertas.count("tcpwrapped")
    if n < MUITAS or n * 2 < len(abertas):
        return None
    m = POUCO_CLAROS["muitas"]
    return bloco("mensagem", m["titulo"], m["texto"])
