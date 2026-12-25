"""Supõe o tipo de cada máquina pelas portas, programas e fabricante, sempre com o motivo."""

import re

from comum import carregar

DADOS = carregar("tipos.json")
VIRTUAL = re.compile(DADOS["virtual"], re.I)
IP = r"(?:\d{1,3}\.){3}\d{1,3}"
NMAP = re.compile(rf"^Nmap scan report for (?:\S+ \(({IP})\)|({IP}|\S+))\s*$")
DE_UMA_LINHA = re.compile(rf"^({IP})\s+(\S.*)$")  # arp-scan e nbtscan: uma máquina por linha
COMECOS = {
    **dict.fromkeys(("nmap", "rustscan", "masscan"), NMAP),
    **dict.fromkeys(("arp-scan", "nbtscan"), DE_UMA_LINHA),
}
MAX_LINHA = 1000
PORTA = re.compile(r"^(\d+)/(?:tcp|udp)\s+open\s+(.*)$")
RESSALVA = "É uma suposição, e não uma certeza."


def evidencias(texto, ferramenta, alvo=None):
    """{máquina: {portas, texto}} de um resultado. Sem máquina citada, tudo é do alvo do comando.

    Cada ferramenta escreve a máquina de um jeito. Nas outras, uma linha que começa com um IP pode ser
    texto do próprio alvo, e não pode mudar o tipo de outra máquina.
    """
    comeco = COMECOS.get(ferramenta, re.compile(r"(?!)"))
    linhas, achadas, atual = [linha.strip()[:MAX_LINHA] for linha in texto.split("\n")], {}, None
    if not any(map(comeco.match, linhas)):
        atual = achadas.setdefault(alvo, {"portas": set(), "texto": []}) if alvo else None
    for linha in linhas:
        if m := comeco.match(linha):
            atual = achadas.setdefault(m[1] or m[2], {"portas": set(), "texto": []})
        if atual is None:
            continue
        if m := PORTA.match(linha):
            atual["portas"].add(int(m[1]))
        atual["texto"].append(linha)
    return achadas


def juntar(varias):
    """Soma as evidências de vários resultados."""
    todas = {}
    for achadas in varias:
        for nome, e in achadas.items():
            junta = todas.setdefault(nome, {"portas": set(), "texto": []})
            junta["portas"] |= e["portas"]
            junta["texto"] += e["texto"]
    return todas


def supor(evidencia):
    """(tipo, [motivos]) da máquina, ou None se as pistas forem poucas."""
    portas, texto, pontos, motivos = evidencia["portas"], "\n".join(evidencia["texto"]), {}, {}
    for regra in DADOS["regras"]:
        serve = (
            ("portas" in regra and set(regra["portas"]) <= portas)
            or ("alguma" in regra and set(regra["alguma"]) & portas)
            or ("texto" in regra and re.search(regra["texto"], texto))
        )
        if serve:
            tipo = regra["tipo"]
            pontos[tipo] = pontos.get(tipo, 0) + regra["pontos"]
            motivos.setdefault(tipo, []).append(regra["motivo"])
    if not pontos:
        return None
    tipo = max(pontos, key=pontos.get)  # em empate, vale a regra que vem antes
    if pontos[tipo] < DADOS["minimo"]:
        return None
    nome = tipo if pontos[tipo] >= DADOS["certo"] else f"Pode ser: {tipo[0].lower()}{tipo[1:]}"
    extra = ["roda em máquina virtual"] if VIRTUAL.search(texto) else []
    return nome, motivos[tipo] + extra
