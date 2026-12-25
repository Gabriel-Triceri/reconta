"""Trilha do reconhecimento: em que etapa a pessoa está e qual é a próxima.

As etapas ficam em dados/trilha.json, na ordem em que devem ser feitas.
"""

import ipaddress
import re

import servicos
from comum import HOST, SEGURO, carregar

TRILHA = carregar("trilha.json")
ETAPAS = TRILHA["etapas"]
MAQUINAS, PORTAS, VERSOES = 3, 4, 5  # posições das etapas feitas com o nmap
OPCOES_DE_VERSAO = {"-sV", "-sC", "-A", "-O"}
DONOS = (  # onde o domínio pesquisado aparece no resultado de cada ferramenta
    rf"^\s*domain(?: name)?:\s+({HOST})\s*$",
    rf"^\[\*\] Target:\s+({HOST})\s*$",
    rf"(?:against: |for domain: )({HOST})(?:\.\.\.)?\s*$",
    rf"^({HOST})\.?\s+\d+\s+IN\s",
    rf"^({HOST}) (?:has address|has IPv6|mail is handled|is an alias|name server|descriptive text)",
    rf"^Name:\s+({HOST})$",
)


def _etapa(ferramenta, usadas, blocos, tentou_versoes):
    """Posição da etapa atual, ou None se a ferramenta não fizer parte da trilha."""
    if ferramenta in ("nmap", "rustscan", "masscan"):
        portas = any(b["tipo"] == "porta" for b in blocos)
        ligada = any(b["titulo"] == "A máquina está ligada" for b in blocos)
        if tentou_versoes or OPCOES_DE_VERSAO & usadas.keys():
            return VERSOES
        if "-sn" in usadas or "-sL" in usadas or (ligada and not portas and not usadas):
            return MAQUINAS
        return PORTAS
    if ferramenta == "dnsrecon" and usadas.get("-t") in ("crt", "brt", "bing", "yand"):
        ferramenta = "subfinder"  # nestes modos, ele procura subdomínios
    return next((i for i, e in enumerate(ETAPAS) if ferramenta in e["ferramentas"]), None)


def ler_dados(alvo, texto):
    """Domínio, IP e portas abertas que aparecem no texto, para preencher os comandos."""
    if re.fullmatch(r"[\d.]+/\d+", alvo or ""):
        alvo = ""  # uma rede inteira não serve como endereço de uma máquina
    alvo = re.sub(r"^\w+://", "", alvo or "").split("/")[0].split(":")[0]
    dados = {"portas": ""}
    achado = re.search(r"^Nmap scan report for (?:\S+ \(([\d.]+)\)|([\d.]+))$", texto, re.M)
    vizinho = re.search(r"^([\d.]+)\s+(?:[0-9a-fA-F]{2}:){5}", texto, re.M)
    ip = (achado and (achado.group(1) or achado.group(2))) or (vizinho and vizinho.group(1)) or alvo
    try:
        if ipaddress.ip_address(ip).is_private:  # na internet, a pessoa decide e escreve o alvo
            dados["ip"] = ip
    except ValueError:
        pass
    dono = next((m for padrao in DONOS if (m := re.search(padrao, texto, re.M | re.I))), None)
    dominio = dono.group(1).lower() if dono else alvo
    if re.fullmatch(HOST, dominio) and SEGURO.fullmatch(dominio):
        dados["dominio"] = dominio.removeprefix("www.")
    abertas = re.findall(r"^(\d+)/tcp\s+open\b", texto, re.M)
    if abertas:
        dados["portas"] = f"-p {','.join(abertas[:20])} "
    return dados


def _comando(etapa, dados):
    """Comando da etapa com o alvo preenchido, ou None se faltar algum dado."""
    try:
        return etapa["comando"].format(**dados) if etapa["comando"] else None
    except KeyError:
        return None


def montar(ferramenta=None, usadas=None, alvo=None, texto="", blocos=(), versoes=()):
    """Devolve {atual, proxima, etapas}. Cada etapa traz o comando pronto ou só um exemplo.

    Sem ferramenta, devolve a trilha inteira, para quem está começando. Se a ferramenta não
    fizer parte da trilha, devolve None.
    """
    tentou = bool(versoes) or servicos.ja_usou_sv(texto)
    atual = _etapa(ferramenta, usadas or {}, blocos, tentou) if ferramenta else None
    if ferramenta and atual is None:
        return None
    dados = ler_dados(alvo, texto)
    etapas = [{**e, "comando": _comando(e, dados)} for e in ETAPAS]
    proxima = 0 if atual is None else atual + 1
    return {"atual": atual, "proxima": proxima if proxima < len(etapas) else None, "etapas": etapas}
