"""Pesquisa de quem é um IP público, sem tocar nele.

- RIPEstat: a empresa que cuida da rede. Grátis e sem chave.
- Shodan InternetDB: portas e programas já vistos na internet. Grátis para uso não comercial.

Só é usado quando a pessoa clica. Envia apenas o IP, e as respostas ficam só na memória.
"""

import datetime
import re
import urllib.error

from rede import baixar

REDE = "https://stat.ripe.net/data/prefix-overview/data.json?sourceapp=reconta&resource="
VISTO = "https://internetdb.shodan.io/"
ESPERA = 20  # segundos: o RIPEstat às vezes leva quase 10
FALHOU = "falhou"
MAX_LISTA = 5
_memoria = {}


def _rede(ip):
    """{dono, faixa} da rede do IP, ou None se ele não estiver em uso na internet."""
    dados = baixar(REDE + ip, ESPERA)["data"]
    # vem como "CLOUDFLARENET - Cloudflare, Inc.": o começo é um apelido técnico
    donos = [a["holder"].split(" - ", 1)[-1].strip() for a in dados["asns"] if a.get("holder")]
    return {"dono": donos[0], "faixa": dados["resource"]} if donos else None


def _visto(ip):
    """{portas, programas, cdn} que o Shodan já viu no IP, ou None se ele não tiver registro."""
    try:
        dados = baixar(VISTO + ip, ESPERA)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise
    programas = []
    for cpe in dados["cpes"]:  # cpe:/a:openbsd:openssh:7.4
        partes = cpe.split(":")
        programas.append(" ".join(partes[3:5]).replace("_", " "))
    return {
        "portas": [str(p) for p in dados["ports"]],
        "programas": list(dict.fromkeys(programas)),
        "cdn": "cdn" in dados["tags"],
    }


FONTES = {"rede": _rede, "visto": _visto}


def consultar(fonte, ip):
    """Resposta de uma fonte, None se ela não tiver registro ou FALHOU se a consulta não der certo."""
    if (fonte, ip) not in _memoria:
        try:
            _memoria[fonte, ip] = FONTES[fonte](ip)
        except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError):
            return FALHOU  # não guarda, para a pessoa poder tentar de novo
    return _memoria[fonte, ip]


def _lista(itens):
    resto = len(itens) - MAX_LISTA
    return ", ".join(itens[:MAX_LISTA]) + (f" e mais {resto}" if resto > 0 else "")


def dono(resposta):
    """Nome da empresa que cuida da rede, ou uma frase dizendo por que ele não aparece.

    Para saber qual dos dois é, veja se resposta["rede"] é um dicionário.
    """
    rede = resposta["rede"]
    if rede == FALHOU:
        return "Não consegui consultar o RIPEstat"
    return rede["dono"] if rede else "Nenhuma empresa informada"


def dados(resposta):
    """Linhas (nome, valor) para mostrar. resposta tem as fontes que já responderam."""
    linhas = []
    if "visto" in resposta:
        visto = resposta["visto"]
        if visto == FALHOU:
            linhas.append(("Portas vistas", "não consegui consultar o Shodan"))
        else:
            linhas.append(("Portas vistas", _lista(visto["portas"]) if visto else "sem registro"))
            # em uma CDN, os programas são dela, e não do site
            if visto and visto["programas"] and not visto["cdn"]:
                linhas.append(("Programas", _lista(visto["programas"])))
    if isinstance(resposta.get("rede"), dict):
        linhas.append(("Rede", resposta["rede"]["faixa"]))
    return linhas


def significado(resposta):
    """(título, texto, classe de estilo) que explica o que a resposta quer dizer, ou None."""
    visto = resposta.get("visto")
    if isinstance(visto, dict) and visto["cdn"]:
        return (
            "Provavelmente não é o servidor do site",
            "Este IP é de uma CDN: uma empresa que fica na frente do site. O servidor verdadeiro costuma"
            " estar atrás dela.",
            "aviso",
        )
    if "visto" in resposta and visto is None:
        texto = "O Shodan não tem portas registradas para este IP. Não quer dizer que ele esteja desligado."
        return "O que significa", texto, None
    if isinstance(resposta.get("rede"), dict):
        texto = "Esta empresa cuida da rede. O dono do site pode ser outro, se for hospedagem."
        return "O que significa", texto, None
    return None


def frase(ip, resposta):
    """Uma linha para o resumo que a pessoa copia, ou None se nenhuma fonte respondeu."""
    if all(r == FALHOU for r in resposta.values()):
        return None
    partes = []
    if isinstance(resposta["rede"], dict):
        partes.append(f"rede de {resposta['rede']['dono']} ({resposta['rede']['faixa']})")
    partes += [f"{nome.lower()}: {valor}" for nome, valor in dados(resposta) if nome != "Rede"]
    if isinstance(resposta["visto"], dict) and resposta["visto"]["cdn"]:
        partes.append("é de uma CDN, e provavelmente não é o servidor do site")
    texto = re.sub(r"\s+", " ", "; ".join(partes))
    return f"IP {ip}: {texto}. Fontes: RIPEstat e Shodan, {datetime.date.today():%d/%m/%Y}."
