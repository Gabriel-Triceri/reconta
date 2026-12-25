"""Lê o resultado do httpx, nos formatos comum e JSON.

O httpx mostra só valores entre colchetes, sem dizer o que são: http://a.com [200] [Loja] [nginx].
Aqui eles são reconhecidos pela forma e pela ordem, que é sempre a mesma.
"""

import json
import re

from comum import RES, bloco, mensagens_prontas

LINHA = re.compile(r"^(https?://\S+)(?: \[(.*)\])?$")
RUIDO = re.compile(r"^\[(?:INF|WRN|DBG|ERR|FTL)\]|^projectdiscovery\.io$|^[^A-Za-z\d]*$|^/ /_|^/_/|^__ ")
FORMAS = (
    ("codigo", re.compile(r"\d{3}(?:,\d{3})*")),
    ("falhou", re.compile(r"FAILED")),
    ("ok", re.compile(r"SUCCESS")),
    ("metodo", re.compile(r"GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|TRACE|CONNECT")),
    ("numero", re.compile(r"\d+")),
    ("tipo", re.compile(r"(?:text|application|image|audio|video|font|multipart)/[\w.+-]+")),
    ("ip", re.compile(r"(?:\d{1,3}\.){3}\d{1,3}|[\da-f]*:[\da-f:]+")),
    ("tempo", re.compile(r"(?:[\d.]+(?:h|ms|µs|m|s))+")),
    ("destino", re.compile(r"(?:https?:/)?/\S*")),
)
SERVIDOR = re.compile(r"[\w.-]+/[\d.]+\b.*|nginx|Apache|cloudflare|Microsoft-IIS\S*|LiteSpeed|gws", re.I)
NOMES = {"destino": "vai para", "ip": "IP", "tempo": "tempo", "servidor": "servidor"}
MAXIMO = 10


def _tecnologias(texto):
    """Lista de tecnologias, se o texto for uma: "PHP:8.1,Nginx". Senão, []."""
    partes = texto.split(",")
    conhecidas = sum(p.partition(":")[0].lower() in RES["tecnologias"] for p in partes)
    com_versao = sum(bool(re.fullmatch(r"[A-Z][\w .+-]*:v?\d[\w.]*", p)) for p in partes)
    return partes if conhecidas or com_versao else []


def _do_texto(linha, usadas):
    """Dados de um site a partir de uma linha comum, ou None."""
    m = LINHA.match(linha)
    if not m:
        return None
    site = {"url": m.group(1), "tecnologias": []}
    campos = m.group(2).split("] [") if m.group(2) is not None else []
    for i, campo in enumerate(campos):
        forma = next((nome for nome, forma in FORMAS if forma.fullmatch(campo)), None)
        if forma == "codigo" and i:
            forma = "numero"  # o código é sempre o primeiro: depois dele, três números são o tamanho
        if forma:
            site.setdefault(forma, campo)
        elif not campo:
            continue
        elif i == len(campos) - 1 and (not usadas or "-td" in usadas) and _tecnologias(campo):
            site["tecnologias"] = _tecnologias(campo)  # vem sempre no fim
        elif "servidor" not in site and (SERVIDOR.fullmatch(campo) or "titulo" in site):
            site["servidor"] = campo
        else:
            site.setdefault("titulo", campo)
    return site


def _do_json(linha):
    """Dados de um site a partir de uma linha de -json, ou None."""
    try:
        d = json.loads(linha)
    except ValueError:
        return None
    if not isinstance(d, dict) or not isinstance(d.get("url"), str):
        return None
    site = {"url": d["url"], "tecnologias": [str(t) for t in d.get("tech") or []]}
    for nosso, deles in {
        "codigo": "status_code",
        "titulo": "title",
        "servidor": "webserver",
        "ip": "host_ip",
    }.items():
        if d.get(deles):
            site[nosso] = str(d[deles])
    if d.get("failed"):
        site["falhou"] = "FAILED"
    return site


def _frase(site):
    """Uma linha com o principal de um site."""
    codigo = site.get("codigo", "").replace(",", " → ")
    partes = [" ".join(x for x in (codigo, site.get("titulo")) if x)]
    partes += [f"{nome}: {site[campo]}" for campo, nome in NOMES.items() if campo in site]
    detalhes = ", ".join(p for p in partes if p)
    return site["url"] + (f"\n   {detalhes}" if detalhes else "")


def _lista(linhas):
    return "\n".join(linhas[:MAXIMO]) + (f"\n… e mais {len(linhas) - MAXIMO}" if len(linhas) > MAXIMO else "")


def _bloco_tecnologias(sites):
    """Bloco com cada tecnologia achada e o que ela é, ou []."""
    vistas = dict.fromkeys(t for s in sites for t in s["tecnologias"])
    if not vistas:
        return []
    textos = []
    for t in vistas:
        nome, _, versao = t.partition(":")
        explicacao = RES["tecnologias"].get(nome.lower())
        textos.append(f"{nome} {versao}".strip() + (f": {explicacao}" if explicacao else ""))
    principais = [f"{n} {v}" for n, _, v in (t.partition(":") for t in vistas) if v][:3]
    return [
        bloco(
            "mensagem",
            "Tecnologias encontradas",
            _lista(textos) + "\nAtenção: o site pode esconder ou falsificar a versão.",
            resumo=f"Usa {', '.join(principais)}." if principais and len(sites) == 1 else "",
        )
    ]


def httpx(linhas, usadas=None):
    """Resultado do httpx. Devolve (blocos, linhas desconhecidas)."""
    sites, desconhecidas = {}, []
    for linha in linhas:
        site = _do_json(linha) if linha.startswith("{") else _do_texto(linha, usadas or {})
        if site:
            sites.setdefault(site["url"], site)
        elif not RUIDO.search(linha):
            desconhecidas.append(linha)
    falharam = [s for s in sites.values() if "falhou" in s]
    vivos = [s for s in sites.values() if "falhou" not in s]
    if avisos := mensagens_prontas("httpx", "\n".join(linhas)):
        return avisos, []
    if not sites:
        return [
            bloco(
                "mensagem",
                "Nenhum site respondeu",
                "Quando nada responde, o httpx termina sem avisar. Confira o endereço e a porta."
                "\nPróximo passo: rode de novo com -probe, que mostra também quem falhou.",
                resumo="Nenhum site respondeu.",
            )
        ], desconhecidas
    blocos = []
    if vivos:
        n = len(vivos)
        codigos = dict.fromkeys(c for s in vivos for c in s.get("codigo", "").split(",") if c)
        explicados = [f"\n{c}: {RES['http'][c]}" for c in codigos if c in RES["http"]]
        blocos.append(
            bloco(
                "mensagem",
                "1 site respondeu" if n == 1 else f"{n} sites responderam",
                _lista([_frase(s) for s in vivos]) + "".join(explicados),
                resumo="1 site respondeu." if n == 1 else f"{n} sites responderam.",
            )
        )
    blocos += _bloco_tecnologias(vivos)
    if falharam:
        blocos.append(
            bloco(
                "mensagem",
                "Não respondeu" if len(falharam) == 1 else f"{len(falharam)} não responderam",
                _lista([s["url"] for s in falharam])
                + "\nO endereço pode não existir, a porta pode estar fechada ou um firewall bloqueou.",
                resumo="" if vivos else "Nenhum site respondeu.",
            )
        )
    return blocos, desconhecidas
