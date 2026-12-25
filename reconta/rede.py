"""Consultas às APIs públicas. É o único módulo, além de ia.py, que usa a internet."""

import json
import urllib.request

from comum import carregar

VERSAO = carregar("versao.json")["versao"]
AGENTE = f"reconta/{VERSAO}"


def baixar(url, espera=45):
    """Baixa um JSON. Lança OSError se a rede falhar ou ValueError se a resposta não for JSON."""
    pedido = urllib.request.Request(url, headers={"User-Agent": AGENTE, "Accept": "application/json, */*"})
    with urllib.request.urlopen(pedido, timeout=espera) as resposta:
        return json.load(resposta)
