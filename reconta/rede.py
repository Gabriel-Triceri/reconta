"""Consultas às APIs públicas. É o único módulo, além de ia.py, que usa a internet."""

import json
import urllib.request

from comum import carregar

VERSAO = carregar("versao.json")["versao"]
MAX_RESPOSTA = 50_000_000  # bytes: o crt.sh manda listas longas
AGENTE = f"reconta/{VERSAO}"


def baixar(url, espera=45):
    """Baixa um JSON. Lança OSError se a rede falhar ou ValueError se a resposta não for JSON."""
    pedido = urllib.request.Request(url, headers={"User-Agent": AGENTE, "Accept": "application/json, */*"})
    with urllib.request.urlopen(pedido, timeout=espera) as resposta:
        corpo = resposta.read(MAX_RESPOSTA + 1)
    if len(corpo) > MAX_RESPOSTA:
        raise ValueError("resposta grande demais")
    return json.loads(corpo)
