"""Peças usadas por vários módulos: leitura dos dados, blocos de resposta e rede da VM."""

import ipaddress
import json
import re
import subprocess
from pathlib import Path

DADOS = Path(__file__).parent / "dados"


def carregar(nome):
    """Lê um arquivo JSON da pasta dados."""
    return json.loads((DADOS / nome).read_text("utf-8"))


BASE = carregar("conhecimento.json")
_todas = carregar("ferramentas.json")
RES = _todas.pop("_resultados")
FERRAMENTAS = _todas
ORDEM = {None: 0, "passivo": 1, "leve": 2, "ativo": 3}
SEM_CORES = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
HOST = r"(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]*[A-Za-z0-9]"
SEGURO = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:/-]*")


def bloco(tipo, titulo, texto="", **extra):
    """Um pedaço da resposta. tipo define como ele aparece no balão."""
    return {"tipo": tipo, "titulo": titulo, "texto": texto, **extra}


def maior(a, b):
    """O nível de contato mais alto entre dois."""
    return a if ORDEM[a] >= ORDEM[b] else b


def nome_oficial(palavra):
    """Nome da ferramenta com as maiúsculas certas, ou None."""
    return next((n for n in FERRAMENTAS if n.lower() == palavra.lower()), None)


def redes_da_maquina():
    """Redes IPv4 desta VM, como [IPv4Interface]. Lista vazia se não der para saber."""
    try:
        saida = subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True, timeout=3).stdout
        return [
            ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")
            for i in json.loads(saida)
            for a in i.get("addr_info", [])
            if not a["local"].startswith("127.")
        ]
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return []
