"""Lista curta de versões com falhas já usadas em ataques, para avisar na primeira tela sem consultar nada.

Uma cópia vem com o programa, em dados/famosas.json. Uma vez por dia, junto com o aviso de versão nova, o
Reconta baixa a lista do GitHub. Sem internet, vale a última que chegou.
"""

import datetime
import functools
import json
import re

import config
from comum import carregar
from rede import baixar

ENDERECO = "https://raw.githubusercontent.com/Gabriel-Triceri/reconta/main/reconta/dados/famosas.json"
GUARDADA = "famosas.json"  # na pasta das preferências
MAX_FALHAS, MAX_FAIXAS, MAX_TEXTO = 400, 80, 300
VERSAO = re.compile(r"\d{1,5}(?:\.\d{1,5}){0,3}", re.A)
EXATA = re.compile(r"\d[\w.-]{0,19}", re.A)
CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.A)
PROGRAMAS = {p["nome"] for p in carregar("conhecimento.json")["produtos"]}


def _numeros(versao):
    return tuple(int(n) for n in versao.split("."))


def _faixa(f):
    """A faixa em ordem conhecida: de uma versão até outra, com a última ("ate") ou sem ela ("antes")."""
    fim = "ate" if "ate" in f else "antes"
    if not all(isinstance(f[c], str) and VERSAO.fullmatch(f[c]) for c in ("de", fim)):
        raise ValueError
    return {"de": f["de"], fim: f[fim]}


def validar(dados):
    """A lista, só com o que o programa conhece. Lança ValueError se algo não tiver o formato certo.

    A lista pode vir da internet: nada dela vira expressão regular, comando ou texto com várias linhas.
    """
    try:
        data = datetime.date.fromisoformat(dados["data"]).isoformat()
        falhas = []
        for f in dados["falhas"][:MAX_FALHAS]:
            exatas, texto = f.get("exatas", []), f["texto"]
            if not (CVE.fullmatch(f["cve"]) and isinstance(texto, str) and texto.isprintable()):
                raise ValueError
            if not isinstance(exatas, list) or not all(EXATA.fullmatch(x) for x in exatas):
                raise ValueError
            falha = {"nome": f["nome"], "cve": f["cve"], "nota": float(f["nota"]), "texto": texto[:MAX_TEXTO]}
            falha["faixas"] = [_faixa(x) for x in f.get("faixas", [])[:MAX_FAIXAS]]
            falha["exatas"] = exatas[:MAX_FAIXAS]
            if falha["nome"] in PROGRAMAS:  # uma lista mais nova pode ter um programa que esta versão não lê
                falhas.append(falha)
    except (KeyError, TypeError, AttributeError) as e:
        raise ValueError("lista de falhas em formato desconhecido") from e
    return {"data": data, "falhas": falhas}


@functools.lru_cache(maxsize=1)  # a primeira tela pergunta uma vez para cada máquina
def lista():
    """A mais nova entre a que veio com o programa e a última que chegou."""
    minha = validar(carregar("famosas.json"))
    try:
        baixada = validar(json.loads((config.CFG.parent / GUARDADA).read_text("utf-8")))
    except (OSError, ValueError):
        return minha
    return max(minha, baixada, key=lambda x: x["data"])


def atualizar():
    """Baixa a lista do GitHub e guarda, se estiver certa. Lança OSError ou ValueError."""
    nova = validar(baixar(ENDERECO, 10))
    config.CFG.parent.mkdir(parents=True, exist_ok=True)
    (config.CFG.parent / GUARDADA).write_text(json.dumps(nova, ensure_ascii=False), "utf-8")
    lista.cache_clear()


def atinge(falha, versao):
    """A versão tem esta falha, segundo as faixas da lista? As letras do fim não contam."""
    if versao in falha["exatas"]:
        return True
    m = re.match(r"\d+(?:\.\d+)*", versao)
    if not m or any(int(n) > 10**6 for n in m[0].split(".")):
        return False
    minha = _numeros(m[0])
    for f in falha["faixas"]:
        de, fim = _numeros(f["de"]), _numeros(f.get("ate") or f["antes"])
        # 2.4 pode ser 2.4.1 ou 2.4.62: sem a versão inteira, não dá para dizer
        if len(minha) >= len(fim) and de <= minha and (minha < fim or ("ate" in f and minha == fim)):
            return True
    return False
