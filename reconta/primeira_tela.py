"""O que a primeira tela diz de um resultado de portas: o que há em cada uma, por onde começar e o perigo.

Não usa a internet. O aviso de falha vem de uma lista curta, em dados/famosas.json, com falhas que a CISA
confirma que já foram usadas em ataques, e a do vsftpd 2.3.4, comum em laboratórios. As outras aparecem
quando a pessoa consulta o NVD.
"""

import ipaddress
import re
from dataclasses import dataclass

import por_servico
from comum import carregar
from investigacao import SEM_ALVO, endereco_do_titulo
from nmap import achar_versoes
from sugestoes import proximos

FAMOSAS = carregar("famosas.json")
EXEMPLO = "\n".join(carregar("exemplo.json")["texto"])
REDE_DO_EXEMPLO = [ipaddress.ip_interface("192.168.56.10/24")]
MAX_PORTAS = 5  # explicadas na primeira tela
MAX_MAQUINAS = 3
SITES = ("Site", "Site ou proxy")
HTTP_ESPECIAL = {  # respondem em HTTP, mas não são um site para abrir no navegador
    "593/tcp": ("Apoio a programas do Windows (RPC)", "Não é um site."),
    "6443/tcp": ("Pode ser o controle do Kubernetes", "Só quem cuida dele deveria alcançar esta porta."),
    "10250/tcp": ("Pode ser um nó do Kubernetes", "Só quem cuida dele deveria alcançar esta porta."),
    "9200/tcp": ("Pode ser um banco de busca (Elasticsearch)", "Veja se ele mostra dados sem pedir senha."),
}


@dataclass
class Linha:
    """Uma porta ou uma máquina, em uma frase."""

    nome: str  # "80" ou "192.168.56.101"
    titulo: str  # "Há um site aqui"
    texto: str = ""


@dataclass
class Falha:
    """Uma versão com falha famosa."""

    programa: str  # "Apache 2.4.49"
    texto: str
    distro: bool  # a distribuição pode já ter corrigido


def _abertas(portas):
    return {p: b for p, b in portas.items() if b["estado"] == "open"}


def _com_nome(r):
    """{endereço: {porta: bloco}} das máquinas com endereço ou, se só houver uma, dela mesmo sem endereço."""
    maquinas = por_servico.portas_por_maquina(r)
    if len(maquinas) > 1:
        maquinas.pop(SEM_ALVO, None)
    return maquinas


def titulo(r):
    """ "Esta máquina tem 3 portas abertas", ou "" se não houver o que contar."""
    maquinas = [m for m, portas in _com_nome(r).items() if _abertas(portas)]
    if len(maquinas) > 1:
        return f"{len(maquinas)} máquinas com portas abertas"
    if not maquinas:
        return ""
    n = len(_abertas(_com_nome(r)[maquinas[0]]))
    return f"Esta máquina tem {n} porta{'s abertas' if n > 1 else ' aberta'}"


def _primeira_frase(texto):
    return re.split(r"(?<=\.) ", texto)[0]


def explicar_porta(porta, b):
    """A Linha de uma porta aberta."""
    nome, familia = por_servico._familia(b)
    servico, programa = por_servico._novo(nome, familia, b), por_servico.programa(b)
    if por_servico.programa_conhecido(programa) is None and len(programa) > 60:
        programa = programa[:59] + "…"
    texto = _primeira_frase(servico.para_que)
    if nome in SITES and porta in HTTP_ESPECIAL:
        frase, texto = HTTP_ESPECIAL[porta]
    elif nome in SITES:
        frase, texto = "Há um site aqui", "" if programa else texto
        if nome != "Site":
            frase = "Pode ser um site ou um proxy"
    elif servico.texto:
        frase = f"{servico.texto.rstrip('.')} ({nome})"
    else:
        frase = nome
    if programa:
        texto = f"{texto} Usa {programa}.".strip()
    if programa.startswith("Samba smbd 4.6.2"):  # texto fixo da base do nmap, e não a versão do servidor
        texto = f"{_primeira_frase(servico.para_que)} O nmap escreve 4.6.2 quando não sabe a versão do Samba."
    if por_servico.e_palpite(b):
        texto = f"{texto} É um palpite pelo número da porta.".strip()
    return Linha(por_servico.numero(porta), frase, texto)


def portas(r):
    """([Linha] das portas abertas da única máquina, quantas ficaram de fora). Vazio se houver várias."""
    maquinas = _com_nome(r)
    if len(maquinas) != 1:
        return [], 0
    abertas = list(_abertas(next(iter(maquinas.values()))).items())
    return [explicar_porta(p, b) for p, b in abertas[:MAX_PORTAS]], max(0, len(abertas) - MAX_PORTAS)


def sem_resposta(r):
    """Uma frase sobre as portas filtradas da única máquina, ou ""."""
    maquinas = _com_nome(r)
    if len(maquinas) != 1:
        return ""
    unica = next(iter(maquinas.values()))
    numeros = [por_servico.numero(p) for p, b in unica.items() if b["estado"] == "filtered"]
    if not numeros:
        return ""
    quais = ", ".join(numeros[:MAX_PORTAS]) + ("…" if len(numeros) > MAX_PORTAS else "")
    frase = f"A porta {quais} não respondeu" if len(numeros) == 1 else f"As portas {quais} não responderam"
    return f"{frase}. Pode haver um firewall no caminho."


def _antiga(versao, regra):
    """A versão está na faixa da regra? As letras do fim não contam."""
    m = re.match(r"\d+(?:\.\d+)*", versao)
    if "exata" in regra:
        return bool(re.fullmatch(regra["exata"], versao))
    if not m:
        return False
    numeros = [tuple(map(int, x.split("."))) for x in (regra["de"], m[0], regra["ate"])]
    # 2.4 pode ser 2.4.1 ou 2.4.62: sem a versão inteira, não dá para dizer
    return len(numeros[1]) >= len(numeros[2]) and numeros[0] <= numeros[1] <= numeros[2]


def falhas_famosas(versoes):
    """[Falha] das versões que estão na lista, sem repetir o programa. A lista começa pelas mais graves."""
    achadas = {}
    for regra in FAMOSAS:
        for v in versoes:
            if regra["nome"] == v["nome"] and _antiga(v["versao"], regra):
                programa = f"{v['nome']} {v['versao']}"
                achadas.setdefault(programa, Falha(programa, regra["texto"], v["distro"]))
    return list(achadas.values())


def versoes_dos_servicos(r):
    """As versões que o próprio serviço informou. O título de uma página pode citar qualquer programa."""
    if not r["portas"]:
        return r["versoes"]
    return [
        v
        for portas in por_servico.portas_por_maquina(r).values()
        for b in portas.values()
        for v in _versoes(b)
    ]


def _importancia(endereco, portas):
    """Para ordenar as máquinas: falha famosa, serviços que pedem cuidado e número de portas."""
    abertas = _abertas(portas)
    versoes = [v for b in abertas.values() for v in _versoes(b)]
    familias = [por_servico._familia(b)[1] for b in abertas.values()]
    critico, cuidado = (sum(bool(f.get(c)) for f in familias) for c in ("critico", "cuidado"))
    return critico + len(falhas_famosas(versoes)), cuidado, len(abertas)


def _versoes(b):
    return achar_versoes(b.get("servico") or "")


def maquinas(r, fora=()):
    """[Linha] das máquinas com portas abertas, a que mais importa primeiro.

    fora são os endereços deste computador, que vão para o fim.
    """
    todas = _com_nome(r)
    if len(todas) < 2:
        return []
    abertas = {m: p for m, p in todas.items() if _abertas(p)}
    ordem = sorted(abertas, key=lambda m: _importancia(m, abertas[m]), reverse=True)
    ordem.sort(key=lambda m: m in fora)
    tipos = {no.endereco: no.tipo for no in r["mapa"].nos} if r.get("mapa") else {}
    return [_da_maquina(m, _abertas(abertas[m]), tipos.get(m, "")) for m in ordem]


def comecar_pela_primeira(r):
    """Põe na frente as sugestões de comando da máquina indicada em "Comece por esta"."""
    lista = maquinas(r)
    if not lista or not r["proximos"] or any("proxychains" in c for _, c, _ in r["proximos"]):
        return
    dela = []
    for ferramenta, _, linhas in r["secoes"]:
        meu = False
        for linha in linhas if ferramenta == "nmap" else ():
            if linha.startswith("Nmap scan report for "):
                meu = endereco_do_titulo(linha.removeprefix("Nmap scan report for ")) == lista[0].nome
            if meu:
                dela.append(linha)
    if dela:
        novas = proximos("nmap", dela)
        r["proximos"] = [*novas, *(p for p in r["proximos"] if p not in novas)][:3]


def _da_maquina(endereco, abertas, tipo):
    nomes = []
    for b in abertas.values():
        nome, familia = por_servico._familia(b)
        texto = "site" if nome in SITES else familia.get("texto", "") or nome
        nomes.append(texto if texto.isupper() else texto[:1].lower() + texto[1:])
    nomes = list(dict.fromkeys(nomes))
    lista = ", ".join(nomes[:4]) + (f" e mais {len(nomes) - 4}" if len(nomes) > 4 else "")
    n = len(abertas)
    versoes = [v for b in abertas.values() for v in _versoes(b)]
    texto = lista[:1].upper() + lista[1:] + "."
    if famosas := falhas_famosas(versoes):
        texto += f" {famosas[0].programa} pode ter falha grave."
    return Linha(endereco, tipo or f"{n} porta{'s abertas' if n > 1 else ' aberta'}", texto)
