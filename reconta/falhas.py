"""Consulta falhas conhecidas no NVD e a chance de exploração no EPSS.

Só o nome e a versão da tecnologia saem do computador. Nada é gravado em disco:
as respostas ficam na memória enquanto o Reconta está aberto.
"""

import re
import urllib.error
import urllib.parse

from comum import BASE
from rede import baixar

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS = "https://api.first.org/data/v1/epss"
AVISO_NVD = "This product uses the NVD API but is not endorsed or certified by the NVD."
_memoria = {}


class FalhaConsulta(Exception):
    """Mensagem pronta para mostrar ao usuário."""


def montar_cpe(produto, versao):
    """Identificador que o NVD usa para um produto e uma versão."""
    m = re.fullmatch(r"([\d.]+)([a-z]\w*)?", versao)
    return f"cpe:2.3:a:{produto}:{m.group(1)}:{m.group(2) or '*'}:*:*:*:*:*:*"


def _numeros(v):
    return [int(n) for n in re.findall(r"\d+", v)]


def _correcao(cve, produto, versao):
    """Menor versão corrigida, segundo as faixas do NVD que incluem esta versão."""
    if produto == "openbsd:openssh":  # o NVD separa o "p2" de 10.6p2, então a faixa engana: uso a descrição
        texto = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
        m = re.search(r"OpenSSH before (\d[\d.]*\d(?:p\d+)?)", texto)
        return m.group(1) + " ou mais nova" if m else None
    atual, achadas = _numeros(versao), []
    for conf in cve.get("configurations", []):
        for no in conf.get("nodes", []):
            for m in no.get("cpeMatch", []):
                fim = m.get("versionEndExcluding")
                if not (m.get("vulnerable") and fim and f":{produto}:" in m["criteria"]):
                    continue
                ini = m.get("versionStartIncluding") or m.get("versionStartExcluding") or "0"
                if _numeros(ini) <= atual and _numeros(fim) > atual:
                    achadas.append(fim)
    return min(achadas, key=_numeros) + " ou mais nova" if achadas else None


def correcao_de_todas(lista):
    """A menor versão que corrige todas estas falhas, ou None. A de uma só deixaria as outras abertas."""

    def maior(texto):
        return max(map(_numeros, re.findall(r"\d+(?:\.\d+)+(?:p\d+)?", texto)), default=[])

    return max((f["correcao"] for f in lista if f["correcao"]), key=maior, default=None)


def valem_para(lista, linhas):
    """As falhas que podem existir na máquina. A de um sistema só precisa de uma linha que o cite."""
    texto = "\n".join(linhas)
    return [f for f in lista if not f.get("so_em") or re.search(f["so_em"], texto, re.I)]


def _nota(cve):
    for v in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        for m in cve.get("metrics", {}).get(v, []):
            if "baseScore" in m.get("cvssData", {}):
                return m["cvssData"]["baseScore"]
    return None


def gravidade(nota):
    """Nome em português para a nota CVSS."""
    if nota is None:
        return "sem nota"
    return "crítica" if nota >= 9 else "alta" if nota >= 7 else "média" if nota >= 4 else "baixa"


def consultar(produtos, versao):
    """Lista de falhas, das mais urgentes para as menos. Lança FalhaConsulta.

    Alguns programas têm dois nomes no NVD, separados por "|". Neste caso, junta as duas listas.
    """
    return _juntar([_consultar_um(produto, versao) for produto in produtos.split("|")])


def ja_consultadas(produtos, versao):
    """A mesma lista de consultar, sem usar a internet, ou None se ainda não foi consultada."""
    listas = [_memoria.get((produto, versao)) for produto in produtos.split("|")]
    return None if None in listas else _juntar(listas)


def _juntar(listas):
    juntas = {f["id"]: f for lista in listas for f in lista}
    return sorted(juntas.values(), key=lambda f: (f["ataques"], f["epss"] or 0, f["nota"] or 0), reverse=True)


def _consultar_um(produto, versao):
    chave = (produto, versao)
    if chave in _memoria:
        return _memoria[chave]
    url = (
        f"{NVD}?cpeName={urllib.parse.quote(montar_cpe(produto, versao), safe=':*')}&isVulnerable&noRejected"
    )
    try:
        dados = baixar(url)
    except urllib.error.HTTPError as e:
        if e.code in (403, 429):
            raise FalhaConsulta(
                "Muitas consultas seguidas. O NVD aceita 5 a cada 30 segundos. Espere um pouco e tente de"
                " novo."
            ) from None
        if e.code == 404:
            raise FalhaConsulta(
                "O NVD não reconheceu esta versão. Isso não significa que ela é segura."
            ) from None
        raise FalhaConsulta(f"O NVD está com problemas agora (erro {e.code}). Tente mais tarde.") from None
    except (OSError, ValueError):
        raise FalhaConsulta(
            "Não consegui falar com o NVD. Confira se a VM tem internet. As explicações continuam"
            " funcionando."
        ) from None
    lista = []
    for item in dados.get("vulnerabilities", []):
        c = item["cve"]
        minha = BASE["falhas"].get(c["id"], {})
        descr = next((d["value"] for d in c["descriptions"] if d["lang"] == "en"), "")
        nota = _nota(c)
        lista.append(
            {
                "id": c["id"],
                "nota": nota,
                "gravidade": gravidade(nota),
                "ataques": bool(c.get("cisaExploitAdd")),
                "exploit": any("Exploit" in r.get("tags", []) for r in c.get("references", [])),
                "resumo": minha.get("resumo"),
                "condicao": minha.get("condicao"),
                "so_em": minha.get("so_em"),  # só existe em sistemas que combinam com isto
                "original": descr,
                "correcao": minha.get("correcao") or _correcao(c, produto, versao),
                "epss": None,
                "contestada": any("disputed" in t.get("tags", []) for t in c.get("cveTags", [])),
            }
        )
    chances = {}
    try:  # o EPSS é um extra: se falhar, seguimos sem ele
        for i in range(0, len(lista), 80):
            ids = ",".join(f["id"] for f in lista[i : i + 80])
            chances |= {d["cve"]: float(d["epss"]) for d in baixar(f"{EPSS}?cve={ids}&limit=100")["data"]}
    except (OSError, ValueError, KeyError):
        pass
    for f in lista:
        f["epss"] = chances.get(f["id"])
    _memoria[chave] = lista
    return lista
