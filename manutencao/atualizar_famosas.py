#!/usr/bin/env python3
"""Confere a lista de falhas famosas com o NVD e a CISA e grava as mudanças em dados/famosas.json.

Quem roda é o GitHub, uma vez por semana (.github/workflows/famosas.yml). Ele não publica nada: abre um
pedido para uma pessoa ler e aprovar. Para rodar à mão:

    python3 manutencao/atualizar_famosas.py resumo.md

Entram as falhas de um programa que o Reconta reconhece, que a CISA confirma que já foram usadas em
ataques, que funcionam pela rede e que têm nota alta. O texto escrito por uma pessoa nunca é trocado.
"""

import datetime
import json
import sys
import time
import urllib.parse
from pathlib import Path

PASTA = Path(__file__).resolve().parent.parent / "reconta"
sys.path.insert(0, str(PASTA))

import famosas  # noqa: E402
from comum import carregar  # noqa: E402
from rede import baixar  # noqa: E402

ARQUIVO = PASTA / "dados" / "famosas.json"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
ESPERA = 7  # segundos entre consultas: sem chave, o NVD aceita 5 a cada 30
NOTA_MINIMA = 9.0  # as outras aparecem quando a pessoa consulta o NVD
INICIO = "Esta versão tem uma falha já usada em ataques."
SEM_TEXTO = "Ela pode depender da configuração ou do sistema."


def _texto(cve):
    """O que já escrevemos sobre a falha, em português, ou uma frase que vale para qualquer uma."""
    minha = carregar("conhecimento.json")["falhas"].get(cve, {})
    partes = [minha[c] for c in ("resumo", "condicao") if minha.get(c)] or [SEM_TEXTO]
    return " ".join([INICIO, *partes])[: famosas.MAX_TEXTO]


def _nota_e_rede(cve):
    """(nota CVSS, funciona pela rede?) da avaliação mais nova que houver."""
    for chave in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
        for m in cve.get("metrics", {}).get(chave, []):
            dados = m.get("cvssData", {})
            if "baseScore" in dados:
                return dados["baseScore"], dados.get("attackVector") == "NETWORK"
    for m in cve.get("metrics", {}).get("cvssMetricV2", []):
        return m["cvssData"]["baseScore"], m["cvssData"].get("accessVector") == "NETWORK"
    return 0.0, False


def _versoes(cve, cpe):
    """(faixas, versões exatas) que o NVD diz que são vulneráveis. Só entra o que dá para ler com certeza."""
    faixas, exatas = [], []
    combinacoes = [
        c
        for conf in cve.get("configurations", [])
        for no in conf.get("nodes", [])
        for c in no.get("cpeMatch", [])
        if c.get("vulnerable") and c["criteria"].startswith(f"cpe:2.3:a:{cpe}:")
    ]
    for c in combinacoes:
        versao, extra = c["criteria"].split(":")[5:7]
        if versao not in ("*", "-"):
            exata = versao + (extra if extra.startswith("rc") else "")
            if famosas.EXATA.fullmatch(exata) and extra in ("*", "-", exata[len(versao) :]):
                exatas.append(exata)
            continue
        fim = {"antes": c.get("versionEndExcluding"), "ate": c.get("versionEndIncluding")}
        fim = {k: x for k, x in fim.items() if x}
        if len(fim) != 1 or "versionStartExcluding" in c:
            continue
        (ultima,) = fim.values()
        # sem o começo, o NVD inclui até versões antigas que nem tinham o recurso: fico só na mesma linha
        faixa = {"de": c.get("versionStartIncluding") or ".".join(ultima.split(".")[:2]), **fim}
        if all(map(famosas.VERSAO.fullmatch, faixa.values())):
            faixas.append(faixa)
    faixas.sort(key=lambda f: famosas._numeros(f["de"]))
    return faixas, sorted(set(exatas))


def do_nvd(nome, cpes):
    """As falhas de um programa já usadas em ataques, no formato da lista."""
    lista = {}
    for cpe in cpes.split("|"):
        filtro = urllib.parse.quote(f"cpe:2.3:a:{cpe}", safe=":")
        for item in baixar(f"{NVD}?hasKev&noRejected&virtualMatchString={filtro}")["vulnerabilities"]:
            cve = item["cve"]
            nota, pela_rede = _nota_e_rede(cve)
            faixas, exatas = _versoes(cve, cpe)
            if pela_rede and nota >= NOTA_MINIMA and (faixas or exatas):
                lista[cve["id"]] = {
                    "nome": nome,
                    "cve": cve["id"],
                    "nota": nota,
                    "texto": _texto(cve["id"]),
                    "faixas": faixas,
                    "exatas": exatas,
                }
        time.sleep(ESPERA)
    return lista


def juntar(atual, novas, ignoradas=()):
    """(lista nova, [mudanças em português]). Nada sai da lista sozinho, e o texto de uma pessoa fica."""
    falhas, mudancas = [dict(f) for f in atual], []
    conhecidas = {(f["nome"], f["cve"]): f for f in falhas}
    for nova in sorted(novas, key=lambda f: -f["nota"]):
        antiga = conhecidas.get((nova["nome"], nova["cve"]))
        if nova["cve"] in ignoradas:
            continue
        if not antiga:
            lugar = next((i for i, f in enumerate(falhas) if f["nota"] < nova["nota"]), len(falhas))
            falhas.insert(lugar, nova)
            mudancas.append(
                f"**Nova:** {nova['nome']}, {nova['cve']}, nota {nova['nota']}. {_em_texto(nova)}"
            )
            continue
        exatas = sorted({*antiga["exatas"], *nova["exatas"]})  # uma pessoa pode ter posto outras
        if (antiga["faixas"], sorted(antiga["exatas"])) != (nova["faixas"], exatas):
            antes = _em_texto(antiga)
            antiga.update(nota=nova["nota"], faixas=nova["faixas"], exatas=exatas)
            mudancas.append(f"**Mudou:** {_nome(antiga)}. Antes: {antes} Agora: {_em_texto(antiga)}")
    return falhas, mudancas


def _nome(falha):
    return f"{falha['nome']}, {falha['cve']}"


def _em_texto(falha):
    fins = [f"até {f['ate']}" if "ate" in f else f"até antes da {f['antes']}" for f in falha["faixas"]]
    partes = [f"{f['de']} {fim}" for f, fim in zip(falha["faixas"], fins, strict=True)] + falha["exatas"]
    mais = f" e mais {len(partes) - 8}" if len(partes) > 8 else ""
    return f"Versões: {', '.join(partes[:8])}{mais}."


def gravar(dados):
    """Uma falha por linha, para a mudança ficar fácil de ler."""
    linhas = ",\n".join("    " + json.dumps(f, ensure_ascii=False) for f in dados["falhas"])
    ignoradas = json.dumps(dados.get("ignoradas", []))
    cabeca = f'  "data": "{dados["data"]}",\n  "ignoradas": {ignoradas},\n'
    ARQUIVO.write_text(f'{{\n{cabeca}  "falhas": [\n{linhas}\n  ]\n}}\n', "utf-8")


def principal(resumo):
    """Consulta tudo antes de gravar: se uma consulta falhar, nada muda."""
    dados = json.loads(ARQUIVO.read_text("utf-8"))
    novas = []
    for p in carregar("conhecimento.json")["produtos"]:
        novas += do_nvd(p["nome"], p["cpe"]).values()
    dados["falhas"], mudancas = juntar(dados["falhas"], novas, dados.get("ignoradas", []))
    if not mudancas:
        print("Nada mudou.")
        return
    dados["data"] = datetime.date.today().isoformat()
    famosas.validar(dados)  # o mesmo teste que o programa faz antes de usar
    gravar(dados)
    texto = [
        "O robô semanal conferiu o NVD e a CISA. Leia e, se concordar, clique em **Merge**.",
        "",
        *(f"- {m}" for m in mudancas),
        "",
        "Cada pessoa recebe a lista nova em até um dia. Se o texto de uma falha nova for genérico, dá para"
        " melhorar em `reconta/dados/famosas.json`. Para nunca mais ver uma delas,"
        " ponha o código em `ignoradas`.",
    ]
    Path(resumo).write_text("\n".join(texto) + "\n", "utf-8")
    print("\n".join(mudancas))


if __name__ == "__main__":
    principal(sys.argv[1] if len(sys.argv) > 1 else "resumo.md")
