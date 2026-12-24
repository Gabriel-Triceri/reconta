"""Monta um resumo em texto simples, pronto para colar no relatório da aula.

Só usa o que já está na tela ou na memória: não consulta a internet e não salva nada.
"""

import datetime

import comparar
import falhas

MAX_FALHAS = 5


def _secao(titulo, linhas):
    return [titulo, *(f"- {linha}" for linha in linhas), ""] if linhas else []


def _portas(texto, alvo):
    """Uma linha por porta, com a máquina na frente se houver mais de uma."""
    maquinas = comparar.ler(texto, alvo or "alvo não informado")
    linhas = []
    for ip, portas in maquinas.items():
        for porta, (estado, programa) in portas.items():
            nome = comparar.ESTADOS.get(estado, estado)
            maquina = f"{ip}, " if len(maquinas) > 1 else ""
            linhas.append(f"{maquina}{porta}: {nome}" + (f", {programa}" if programa else ""))
    return list(maquinas), linhas


def _falhas(versoes):
    """Falhas de cada programa, se a pessoa já fez a consulta."""
    linhas = []
    for v in versoes:
        nome, achadas = f"{v['nome']} {v['versao']}", falhas.ja_consultadas(v["cpe"], v["versao"])
        if achadas is None:
            linhas.append(f"{nome}: ainda não consultei as falhas conhecidas.")
            continue
        reais = sum(f["ataques"] for f in achadas)
        linhas.append(f"{nome}: {len(achadas)} falhas possíveis no NVD, {reais} usadas em ataques reais.")
        for f in achadas[:MAX_FALHAS]:
            correcao = f" Correção: {f['correcao']}." if f["correcao"] else ""
            explicacao = f" {f['resumo']}" if f["resumo"] else ""
            linhas.append(f"{f['id']} ({f['gravidade']}).{explicacao}{correcao}")
    return linhas


def montar(texto, r, extras=()):
    """Texto do resumo. r é a resposta de motor.explicar; extras são outras frases mostradas no balão."""
    maquinas, portas = _portas(texto, r["alvo"])
    alvos = maquinas if maquinas and maquinas != ["alvo não informado"] else [r["alvo"] or "não informado"]

    def textos(*tipos):
        return [f"{b['titulo']}. {b['texto']}".replace("\n", " ") for b in r["blocos"] if b["tipo"] in tipos]

    linhas = [
        "RESUMO DO RECONHECIMENTO",
        f"Data: {datetime.date.today():%d/%m/%Y}",
        f"Alvo: {', '.join(alvos)}",
        f"Ferramenta: {r['ferramenta']}",
        f"Resultado: {r['resumo'] or 'veja abaixo'}",
        "",
        *_secao("PORTAS", portas),
        *_secao("RESPOSTAS", [] if portas else textos("mensagem")),
        *_secao("MERECE ATENÇÃO", textos("alerta")),
        *_secao("PROGRAMAS E FALHAS CONHECIDAS", _falhas(r["versoes"])),
        *_secao("OUTRAS INFORMAÇÕES", list(extras)),
        *_secao("COMO SE DEFENDER", r["defesa"]["texto"].split("\n") if r["defesa"] else []),
        "A versão sozinha não prova uma falha. Confira antes de entregar.",
        "Feito com o Reconta, a partir de um resultado seu.",
    ]
    return "\n".join(linhas)
