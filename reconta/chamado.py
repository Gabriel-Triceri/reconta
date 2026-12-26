"""Monta o texto de um achado para mandar a quem vai corrigir. Não usa o GTK.

Os textos do achado podem trazer o que o alvo escolheu: tudo passa por limpo(), e a prova fica recuada.
"""

import textwrap

from relatorio_arquivo import SEVERIDADES, limpo

LARGURA = 80  # letras por linha, fora o comando e a prova
MAX_PROVA = 10
FIM = "Achado de reconhecimento. Nenhuma falha foi explorada."


def onde_fica(a):
    """ "192.168.56.101, porta 80"."""
    portas = [p.partition("/")[0] for p in a.porta.split(", ") if p]
    return f"{a.maquina}, porta{'s' if len(portas) > 1 else ''} {', '.join(portas)}" if portas else a.maquina


def _uma_linha(texto):
    return " ".join(limpo(texto).split())


def _campo(nome, texto):
    """As linhas de um campo, quebradas na largura, ou nenhuma se ele estiver vazio."""
    linhas = []
    for parte in filter(None, map(str.strip, limpo(texto).splitlines())):
        linhas += textwrap.wrap(
            parte if linhas else f"{nome}: {parte}",
            LARGURA,
            initial_indent="  " if linhas else "",
            subsequent_indent="  ",
            break_long_words=False,
            break_on_hyphens=False,
        )
    return linhas


def montar(achado):
    """O texto simples do chamado, sem os campos vazios."""
    linhas = [
        _uma_linha(achado.titulo),
        f"Onde: {_uma_linha(onde_fica(achado))}",
        f"Gravidade: {SEVERIDADES[achado.nivel][0]}",
        f"Certeza: {achado.certeza.nome}",
        *_campo("O que é", achado.descricao),
        *_campo("Risco", achado.risco),
        *_campo("O que fazer", achado.recomendacao),
        *_campo("Como confirmar", achado.certeza.confirmar),
    ]
    if achado.certeza.comando:
        linhas.append(f"Comando: {achado.certeza.comando}")  # inteiro, para copiar e colar
    if prova := limpo("\n".join(achado.prova)).splitlines():
        linhas += ["Prova:", *(f"  {x}" for x in prova[:MAX_PROVA])]
    return "\n".join([*linhas, "", FIM])
