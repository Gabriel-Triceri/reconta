"""Explica o que não é da ferramenta em uma linha: |, &&, > e programas como grep.

Os textos ficam em dados/terminal.json.
"""

import re
import shlex
from pathlib import Path

from comum import bloco, carregar

TERMINAL = carregar("terminal.json")
OPERADORES = TERMINAL["operadores"]
REDIRECIONA = re.compile(r"&?>{1,2}&?|<")


def dividir(toks):
    """Divide os tokens da linha em comandos: [(operador antes, tokens, [redirecionamentos])]."""
    comandos, i = [("", [], [])], 0
    while i < len(toks):
        tok = toks[i]
        i += 1
        if tok in OPERADORES:
            comandos.append((tok, [], []))
        elif REDIRECIONA.fullmatch(tok):
            _, atual, desvios = comandos[-1]
            # em 2>arquivo, o 2 chega separado e não é um alvo
            canal = atual.pop() if atual and atual[-1] in ("1", "2") else ""
            alvo = toks[i] if i < len(toks) and toks[i] not in OPERADORES else ""
            i += bool(alvo)
            desvios.append((canal + tok, alvo))
        else:
            comandos[-1][1].append(tok)
    return comandos


def explicar_desvio(sinal, alvo):
    """Bloco para um redirecionamento, como > saida.txt."""
    sinal = sinal.removeprefix("1") if sinal != "1>&" else sinal
    texto = TERMINAL["especiais"].get(sinal + alvo)
    if not texto:
        texto = (
            TERMINAL["redirecionamentos"]
            .get(sinal, "Redireciona o resultado.")
            .format(alvo=alvo or "um arquivo")
        )
    return bloco("parte", f"{sinal}{alvo}" if "&" in sinal else f"{sinal} {alvo}".strip(), texto)


def explicar_operador(operador):
    """Bloco para o sinal que liga dois comandos."""
    return bloco("parte", operador, OPERADORES[operador])


def explicar_programa(operador, toks):
    """Blocos para um programa que não é de reconhecimento, como o grep."""
    titulo = f"{operador} {shlex.join(toks)}".strip()
    if not toks:
        return [explicar_operador(operador)]
    nome = Path(toks[1] if toks[0] == "sudo" and len(toks) > 1 else toks[0]).name
    programa = TERMINAL["programas"].get(nome)
    ligacao = f"{OPERADORES[operador]}\n" if operador else ""
    if not programa:
        return [bloco("parte", titulo, f"{ligacao}Ainda não tenho explicação para {nome}.")]
    texto = ligacao + f"{nome}: {programa['texto']}"
    opcoes = programa.get("opcoes", {})
    for letra in dict.fromkeys(x for tok in toks if re.fullmatch(r"-[A-Za-z]+\d*", tok) for x in tok[1:]):
        if f"-{letra}" in opcoes:
            texto += f"\n-{letra}: {opcoes[f'-{letra}']}."
    blocos = [bloco("parte", titulo, texto)]
    if "aviso" in programa:
        blocos.insert(0, bloco("aviso", f"Atenção com {nome}", programa["aviso"]))
    return blocos
