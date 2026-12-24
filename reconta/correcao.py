"""Conserta erros comuns de digitação e devolve o comando pronto para copiar."""

import re
import shlex
from pathlib import Path

import comandos
import manual
import nmap
from comum import FERRAMENTAS, nome_oficial


def corrigir_comando(linha, redes=None):
    """Conserta erros comuns. Só devolve {comando, mudancas} se o resultado não tiver nenhum erro."""
    limpa = linha.translate(nmap.TRACOS)
    if re.search(r"[|;<>&`$\n]", limpa):
        return None
    try:
        toks = shlex.split(limpa)
    except ValueError:
        return None
    i = next((n for n, t in enumerate(toks) if nome_oficial(Path(t).name)), None)
    if i is None:
        return None
    nome, cabeca, args = nome_oficial(Path(toks[i]).name), toks[: i + 1], toks[i + 1 :]
    mudancas = ["troquei o traço errado"] if limpa != linha else []
    ops = nmap.OPCOES if nome == "nmap" else FERRAMENTAS[nome]["opcoes"]
    for n, t in enumerate(args):
        if (
            t.startswith("-")
            and not (nmap.achar_opcao(t) if nome == "nmap" else comandos.achar(ops, t, True))
            and not manual.procurar(nome, t)
        ):
            iguais = [o for o in ops if o.lower() == t.lower()]
            if len(iguais) == 1:
                args[n] = iguais[0]
                mudancas.append(f"{t} virou {iguais[0]}")
        elif "://" in t and FERRAMENTAS[nome].get("alvo") != "site":
            args[n] = re.sub(r"^\w+://", "", t).split("/")[0]
            mudancas.append("tirei o http://")
    if nome == "nmap":
        nomes = {o for t in args if t.startswith("-") for o, _ in nmap.achar_opcao(t) or []}
        for base in ("-sn", "-sL"):
            if base in args and nomes & nmap.SO_PORTAS:
                args.remove(base)
                mudancas.append(f"tirei {base} para ver as portas")
    if FERRAMENTAS[nome].get("alvo") == "opcao":
        solto = [
            b["titulo"].split('"')[1]
            for b in nmap.explicar_comando(shlex.join(cabeca + args), redes)["blocos"]
            if b["titulo"].endswith("ficou solto")
        ]
        if len(solto) == 1 and "-d" not in args and solto[0] in args:
            args.insert(args.index(solto[0]), "-d")
            mudancas.append("coloquei -d antes do domínio")
    if not mudancas:
        return None
    novo = shlex.join(cabeca + args)
    blocos = nmap.explicar_comando(novo, redes)["blocos"]
    if any(b["tipo"] == "erro" or b["titulo"] == nmap.FORA_DO_ESCOPO for b in blocos):
        return None
    texto = ", ".join(mudancas)
    return {"comando": novo, "mudancas": texto[0].upper() + texto[1:] + "."}
