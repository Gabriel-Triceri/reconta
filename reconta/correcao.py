"""Conserta erros comuns de digitação e devolve o comando pronto para copiar."""

import re
import shlex
from pathlib import Path

import comandos
import manual
import nmap
from comum import FERRAMENTAS, nome_oficial


def _ajeitar_ordem(f, args):
    """Conserta o que não é erro de letra: subcomando que falta e opções no lugar errado."""
    args, mudancas = list(args), []
    if "subcomandos" in f:
        if not args or args[0].startswith("-"):
            args.insert(0, "enum")
            mudancas.append("coloquei enum, que faz a busca")
        exige = f["subcomandos"].get(args[0], {}).get("exige")
        if exige and not set(exige["opcoes"]) & set(args):
            args.insert(1, exige["conserto"])
            mudancas.append(f"coloquei {exige['conserto']}")
    if f.get("so_ip"):  # o masscan não aceita 10.0.0.1-50 nem as opções de versão do nmap
        inteiros = [re.sub(r"^((?:\d+\.){3})(\d+)-(\d+)$", r"\1\2-\1\3", t) for t in args]
        if inteiros != args:
            mudancas.append("completei a faixa de IPs")
        tirar = [t for t in inteiros if f["opcoes"].get(t, {}).get("erro")]
        if tirar:
            mudancas.append(f"tirei {', '.join(tirar)}")
        args = [t for t in inteiros if t not in tirar]
    if f.get("repassa"):
        fim = args.index("--") if "--" in args else len(args)
        for n, t in enumerate(args[:fim]):
            if t in ("-p", "--ports") and re.fullmatch(r"\d+-\d+", "".join(args[n + 1 : n + 2])):
                args[n] = "-r"
                mudancas.append("troquei -p por -r, que aceita faixa")
        do_nmap = [
            t
            for t in args[:fim]
            if t in nmap.OPCOES
            and not nmap.OPCOES[t].get("valor")
            and not comandos.achar(f["opcoes"], t, False)
        ]
        if do_nmap:
            antes = [t for t in args[:fim] if t not in do_nmap]
            args = [*antes, "--", *do_nmap, *args[fim + 1 :]]
            mudancas.append(f"coloquei {', '.join(do_nmap)} depois de --")
    return args, mudancas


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
    f = FERRAMENTAS[nome]
    if f.get("programa") and not cabeca[-1].endswith(f["programa"]):
        cabeca[-1] = f["programa"]
        mudancas.append(f"troquei {nome} por {f['programa']}")
    args, consertos = _ajeitar_ordem(f, args)
    mudancas += consertos
    ops = nmap.OPCOES if nome == "nmap" else f["opcoes"]
    fim = args.index("--") if f.get("repassa") and "--" in args else len(args)
    for n, t in enumerate(args):
        if n == fim:  # daqui em diante, as opções são do nmap
            nome_atual, ops = "nmap", nmap.OPCOES
            continue
        nome_atual = nome if n < fim else "nmap"
        if (
            t.startswith("-")
            and not (nmap.achar_opcao(t) if nome_atual == "nmap" else comandos.achar(ops, t, True))
            and not manual.procurar(nome_atual, t)
        ):
            iguais = [o for o in ops if o.lower() == t.lower()]
            if len(iguais) == 1:
                args[n] = iguais[0]
                mudancas.append(f"{t} virou {iguais[0]}")
        elif "://" in t and f.get("alvo") != "site":
            args[n] = re.sub(r"^\w+://", "", t).split("/")[0]
            mudancas.append("tirei o http://")
    if nome == "nmap":
        if any(map(nmap.com_virgula, args)):
            args = [t.replace(",", ".") if nmap.com_virgula(t) else t for t in args]
            mudancas.append("troquei as vírgulas do IP por pontos")
        nomes = {o for t in args if t.startswith("-") for o, _ in nmap.achar_opcao(t) or []}
        for base in ("-sn", "-sL"):
            if base in args and nomes & nmap.SO_PORTAS:
                args.remove(base)
                mudancas.append(f"tirei {base} para ver as portas")
    if onde := f.get("opcao_alvo"):
        solto = [
            b["titulo"].split('"')[1]
            for b in nmap.explicar_comando(shlex.join(cabeca + args), redes)["blocos"]
            if b["titulo"].endswith("ficou solto")
        ]
        if len(solto) == 1 and onde not in args and solto[0] in args:
            args.insert(args.index(solto[0]), onde)
            mudancas.append(f"coloquei {onde} antes do {comandos.ALVOS[f['alvo']]}")
    if not mudancas:
        return None
    novo = shlex.join(cabeca + args)
    blocos = nmap.explicar_comando(novo, redes)["blocos"]
    if any(b["tipo"] == "erro" or b["titulo"] == nmap.FORA_DO_ESCOPO for b in blocos):
        return None
    texto = ", ".join(mudancas)
    return {"comando": novo, "mudancas": texto[0].upper() + texto[1:] + "."}
