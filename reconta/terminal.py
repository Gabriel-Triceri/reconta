"""Explica o que não é da ferramenta em uma linha: |, &&, >, prefixos como time e programas como grep.

Os textos ficam em dados/terminal.json.
"""

import re
import shlex
from pathlib import Path

from comum import bloco, carregar

TERMINAL = carregar("terminal.json")
OPERADORES = TERMINAL["operadores"]
REDIRECIONA = re.compile(r"&?>{1,2}&?|<")
# o que pode vir antes da ferramenta, em qualquer ordem: time sudo proxychains -q nmap ...
PREFIXO = (
    r"(?:[A-Za-z_]\w*=\S*\s+"  # LANG=C nmap ...
    r"|sudo\s+(?:-[ugCpRT]\s+\S+\s+|-(?![ugCpRT]\s)\S+\s+)*"
    r"|proxychains4?\s+(?:-f\s+\S+\s+|-q\s+)*"
    r"|time\s+(?:-p\s+)?"
    r"|timeout\s+(?:-[sk]\s+\S+\s+|-(?![sk]\s)\S+\s+)*[\d.]+[smhd]?\s+)*"
)
RUIDO = re.compile(  # linhas que o proxychains e o time escrevem no meio do resultado da ferramenta
    r"^\[proxychains\]|^\|\w-chain\||^ProxyChains-\d|^(?:real|user|sys)\s+\d+m[\d.,]+s$"
    r"|\d+% cpu [\d:.,]+ total$"
)
UNIDADES = {"s": "segundo", "m": "minuto", "h": "hora", "d": "dia"}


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


def explicar_prefixos(toks):
    """Um bloco para cada prefixo, como sudo e time. toks é o que vem antes da ferramenta."""
    grupos = []
    for tok in toks:
        nome = Path(tok).name.replace("proxychains4", "proxychains")
        if nome in TERMINAL["prefixos"]:
            grupos.append((nome, [tok]))
        elif grupos:
            grupos[-1][1].append(tok)
    blocos = []
    for nome, partes in grupos:
        prefixo = TERMINAL["prefixos"][nome]
        texto = prefixo["texto"].format(valor=_duracao(partes[-1]))
        texto += "".join(f"\n{o}: {t}." for o, t in prefixo.get("opcoes", {}).items() if o in partes)
        blocos.append(bloco("parte", shlex.join(partes), texto))
    return blocos


def _duracao(valor):
    """ "60" vira "60 segundos", e "5m" vira "5 minutos"."""
    m = re.fullmatch(r"([\d.]+)([smhd]?)", valor)
    if not m:
        return valor
    return f"{m.group(1)} {UNIDADES[m.group(2) or 's']}{'' if m.group(1) == '1' else 's'}"


def avisar_proxy(toks, nome, usadas, dns):
    """Aviso de que a ferramenta não passa toda pelo proxychains, ou [] se não for o caso."""
    if not usa_proxy(toks):
        return []
    if nome == "nmap" and {"-sT", "-Pn"} <= usadas.keys():
        return []
    texto = TERMINAL["proxy"].get("dns" if dns else nome)
    return [bloco("aviso", f"O {nome} pode não passar pelo proxy", texto)] if texto else []


def usa_proxy(toks):
    """Diz se o proxychains aparece antes da ferramenta."""
    return any(Path(t).name.startswith("proxychains") for t in toks)


def pelo_proxy(comando):
    """Põe o proxychains em um comando sugerido, para ele não sair direto da máquina da pessoa."""
    nome, _, resto = comando.partition(" ")
    if nome in ("subfinder", "amass"):
        return comando  # ignoram o proxychains, e só falam com fontes públicas
    if nome == "httpx-toolkit":
        return ""  # também ignora, mas fala com o alvo: melhor não sugerir
    extras = {"nmap": ("-sT", "-Pn", "-n"), "dig": ("+tcp",)}.get(nome, ())
    faltam = [x for x in extras if x not in resto.split()]
    return " ".join(["proxychains", "-q", nome, *faltam, resto]).strip()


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
