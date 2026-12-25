"""Entende um comando do nmap gravado em um scan: opções, alvos e quais portas ele testou.

Só lê. O comando nunca é rodado. O que não foi entendido deixa Comando.certo como False.
"""

import functools
import ipaddress
import re
import shlex
from pathlib import Path
from typing import NamedTuple

import segredos

MAX_COMANDO = 20_000  # acima disso, o comando não é de uma pessoa
# As 100 portas TCP que o nmap testa com -F. Elas também estão nas 1.000 do scan comum.
COMUNS = (
    "7,9,13,21-23,25-26,37,53,79-81,88,106,110-111,113,119,135,139,143-144,179,199,389,427,443-445,465,"
    "513-515,543-544,548,554,587,631,646,873,990,993,995,1025-1029,1110,1433,1720,1723,1755,1900,2000-2001,"
    "2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,"
    "5900,6000-6001,6646,7070,8000,8008-8009,8080-8081,8443,8888,9100,9999-10000,32768,49152-49157"
)


# Opções longas do nmap. As curtas de duas letras, como -oN, também estão aqui, porque ele as lê assim.
COM_VALOR = set(
    "top-ports port-ratio exclude-ports exclude excludefile script script-args script-args-file script-help"
    " script-timeout version-intensity min-rate max-rate max-retries host-timeout scan-delay max-scan-delay"
    " min-rtt-timeout max-rtt-timeout initial-rtt-timeout min-parallelism max-parallelism min-hostgroup"
    " max-hostgroup dns-servers source-port data data-string data-length ip-options ttl spoof-mac proxies"
    " proxy mtu stylesheet datadir servicedb versiondb scanflags resume stats-every max-os-tries timing"
    " route-dst nsock-engine iL iR oN oX oG oS oA oH oM sI".split()
)
SEM_VALOR = set(
    "open reason version-all version-light version-trace osscan-guess osscan-limit fuzzy packet-trace"
    " script-trace script-updatedb traceroute append-output no-stylesheet webxml noninteractive privileged"
    " unprivileged send-eth send-ip badsum allports log-errors adler32 resolve-all release-memory unique"
    " randomize-hosts rH thc nogcc system-dns disable-arp-ping discovery-ignore-rst defeat-rst-ratelimit"
    " defeat-icmp-ratelimit deprecated-xml-osclass iflist help version verbose debug vv ff".split()
)
LONGAS = COM_VALOR | SEM_VALOR
CURTAS = {  # letra: como é o valor, que pode vir colado. As outras não têm valor
    **{letra: r".+" for letra in "bDegMmpS"},
    "s": r"[SATWMNFXUYZOVCRnLP]+",
    "P": r"[n0NDEPMIRB]|[SAUYTO][0-9,-]*",
    "T": r"[0-5]|(?i:paranoid|sneaky|polite|normal|aggressive|insane)",
    "i": r"[LR].+",
    "o": r"[NXGSAH].+",
    "O": r"[0-9]?",
    "v": r"v*|[0-9]",
    "d": r"d*|[0-9]",
}
OPCIONAIS = set("Ovd")
SOLTAS = set("46AFfhnqRrV")
SECRETAS = ("script-args", "script-args-file", "proxies", "proxy", "data", "data-string")
ESCONDIDO = segredos.ESCONDIDO
NOME = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,250}[A-Za-z0-9_.])?(?:/[0-9]{1,3})?")
TCP, ESPECIAIS = set("STAFMNWXI"), set("AFMNWXIO")
COMO_ROOT = set("SAFMNWXUYZO")  # varreduras que montam os próprios pacotes
PROTOCOLOS = ("tcp", "udp", "sctp")


class Comando(NamedTuple):
    """Um comando do nmap separado em partes. letras são as de -s: S, V, n…"""

    letras: set
    opcoes: dict
    alvos: list
    descoberta: frozenset  # como procurou as máquinas ligadas. Vazio é o jeito comum
    certo: bool  # False se alguma parte não foi entendida


class Portas(NamedTuple):
    """Portas testadas em um protocolo. numeros é um inteiro com um bit ligado para cada porta."""

    numeros: int
    topo: int  # quantas das mais comuns, quando o arquivo não diz quais são
    fora: int
    completa: bool  # False se o comando usa nomes, como em -p http*

    @property
    def quantas(self):
        """Número de portas."""
        return bin(self.numeros).count("1") or self.topo


def separar(comando):
    """As palavras do comando, ou [] se houver aspas sem par."""
    try:
        return shlex.split(comando)
    except ValueError:
        return []


def _do_nmap(toks):
    """O comando começa com o nmap? O Kali grava /usr/lib/nmap/nmap."""
    return bool(toks) and Path(toks[0]).name == "nmap"


def _longa(palavra):
    """(nome da opção longa, valor depois do = ou None). O nmap aceita --top no lugar de --top-ports."""
    nome, igual, valor = palavra.partition("=")
    nome = nome.replace("_", "-")
    nomes = [nome] if nome in LONGAS else [x for x in LONGAS if nome and x.startswith(nome)]
    return (nomes[0] if len(nomes) == 1 else ""), (valor if igual else None)


def partes(toks):
    """Gera (opção, valor) como o nmap lê: ("-p", "80"), ("--open", ""). Um alvo é ("", alvo).

    O que não foi entendido vira ("?", texto).
    """
    resto = iter(toks)
    for tok in resto:
        if not tok.startswith("-") or tok == "-":
            yield "", tok
            continue
        nome, valor = _longa(tok.lstrip("-")) if len(tok) > 2 else ("", None)
        if nome:
            opcao = f"-{nome}" if len(nome) == 2 else f"--{nome}"
            if nome in COM_VALOR:
                valor = next(resto, "") if valor is None else valor
                yield (opcao, valor) if valor else ("?", tok)
            else:
                yield (opcao, "") if valor is None else ("?", tok)
        elif tok.startswith("--"):
            yield "?", tok
        else:
            yield from _curtas(tok[1:], resto)


def _curtas(letras, resto):
    """Letras juntas, como em -nF e -nPn. A primeira que tem valor fica com o que vier depois."""
    while letras:
        letra, letras = letras[0], letras[1:]
        if letra in SOLTAS:
            yield f"-{letra}", ""
            continue
        if letra not in CURTAS:
            yield "?", letra
            return
        valor = letras or ("" if letra in OPCIONAIS | {"P"} else next(resto, ""))
        if not re.fullmatch(CURTAS[letra], valor):
            yield "?", letra + valor
        elif letra in "io":
            yield f"-{letra}{valor[0]}", valor[1:]
        else:
            yield f"-{letra}", valor
        return


def _resto_de_segredo(toks):
    """A primeira palavra pode ser a continuação de um valor secreto? Só opção e alvo claros não são."""
    tok = toks[0]
    if tok.startswith("-"):
        return next(partes(toks[:2]))[0] == "?"
    ultimo_nome = len(toks) == 1 and "." in tok
    return not (faixa(tok) or rede6(tok) or tok == "localhost" or ultimo_nome)


def sem_senhas(comando):
    """O comando sem os valores que podem levar senhas: --script-args, --proxies, --data-string e -b."""
    try:
        toks, inteiro = shlex.split(comando), True
    except ValueError:
        toks, inteiro = comando.split(), False
    prontos, escondeu, i = [], False, 0
    while i < len(toks):
        tok = toks[i]
        i += 1
        opcao, igual, _ = tok.partition("=")
        nome = opcao.lstrip("-").replace("_", "-")
        # vale também para um começo que o nmap recusaria, como --script-a
        secreta = nome in SECRETAS or (
            len(nome) > 3 and nome not in LONGAS and any(x.startswith(nome) for x in SECRETAS)
        )
        if tok.startswith("-") and secreta:
            prontos += [f"{opcao}={ESCONDIDO}"] if igual else [opcao, ESCONDIDO]
            i += not igual
        elif re.match(r"-[46AFfhnqRrV]*b", tok) and nome not in LONGAS:
            prontos += [tok[: tok.index("b") + 1], ESCONDIDO]
            i += tok.endswith("b")
        else:
            prontos.append(tok)
            continue
        escondeu = True
        if not inteiro:  # com aspas sem par, não dá para saber onde o valor acaba
            return " ".join(prontos) + " …"
        # o nmap antigo não punha aspas: o que vem depois pode ser o resto de um valor com espaço
        while i < len(toks) and _resto_de_segredo(toks[i:]):
            i += 1
            prontos += ["…"] if prontos[-1] != "…" else []
    if not escondeu:
        return comando
    return " ".join(t if t == "…" or ESCONDIDO in t else shlex.quote(t) for t in prontos)


@functools.lru_cache(maxsize=8)
def ler(comando):
    """O Comando gravado no arquivo. Só lê: ele nunca é rodado."""
    letras, opcoes, alvos, descoberta, toks = set(), {}, [], set(), separar(comando)
    certo = _do_nmap(toks)
    for opcao, valor in partes(toks[1:]) if certo else ():
        if opcao == "?":
            certo = False
        elif not opcao:
            alvos.append(valor)
            certo = certo and bool(faixa(valor) or rede6(valor) or NOME.fullmatch(valor))
        elif opcao == "-s":
            letras.update(valor.replace("P", "n").replace("R", "V"))
        elif opcao == "-sI":
            letras.add("I")
        elif opcao == "-P":
            descoberta.add("-Pn" if valor in ("0", "N", "D") else f"-P{valor}")
        elif opcao in ("--disable-arp-ping", "--send-ip", "--unprivileged", "--discovery-ignore-rst"):
            descoberta.add(opcao)
        else:
            opcoes[opcao] = valor
    return Comando(letras, opcoes, alvos, frozenset(descoberta), certo)


def mascara(texto, letra=""):
    """(portas da lista, se deu para entender tudo). letra escolhe um protocolo em "T:22,U:53"."""
    numeros, completa, valendo = 0, True, ""
    for pedaco in texto.split(","):
        m = re.fullmatch(r"([TUSP]:)?([0-9]{0,5})(-?)([0-9]{0,5})", pedaco.strip())
        if not m:
            completa = False
            continue
        valendo = m[1] or valendo  # vale também para as portas seguintes
        if (valendo and letra and valendo[0] != letra) or not (m[2] or m[3]):
            continue
        inicio = int(m[2] or 1)
        fim = min(int(m[4] or 65535) if m[3] else inicio, 65535)
        if inicio <= fim:
            numeros |= ((1 << (fim - inicio + 1)) - 1) << inicio
    return numeros, completa


MAIS_COMUNS = mascara(COMUNS)[0]


def portas_testadas(scan, comando):
    """{protocolo: Portas}, vazio se o scan não testa portas, ou None se o arquivo não diz."""
    do_arquivo = {p: mascara(lista) for p, lista in (scan.testadas or {}).items() if p in PROTOCOLOS}
    if not comando.certo:  # a lista escrita pelo próprio nmap vale mesmo assim
        return {p: Portas(n, 0, 0, completa) for p, (n, completa) in do_arquivo.items()} or None
    letras, op = comando.letras, comando.opcoes
    usados = (letras & TCP, "U" in letras, letras & {"Y", "Z"})
    protos = [p for p, usa in zip(PROTOCOLOS, usados, strict=True) if usa]
    if "n" in letras or (not protos and "O" in letras):
        return {}
    portas = {}
    for p in do_arquivo or protos or ["tcp"]:
        numeros, completa, topo, letra = 0, True, 0, p[0].upper()
        if "--port-ratio" in op or ("-p" in op and "--top-ports" in op):
            completa = False
        elif "-p" in op:
            numeros, completa = mascara(op["-p"], letra)
        elif "--top-ports" in op:
            topo = int(op["--top-ports"]) if re.fullmatch(r"[0-9]{1,5}", op["--top-ports"]) else 0
            completa = topo > 0
        else:
            topo = 100 if "-F" in op else 1000
        fora = mascara(op.get("--exclude-ports", ""), letra)[0]
        if p in do_arquivo:
            numeros, completa = do_arquivo[p]
        portas[p] = Portas(numeros & ~fora, topo, fora, completa)
    return portas


def faixa(alvo):
    """Os quatro números de um alvo IPv4, cada um como um inteiro com um bit por valor, ou None.

    Serve para 10.0.0.1, 10.0.0.0/24 e 10.0.0-3.1,5. A mesma rede escrita de dois jeitos fica igual.
    """
    m = re.fullmatch(r"([0-9,*-]{1,99}(?:\.[0-9,*-]{1,99}){3})(?:/([0-9]{1,2}))?", alvo)
    if not m or int(m[2] or 32) > 32:
        return None
    octetos = []
    for i, parte in enumerate(m[1].split(".")):
        livres = 8 - max(0, min(8, int(m[2] or 32) - 8 * i))
        valores = 0
        for pedaco in parte.replace("*", "0-255").split(","):
            p = re.fullmatch(r"([0-9]{0,3})(-?)([0-9]{0,3})", pedaco)
            if not p or not pedaco:
                return None
            inicio = int(p[1] or 0)
            fim = int(p[3] or 255) if p[2] else inicio
            if inicio > fim or fim > 255:
                return None
            inicio, fim = inicio >> livres << livres, fim | ((1 << livres) - 1)
            valores |= ((1 << (fim - inicio + 1)) - 1) << inicio
        octetos.append(valores)
    return tuple(octetos)


def rede6(texto):
    """A rede IPv6 de um alvo, ou None."""
    try:
        return ipaddress.IPv6Network(re.sub(r"%\w{1,20}", "", texto), strict=False)
    except ValueError:
        return None
