"""Avisa quando um comando pode demorar, chamar atenção ou errar, e sugere uma versão mais leve.

Os textos ficam em dados/ritmo.json. Este módulo só decide quais se aplicam.

As opções do comando chegam como itens: [(nomes, partes)]. Em "nmap -p 80 alvo", o item da
opção é (["-p"], ["-p", "80"]). Assim dá para trocar uma opção sem reescrever o resto.
"""

import ipaddress
import re
import shlex

from comum import bloco, carregar, nome_oficial

RITMO = carregar("ritmo.json")
TOTAL_PORTAS = 65535
MUITAS_PORTAS = 10000  # a partir daqui, avisa sobre demora
MUITAS_PORTAS_UDP = 100
REDE_COM_PORTAS = 256  # uma rede /24
REDE_ENORME = 65536  # uma rede /16: acima disso, nem a versão leve ajuda
OPCOES_DE_PORTA = {"-p", "-p-", "-F", "--top-ports"}
RITMO_MASSCAN = 100  # pacotes por segundo, se a pessoa não escolher
RITMO_BOM = 1000  # rápido o bastante para um laboratório, sem perder portas
RITMO_ALTO = 10000
DEMORADO = 600  # segundos


def _milhar(n):
    return f"{n:,}".replace(",", ".")


def contar_enderecos(alvo):
    """Quantos endereços um alvo do nmap representa. Um nome conta como 1."""
    try:
        return ipaddress.ip_network(alvo, strict=False).num_addresses
    except ValueError:
        pass
    if not re.fullmatch(r"[\d.,*-]+", alvo) or alvo.count(".") != 3:
        return 1
    total = 1
    for parte in alvo.split("."):
        total *= _contar_faixas(parte.replace("*", "0-255"), 255) or 1
    return total


def _contar_faixas(texto, maximo):
    """Conta os números de uma lista como "22,80,1000-2000"."""
    total = 0
    for pedaco in texto.split(","):
        m = re.fullmatch(r"(?:[TUSP]:)?(\d{0,5})(-?)(\d{0,5})", pedaco)
        if m and m.group(2):
            inicio, fim = int(m.group(1) or 1), min(int(m.group(3) or maximo), maximo)
            total += max(0, fim - inicio + 1)
        elif pedaco:
            total += 1
    return total


def contar_portas(usadas):
    """Quantas portas o comando do nmap testa em cada máquina."""
    if "-sn" in usadas or "-sL" in usadas:
        return 0
    if "-p-" in usadas:
        return TOTAL_PORTAS
    if usadas.get("-p"):
        return _contar_faixas(usadas["-p"], TOTAL_PORTAS)
    if (usadas.get("--top-ports") or "").isdigit():
        return min(int(usadas["--top-ports"]), TOTAL_PORTAS)
    return 100 if "-F" in usadas else 1000


def _aviso(motivos):
    """Junta os motivos (tipo, texto) em um aviso só."""
    tipos = [t for t in RITMO["titulos"] if any(m[0] == t for m in motivos)]
    nomes = [RITMO["titulos"][t] for t in tipos]
    titulo = ", ".join(nomes[:-1]) + (" e " if len(nomes) > 1 else "") + nomes[-1]
    return bloco("aviso", f"Este comando pode {titulo}", "\n".join(texto for _, texto in motivos))


def _montar(cabeca, itens, alvos, mudancas):
    comando = [*cabeca, *(parte for _, partes in itens for parte in partes), *alvos]
    return {"comando": shlex.join(comando), "mudancas": ". ".join(mudancas) + "."}


def _motivos_nmap(usadas, enderecos, portas):
    """Chaves de ritmo.json que se aplicam a um comando do nmap."""
    ritmo = usadas.get("-T") or ""
    regras = {
        "rede_portas": portas and enderecos >= REDE_COM_PORTAS,
        "rede_grande": not portas and enderecos > REDE_COM_PORTAS,
        "todas_portas": portas > MUITAS_PORTAS,
        "udp": "-sU" in usadas and portas > MUITAS_PORTAS_UDP,
        "ritmo_lento": ritmo in ("0", "1"),
        "completo": "-A" in usadas,
        "muitas_portas": portas > MUITAS_PORTAS,
        "ritmo_rapido": ritmo == "5",
        "taxa_minima": bool(usadas.get("--min-rate")),
    }
    return [chave for chave, vale in regras.items() if vale]


def avaliar_nmap(cabeca, usadas, itens, alvos):
    """Devolve (avisos, versão mais leve ou None) para um comando do nmap."""
    if alvos and all(a == "localhost" or a.startswith("127.") for a in alvos):
        return [], None  # na própria máquina é rápido e não incomoda ninguém
    enderecos, portas = sum(contar_enderecos(a) for a in alvos), contar_portas(usadas)
    chaves = _motivos_nmap(usadas, enderecos, portas)
    if not chaves:
        return [], None
    motivos = []
    for chave in chaves:
        motivo = RITMO["motivos"][chave]
        valor = usadas.get("--min-rate") if chave == "taxa_minima" else usadas.get("-T")
        texto = motivo["texto"].format(enderecos=_milhar(enderecos), portas=_milhar(portas), valor=valor)
        motivos.append((motivo["tipo"], texto))
    if enderecos > REDE_ENORME:
        return [_aviso(motivos)], None
    return [_aviso(motivos)], _aliviar_nmap(cabeca, itens, alvos, chaves)


def _aliviar_nmap(cabeca, itens, alvos, chaves):
    """Troca só as opções pesadas. O resto do comando fica como a pessoa escreveu."""
    if "rede_portas" in chaves:
        return _montar(
            cabeca, [(["-sn"], ["-sn"])], alvos, ["Primeiro, veja só quais máquinas estão ligadas"]
        )

    def sem(*nomes):
        return [item for item in itens if not set(item[0]) <= set(nomes)]

    mudancas = []
    if "udp" in chaves:
        itens = [*sem(*OPCOES_DE_PORTA), (["--top-ports"], ["--top-ports", "20"])]
        mudancas.append("Só as 20 portas mais comuns")
    elif "todas_portas" in chaves:
        itens = sem(*OPCOES_DE_PORTA)
        mudancas.append("Só as 1.000 portas mais comuns")
    if "completo" in chaves:
        tem_versao = any("-sV" in nomes for nomes, _ in itens)
        itens = sem("-A") + ([] if tem_versao else [(["-sV"], ["-sV"])])
        mudancas.append("Só programas e versões, sem os outros testes")
    if "ritmo_lento" in chaves or "ritmo_rapido" in chaves:
        itens = sem("-T")
        mudancas.append("Ritmo normal")
    if "taxa_minima" in chaves:
        itens = sem("--min-rate")
        mudancas.append("Sem forçar a velocidade")
    return _montar(cabeca, itens, alvos, mudancas) if mudancas else None


def _enderecos_do_masscan(alvo):
    """Como contar_enderecos, mas entende também 10.0.0.1-10.0.0.50."""
    try:
        inicio, fim = (int(ipaddress.ip_address(x)) for x in alvo.split("-"))
        return max(0, fim - inicio + 1)
    except ValueError:
        return sum(contar_enderecos(a) for a in alvo.split(","))


def _duracao(segundos):
    """Tempo aproximado em palavras, como "3 horas"."""
    for tamanho, um, varios in ((86400, "dia", "dias"), (3600, "hora", "horas"), (60, "minuto", "minutos")):
        if segundos >= tamanho:
            n = round(segundos / tamanho)
            return f"{_milhar(n)} {um if n == 1 else varios}"
    return "menos de 1 minuto"


def avaliar_masscan(cabeca, usadas, itens, alvos):
    """Devolve (avisos, versão mais leve ou None). No masscan, dá para calcular quanto tempo leva."""
    valor = usadas.get("--rate") or ""
    ritmo = int(valor) if valor.isdigit() and int(valor) else RITMO_MASSCAN
    portas = contar_portas({k: v for k, v in usadas.items() if k in ("-p", "--top-ports")})
    total = portas * sum(_enderecos_do_masscan(a) for a in alvos)
    chaves = [
        chave
        for chave, vale in (
            ("masscan_tempo", total / ritmo > DEMORADO),
            ("masscan_ritmo", ritmo > RITMO_ALTO),
        )
        if vale
    ]
    if not chaves:
        return [], None
    dados = {"total": _milhar(total), "ritmo": _milhar(ritmo), "tempo": _duracao(total / ritmo)}
    motivos = [(RITMO["motivos"][c]["tipo"], RITMO["motivos"][c]["texto"].format(**dados)) for c in chaves]
    mudancas = []
    if ritmo != RITMO_BOM and ("masscan_ritmo" in chaves or ritmo < RITMO_BOM):
        itens = [x for x in itens if "--rate" not in x[0]] + [(["--rate"], ["--rate", str(RITMO_BOM)])]
        mudancas.append("1.000 pacotes por segundo")
    if total / RITMO_BOM > DEMORADO and portas > 1000:
        itens = [x for x in itens if not set(x[0]) & OPCOES_DE_PORTA] + [(["-p"], ["-p1-1000"])]
        mudancas.append("Só as portas de 1 a 1.000")
    return [_aviso(motivos)], _montar(cabeca, itens, alvos, mudancas) if mudancas else None


def _vale(regra, valor):
    """Diz se uma regra de ritmo.json se aplica ao valor usado na opção."""
    if "acima" in regra:
        return (valor or "").isdigit() and int(valor) > regra["acima"]
    return regra.get("valor") in (None, valor)


def avaliar_outra(nome, cabeca, usadas, itens, alvos):
    """Devolve (avisos, versão mais leve ou None) para as ferramentas que não são o nmap."""
    if nome == "masscan":
        return avaliar_masscan(cabeca, usadas, itens, alvos)
    regras = [
        r for r in RITMO["outras"].get(nome, []) if r["opcao"] in usadas and _vale(r, usadas[r["opcao"]])
    ]
    if not regras:
        return [], None
    for r in regras:
        itens = [([r["opcao"]], r["troca"]) if r["opcao"] in nomes else (nomes, p) for nomes, p in itens]
    aviso = _aviso([(r["tipo"], r["texto"]) for r in regras])
    return [aviso], _montar(cabeca, itens, alvos, [r["mudanca"] for r in regras])


DEVAGAR = {"httpx": ("-rl", "10")}  # opção que limita os pedidos por segundo


def mais_devagar(cmd):
    """{comando, mudancas} com menos pedidos por segundo, ou None se a ferramenta não tiver essa opção."""
    try:
        toks = shlex.split(cmd)
    except ValueError:
        return None
    nome = next((n for t in toks if (n := nome_oficial(t)) in DEVAGAR), None)
    if not nome or re.search(r"[|;&<>]", cmd):
        return None
    opcao, valor = DEVAGAR[nome]
    if opcao in toks[:-1]:
        toks[toks.index(opcao) + 1] = valor
    else:
        toks += [opcao, valor]
    return {"comando": shlex.join(toks), "mudancas": f"No máximo {valor} pedidos por segundo."}
