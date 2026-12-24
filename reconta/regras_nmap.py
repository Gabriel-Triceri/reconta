"""Combinações e valores que o nmap recusa. Todas foram conferidas no programa de verdade."""

import ipaddress
import re

from comum import bloco

ULTIMA_PORTA = 65535
OUTRAS_VARREDURAS = {"-sU", "-sO"}
VARREDURAS_TCP = {"-sA", "-sT", "-sF", "-sM", "-sN", "-sS", "-sW", "-sX"}
RITMOS = ("paranoid", "sneaky", "polite", "normal", "aggressive", "insane")
NOMES_ANTIGOS = {"-sP": "-sn", "-P0": "-Pn", "-PN": "-Pn"}


def normalizar_ritmo(valor):
    """O nmap aceita -T4 e -T aggressive. Devolve sempre o número, se conhecer o nome."""
    nome = (valor or "").lower()
    return str(RITMOS.index(nome)) if nome in RITMOS else valor


def porta_invalida(texto):
    """Primeiro pedaço inválido de uma lista de portas, ou None. Nomes, como http, são aceitos."""
    for pedaco in texto.split(","):
        m = re.fullmatch(r"(?:[TUSP]:)?(\d*)(-?)(\d*)", pedaco)
        if not m:
            continue
        inicio, fim = int(m.group(1) or 0), int(m.group(3) or ULTIMA_PORTA)
        if max(inicio, int(m.group(3) or 0)) > ULTIMA_PORTA or (m.group(2) and inicio > fim):
            return pedaco
    return None


def faixa_valida(alvo):
    """Confere uma faixa como 192.168.56.1-50: números de 0 a 255 e na ordem certa."""
    for parte in alvo.split("."):
        for pedaco in parte.split(","):
            numeros = [int(n) for n in re.findall(r"\d+", pedaco)]
            if any(n > 255 for n in numeros) or ("-" in pedaco and numeros != sorted(numeros)):
                return False
    return True


def _versao_do_ip(alvo):
    if re.fullmatch(r"[\d.,*/-]+", alvo):
        return 4  # inclui faixas e zeros à esquerda
    try:
        return ipaddress.ip_network(alvo, strict=False).version
    except ValueError:
        return None


def conferir(usadas, itens, alvos):
    """Erros de valor e de combinação em um comando do nmap."""
    erros = []

    def erro(titulo, texto):
        erros.append(bloco("erro", titulo, texto))

    nomes = [nome for item, _ in itens for nome in item]
    de_porta = [n for n in nomes if n in ("-p", "-p-")]
    if len(de_porta) > 1:
        erro("Só pode haver um -p", "Junte as portas com vírgula, como em -p 80,443.")
    if "-F" in nomes and de_porta:
        erro(f"-F não combina com {de_porta[0]}", "-F já escolhe as portas. Use só um dos dois.")
    ruim = porta_invalida(usadas.get("-p") or "")
    if ruim:
        erro("Porta inválida", f'"{ruim}" não serve. As portas vão de 0 a 65535, da menor para a maior.')
    tipos = sorted(VARREDURAS_TCP & set(nomes))
    if len(tipos) > 1:
        erro("Escolha um só tipo de varredura TCP", f"{', '.join(tipos)} não podem ser usadas juntas.")
    todos = sorted((VARREDURAS_TCP | OUTRAS_VARREDURAS) & set(nomes))
    if "-sO" in todos and len(todos) > 1:
        erro("-sO deve ser usada sozinha", f"Tire {', '.join(t for t in todos if t != '-sO')}.")
    sem_portas = next((n for n in ("-sn", "-sL") if n in nomes), None)
    if sem_portas and todos:
        texto = f"{sem_portas} não olha portas. Para ver portas, tire {sem_portas}."
        erro(f"{sem_portas} não combina com {', '.join(todos)}", texto)
    valores = {
        "-T": (r"[0-5]", "Use um número de 0 (muito lento) a 5 (muito rápido)."),
        "--version-intensity": (r"\d", "Use um número de 0 a 9."),
        "--top-ports": (r"0*[1-9]\d*", "Use um número a partir de 1."),
    }
    for opcao, (padrao, ajuda) in valores.items():
        if usadas.get(opcao) is not None and not re.fullmatch(padrao, usadas[opcao]):
            erro(f"Valor errado em {opcao}", ajuda)
    versoes = {_versao_do_ip(a) for a in alvos}
    if 6 in versoes and "-6" not in usadas:
        erro("Faltou -6", "Este é um endereço IPv6. Acrescente -6 ao comando.")
    if 4 in versoes and "-6" in usadas:
        erro("-6 não combina com este alvo", "O endereço é IPv4. Tire o -6.")
    return erros
