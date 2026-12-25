"""Lê o que o rustscan e o masscan mostram e devolve o mesmo texto que o nmap mostraria.

Os dois só dizem o IP e a porta. Assim, o resto do Reconta não precisa saber qual programa a achou.
"""

import re
import socket

IP = r"\[?([\da-fA-F.:]*[\da-fA-F])\]?"
FORMATOS = (  # cada um acha (ip, porta) ou (porta, protocolo, ip), como diz a segunda parte
    (re.compile(rf"^Open {IP}:(\d+)$", re.M), ("ip", "porta")),
    (re.compile(rf"Discovered open port (\d+)/(\w+) on {IP}"), ("porta", "protocolo", "ip")),
    (re.compile(rf"^open (\w+) (\d+) {IP} \d+$", re.M), ("protocolo", "porta", "ip")),  # -oL
    (re.compile(rf"^Timestamp: .*Host: {IP} \(.*Ports: (\d+)/open/(\w+)/"), ("ip", "porta", "protocolo")),
    (
        re.compile(rf'"ip": "{IP}".*"port": (\d+), "proto": "(\w+)", "status": "open"'),
        ("ip", "porta", "protocolo"),
    ),
    (
        re.compile(rf'<address addr="{IP}".*<port protocol="(\w+)" portid="(\d+)"><state state="open"'),
        ("ip", "protocolo", "porta"),
    ),
)
LISTA = re.compile(rf"^{IP} -> \[([\d,]+)\]$")  # rustscan -g
MARCAS = {
    "rustscan": re.compile(r"^RustScan:|^Open \S+:\d+$|^\S+ -> \[[\d,]+\]$|^\[~\] Starting Script", re.M),
    "masscan": re.compile(
        r"^Starting masscan|^#\s?[Mm]asscan|scanner=\"masscan\"|^rate:\s+[\d.]+-kpps"
        r"|^open (?:tcp|udp) \d+ \S+ \d+$|^Timestamp: \d+\s+Host: |^\{\s*\"ip\": .*\"ports\": ",
        re.M,
    ),
}
DO_NMAP = re.compile(r"^(?:Starting Nmap|Nmap scan report for|\d+/(?:tcp|udp)\s)", re.M)
DO_RUSTSCAN = re.compile(r"^\[[~!>]\]|^Open \S+:\d+$|^Depending on the complexity|^RustScan:")


def detectar(texto):
    """Nome do programa que mostrou o texto, ou None."""
    if achado := next((nome for nome, marca in MARCAS.items() if marca.search(texto)), None):
        return achado
    # o nmap -v também escreve esta frase, mas junto com o resultado dele
    return "masscan" if "Discovered open port" in texto and not DO_NMAP.search(texto) else None


def _servico(porta, protocolo):
    """Nome comum do serviço dessa porta, da lista que o próprio sistema tem."""
    try:
        return socket.getservbyport(porta, protocolo)
    except OSError:
        return "unknown"


def _abertas(linhas):
    """Portas abertas de cada máquina: {ip: {(porta, protocolo)}}."""
    maquinas = {}
    for linha in linhas:
        if m := LISTA.match(linha):
            maquinas.setdefault(m.group(1), set()).update((int(p), "tcp") for p in m.group(2).split(",") if p)
        for formato, campos in FORMATOS:
            for achado in formato.findall(linha):
                dados = dict(zip(campos, achado, strict=True))
                porta, protocolo = int(dados["porta"]), dados.get("protocolo", "tcp")
                if porta <= 65535 and protocolo in ("tcp", "udp", "sctp"):
                    maquinas.setdefault(dados["ip"], set()).add((porta, protocolo))
    return maquinas


def como_nmap(linhas):
    """Linhas no formato do nmap. Devolve [] se não houver nenhuma porta aberta."""
    if DO_NMAP.search("\n".join(linhas)):  # o rustscan termina chamando o nmap: basta tirar o começo
        inicio = next(
            i for i, linha in enumerate(linhas) if DO_NMAP.search(linha) or DO_RUSTSCAN.search(linha)
        )
        return [linha for linha in linhas[inicio:] if not DO_RUSTSCAN.search(linha)]
    saida = []
    for ip, portas in _abertas(linhas).items():
        saida += [f"Nmap scan report for {ip}", "PORT STATE SERVICE"]
        saida += [f"{porta}/{proto} open {_servico(porta, proto)}" for porta, proto in sorted(portas)]
    return saida
