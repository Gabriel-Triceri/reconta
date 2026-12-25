"""Acha os endereços IP que valem uma consulta no texto da pessoa. Não usa a internet."""

import ipaddress
import re

MAXIMO = 5  # IPs públicos mostrados
MAX_INTERNOS = 3
# não pode estar grudado em outra coisa: @servidor, 1.2.3.0/24, 1.2.3.1-50, porta#53, 1.2.3.4.in-addr.arpa
IPV4 = r"(?<![\w.@-])(?:\d{1,3}\.){3}\d{1,3}(?![\w#/]|[.-]\w)"
IPV6 = r"(?<![\w:.@-])[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w#/:]|[.-]\w)"
ENDERECO = re.compile(f"{IPV4}|{IPV6}")
IGNORAR = re.compile(  # linhas em que o IP é do seu servidor DNS, do caminho ou parte de uma versão
    r"^(?:;|\||Server:|Name:\s+[\d.]+$|\d+/(?:tcp|udp|sctp)\s|\d+\s+[\d.]+ ms\b)|v=spf1"
)
INTERNAS = [
    ipaddress.ip_network(rede)
    for rede in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10")
]
DO_WHATWEB = re.compile(r"\bIP\[([^\]]+)\]|^IP\s+:\s+(\S+)")


def _candidatos(ferramenta, linhas):
    """Textos que parecem IP no resultado de uma ferramenta."""
    if ferramenta == "whois":  # mostra começo e fim de faixas, e não máquinas
        return []
    if ferramenta == "whatweb":  # os outros números entre colchetes são versões
        por_linha = [{a or b for a, b in DO_WHATWEB.findall(linha)} for linha in linhas]
        return [ip for ips in por_linha if len(ips) == 1 for ip in ips]  # com dois, um pode ser falso
    return [ip for linha in linhas if not IGNORAR.search(linha) for ip in ENDERECO.findall(linha)]


def achar(ferramenta, linhas, alvo=None):
    """Devolve (públicos, internos) na ordem em que aparecem, sem repetir. alvo é o do comando."""
    publicos, internos = {}, {}
    for texto in [alvo or "", *_candidatos(ferramenta, linhas)]:
        try:
            ip = ipaddress.ip_address(texto)
        except ValueError:
            continue
        if ip.is_multicast or ip.is_unspecified:
            continue
        if ip.is_global and (ip.version == 4 or ip in ipaddress.ip_network("2000::/3")):
            publicos[str(ip)] = True
        elif any(ip in rede for rede in INTERNAS):
            internos[str(ip)] = True
    return list(publicos), list(internos)
