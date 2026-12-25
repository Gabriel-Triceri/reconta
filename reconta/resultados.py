"""Descobre de qual ferramenta é um resultado e chama o leitor certo."""

import re

import leitor_chaves
import leitor_dns
import leitor_httpx
import leitor_nomes
import leitor_rede
import leitor_site
import leitor_smb
import leitor_web
from comum import HOST, RES, SEM_CORES, mensagens_prontas

LEITORES = {
    "host": leitor_dns.frases,
    "nslookup": leitor_dns.frases,
    "dnsrecon": leitor_dns.dnsrecon,
    "whois": leitor_nomes.whois,
    "subfinder": leitor_nomes.subfinder,
    "theHarvester": leitor_nomes.harvester,
    "whatweb": leitor_web.whatweb,
    "wafw00f": leitor_web.wafw00f,
    "sslscan": leitor_web.sslscan,
    "arp-scan": leitor_rede.arp_scan,
    "amass": leitor_nomes.amass,
    "nbtscan": leitor_smb.nbtscan,
    "enum4linux": leitor_smb.enum4linux,
    "enum4linux-ng": leitor_smb.enum4linux,
}
SO_NOMES = ("subfinder", "amass")  # a lista de nomes das duas é igual
MARCAS = {  # textos que só aparecem no resultado de cada ferramenta
    "enum4linux-ng": r"^ENUM4LINUX - next generation",
    "enum4linux": r"^Starting enum4linux v",
    "nbtscan": r"^Doing NBT name scan|^NetBIOS Name Table for Host",
    "smbclient": (
        r"^Sharename\s+Type\s+Comment|^(?:session setup|tree connect) failed: NT_STATUS"
        r"|^do_connect: Connection to \S+ failed"
    ),
    "snmpwalk": (
        r"^(?:iso\.3|\.1\.3|[\w-]+-MIB::)\S* = |^Timeout: No Response from|^snmpwalk: "
        r"|: Unknown Object Identifier"
    ),
    "curl": r"^(?:< )?HTTP/\d(?:\.\d)? \d{3}\b|^curl: \(\d+\) ",
    "amass": (
        r"OWASP Amass Project|^No names were discovered|Amass engine|^Session Scope|^\d+ names discovered"
        r"|^Usage: amass |libpostal data file"
    ),
    "rustscan": (
        r"^RustScan:|didn't find any open ports for|^\[!\] Host \".+\" could not be resolved|^Usage: rustscan"
        r"|^error: invalid value .+ for '--(?:ports|range) <"
    ),
    "masscan": r"^Starting masscan|^rate:\s+[\d.]+-kpps|FAIL: .+\n\[hint\]|^ERROR: bad IP address/range",
    "httpx": (
        r"^https?://\S+ \[(?:\d{3}(?:,\d{3})*|FAILED|SUCCESS)\](?: \[|$)|UI Dashboard is disabled"
        r"|^Usage: httpx |^\{\"timestamp\":.*\"url\":.*\"status_code\":|\Ahttps?://\S+(?:\nhttps?://\S+)+\Z"
    ),
    "dnsrecon": (
        r"std: Performing General Enumeration|Zone Transfer for \S+ name servers|^(?:\[[*+-]\]|\S+"
        r" INFO)\s+(?:SOA|NS|MX|AAAA|A|TXT|SRV) \S|Enumerating SRV Records"
    ),
    "arp-scan": (
        r"^Starting arp-scan|^Interface: \S+, type:"
        r" |^(?:\d{1,3}\.){3}\d{1,3}\s+(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b"
    ),
    "wafw00f": r"WAFW00F|is behind .+ WAF\.|No WAF detected by|^ERROR:wafw00f",
    "sslscan": r"^Testing SSL server |^SSL/TLS Protocols:|^(?:SSLv[23]|TLSv1\.\d)\s+(?:enabled|disabled)$",
    "nslookup": r"^Server:\s+\S+\n+Address:\s+\S+|^\*\* server can't find",
    "host": (
        r" has (?:IPv6 )?address [\da-f]| mail is handled by \d|^Host \S+ not found: \d| is an alias for"
        r" \S+\.$| domain name pointer | descriptive text \""
    ),
}


def detectar(linhas):
    """Descobre de qual ferramenta é um resultado, ou None."""
    t = "\n".join(linhas)
    if re.search(
        r"^(Starting Nmap|Nmap scan report|Nmap done|Note: Host seems down)|^\d+/(tcp|udp|sctp)\s", t, re.M
    ):
        return "nmap"
    for nome, padrao in MARCAS.items():
        if re.search(padrao, t, re.M):
            return nome
    if re.search(
        r"<<>> DiG|^;; (Got answer|ANSWER SECTION|communications error|no servers)|->>HEADER<<-|^; Transfer"
        r" failed",
        t,
        re.M,
    ) or re.search(rf"^{HOST}\.\s+\d+\s+IN\s+[A-Z]+\s", t, re.M):
        return "dig"
    if re.search(r"^https?://\S+ \[\d{3}|^WhatWeb report for|^ERROR Opening:", t, re.M):
        return "whatweb"
    if re.search(
        r"^\[\*\] (Target:|Searching |Hosts found|Emails found|IPs found|No (hosts|emails|IPs) found)|^\[!\]"
        r" (Source .* skipped|Missing (?:API key|CSE id))",
        t,
        re.M,
    ) or ("theHarvester" in t and leitor_chaves.MAL_ESCRITO.search(t)):
        return "theHarvester"
    if re.search(
        r"^\[(INF|WRN|ERR|FTL|DBG)\] .*(subdomain|subfinder|provider|Cannot use the \S+ source)",
        t,
        re.M | re.I,
    ):
        return "subfinder"
    chaves = {m.lower().strip() for m in re.findall(r"^\s*([A-Za-z][\w /-]*?):\s+\S", t, re.M)}
    if len(chaves & RES["whois"].keys()) >= 2 or re.search(
        r"^\W*(No match for|NOT FOUND|No Data Found|Domain not found)", t, re.M | re.I
    ):
        return "whois"
    hosts = [linha for linha in linhas if linha]
    if len(hosts) >= 2 and all(re.fullmatch(HOST, h) for h in hosts):
        return "subfinder"
    return None


FAMILIAS = (("nmap", "rustscan", "masscan"), ("enum4linux", "enum4linux-ng"))


def escolher(nome, linhas, citadas=()):
    """Ferramenta de um resultado que veio depois de um comando (nome), ou None.

    citadas são as ferramentas da linha toda, como em "subfinder … | httpx …". Vale uma delas: o conteúdo
    de um site pode imitar o resultado de outra ferramenta.
    """
    achada = detectar(linhas) or nome
    if not nome:
        return achada
    familias = [f for f in FAMILIAS if set(f) & {nome, *citadas}]
    return achada if achada in {nome, *citadas}.union(*familias) else nome


def explicar_resultado(nome, linhas, usadas=None, alvo=None):
    """Explica o resultado de uma ferramenta. Devolve (blocos, linhas desconhecidas)."""
    linhas = [SEM_CORES.sub("", linha).strip() for linha in linhas]
    linhas = [linha for linha in linhas if linha]
    if nome == "dig":
        return leitor_dns.dig(linhas, "+short" in (usadas or {}))
    if nome == "httpx":
        return leitor_httpx.httpx(linhas, usadas)
    if nome in ("smbclient", "snmpwalk"):
        return getattr(leitor_smb, nome)(linhas, usadas)
    if nome == "curl":
        return leitor_site.curl(linhas, alvo)
    if nome in ("rustscan", "masscan"):  # sem portas abertas, só restam as mensagens
        blocos = mensagens_prontas(nome, "\n".join(linhas))
        return blocos, [] if blocos else linhas
    blocos, desconhecidas = LEITORES[nome](linhas)
    if nome == "host" and "-l" in (usadas or {}) and any(b["titulo"] == "Respostas" for b in blocos):
        blocos.insert(0, leitor_dns.ZONA_ABERTA)
    return blocos, desconhecidas
