"""Sugere o próximo comando de reconhecimento e mostra a visão de defesa."""

import ipaddress
import re

import leitor_chaves
import servicos
from comum import FERRAMENTAS, HOST, SEGURO, bloco
from nmap import RAZAO

HTTP_DO_WINDOWS = {"593", "5985", "5986", "47001"}  # respondem em HTTP, mas não são sites
ABERTA = re.compile(r"^\d+/tcp\s+open\s", re.M)
COMANDO = re.compile(r"[A-Za-z0-9][\w .:,/+=-]*", re.A)


def com_pn(comando):
    """O comando com -Pn, para a máquina que não responde ao teste de "está ligado?"."""
    if "-Pn" in comando.split():
        return comando
    return re.sub(r"^((?:sudo )?nmap) ", r"\1 -Pn ", comando)


def _interno(ip):
    """True, False, ou None se o IP for inválido."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return None


def proximos(nome, linhas, alvo=None):
    """Sugestões de reconhecimento com o alvo já preenchido: [(título, comando, nível)]."""
    t, s = "\n".join(linhas), []

    def poe(titulo, comando, nivel):
        if not COMANDO.fullmatch(comando):
            return  # o texto vem de fora: nada que o terminal entenda de outro jeito entra aqui
        if len(s) < 3 and comando not in [x[1] for x in s]:
            s.append((titulo, comando, nivel))

    if nome == "nmap":
        partes = re.split(r"^Nmap scan report for ", t, flags=re.M)
        tentou = servicos.ja_usou_sv(t)
        # a máquina com mais portas abertas primeiro: é onde há mais para ver
        for p in sorted(partes[1:], key=lambda p: -len(ABERTA.findall(p))) or [t]:
            m = re.match(r"(?:\S+ \(([\d.]+)\)|(\S+))\s*$", p.split("\n")[0]) if len(partes) > 1 else None
            ip = (m.group(1) or m.group(2)) if m else alvo
            if not ip or not SEGURO.fullmatch(
                ip
            ):  # o texto vem de fora: nada estranho entra num comando pronto
                continue
            abertas = re.findall(r"^(\d+)/tcp\s+open\s+(\S+)[ \t]*(.*)$", p, re.M)
            seis = "-6 " if ":" in ip else ""
            sem_versao = [a[0] for a in abertas if not RAZAO.sub("", a[2]).strip()]
            if sem_versao and not tentou:
                poe(
                    "Descobrir programas e versões",
                    f"nmap {seis}-sV -p {','.join(sem_versao[:20])} {ip}",
                    "ativo",
                )
            for porta, serv, _ in abertas:
                if "http" in serv and not seis and porta not in HTTP_DO_WINDOWS:
                    https = "https" in serv or serv.startswith("ssl")
                    fim = "" if porta == ("443" if https else "80") else f":{porta}"
                    poe(
                        f"Ver as tecnologias do site na porta {porta}",
                        f"whatweb {'https' if https else 'http'}://{ip}{fim}",
                        "leve",
                    )
                    if https:
                        poe("Ver o certificado e os protocolos HTTPS", f"sslscan {ip}:{porta}", "ativo")
            if any(porta == "445" for porta, _, _ in abertas) and not seis:
                poe("Ver o que ela compartilha", f"smbclient -N -L //{ip}", "ativo")
            misterio = [a[0] for a in abertas if not a[2].strip() and re.search(r"\?$|^unknown$", a[1])]
            if tentou and misterio:
                poe(
                    "Insistir em identificar o programa",
                    f"nmap {seis}-sV --version-all -p {','.join(misterio[:5])} {ip}",
                    "ativo",
                )
            filtradas = re.findall(r"^(\d+)/tcp\s+filtered\b(.*)$", p, re.M)
            if (
                filtradas
                and not abertas
                and not re.search(r"no-response|prohibited|unreach", filtradas[0][1])
            ):
                poe(
                    "Ver por que as portas não responderam",
                    f"nmap {seis}--reason -p {','.join(f[0] for f in filtradas[:20])} {ip}",
                    "ativo",
                )
            if re.search(r"All \d+ scanned ports|Not shown: 1000", p):
                poe("Testar todas as portas e ver o motivo", f"nmap {seis}-p- --reason {ip}", "ativo")
            elif not re.search(r"^\d+/", p, re.M) and "Host is up" in p:
                poe("Ver as portas desta máquina", f"nmap {seis}{ip}", "ativo")
        if "Host seems down" in t and alvo and SEGURO.fullmatch(alvo):
            poe(
                "Tentar sem o teste inicial, depois de conferir o IP e a rede",
                f"nmap -Pn --reason {alvo}",
                "ativo",
            )
        return s
    t = re.sub(r"^\s*projectdiscovery\.io\s*$", "", t, flags=re.M)
    nomes = [n.rstrip(".") for n in re.findall(rf"^({HOST})\.?(?=$|:|\s+\d+\s+IN)", t, re.M)]
    if leitor_chaves.MAL_ESCRITO.search(t):
        return s  # é a mensagem de erro do programa, sem nomes de verdade
    if nome == "theHarvester" and any(map(leitor_chaves.fonte_sem_chave, linhas)):
        m = re.search(rf"^\[\*\] Target:\s+({HOST})\s*$", t, re.M)
        dominio = m.group(1) if m else alvo or ""
        if re.fullmatch(HOST, dominio) and SEGURO.fullmatch(dominio):
            fontes = FERRAMENTAS[nome]["chaves"]["sem_chave"]
            poe("Usar fontes que não pedem chave", f"theHarvester -d {dominio} -b {fontes}", "passivo")
    if nome == "amass":  # com -ip, os endereços vêm depois do nome
        nomes = re.findall(rf"^({HOST})(?: [\da-f.:,]+)?$", t, re.M)
    if nome == "amass" and "Session Scope" in t:
        dominio = alvo or (nomes[0] if nomes else "")
        if re.fullmatch(HOST, dominio):
            poe("Ver os nomes encontrados", f"amass subs -names -d {dominio}", "passivo")
    elif nome in ("subfinder", "theHarvester", "amass") and nomes:
        poe("Ver se um dos nomes existe hoje", f"dig +short {nomes[0]}", "leve")
        varios = list(dict.fromkeys(nomes))[:5]
        if len(varios) > 1:
            poe("Ver quais destes sites respondem", f"httpx-toolkit -u {','.join(varios)} -sc -title", "leve")
        poe("Ver as tecnologias desse site", f"whatweb {nomes[0]}", "leve")
    elif nome == "httpx":
        sites = re.findall(r"^(https?://\S+)(?! \[FAILED\])(?:$| \[(?!FAILED))", t, re.M)
        sites += re.findall(r'^\{.*"url":"(https?://[^"]+)"', t, re.M)
        for site in [x for x in sites if SEGURO.fullmatch(x)][:1]:
            poe("Ver mais detalhes deste site", f"whatweb {site}", "leve")
            if site.startswith("https://"):
                servidor = site.removeprefix("https://").split("/")[0]
                poe("Ver o certificado e os protocolos HTTPS", f"sslscan {servidor}", "ativo")
    elif nome in ("rustscan", "masscan"):
        if alvo and re.search(r"any open ports|found=0\b", t) and _interno(alvo):
            poe("Conferir com o nmap", f"nmap -Pn --reason {alvo}", "ativo")
    elif nome == "whois":
        m = re.search(r"^\s*domain(?: name)?:\s+(\S+)", t, re.M | re.I)
        if m and re.fullmatch(HOST, m.group(1)):
            d = m.group(1).lower()
            poe("Ver os servidores de e-mail", f"dig MX {d}", "leve")
            poe("Procurar subdomínios", f"subfinder -d {d}", "passivo")
    elif nome == "arp-scan":
        for ip in re.findall(r"^((?:\d{1,3}\.){3}\d{1,3})\s+(?:[0-9a-f]{2}:){5}", t, re.M | re.I):
            if _interno(ip):
                poe(f"Ver as portas de {ip}", f"nmap {ip}", "ativo")
    elif nome == "dnsrecon":
        m = re.search(rf"(?:against: |for domain: )({HOST}?)(?:\.\.\.|\s|$)", t)
        if m and re.search(r"\sNS \S+\.", t):  # sem servidor DNS, o domínio não existe
            poe("Procurar subdomínios", f"subfinder -d {m.group(1)}", "passivo")
    elif nome == "wafw00f":
        m = re.search(r"The site (https?://\S+) is behind|Checking (https?://\S+)", t)
        site = m and (m.group(1) or m.group(2))
        if site and SEGURO.fullmatch(site) and "appears to be down" not in t:
            poe("Ver as tecnologias do site", f"whatweb {site}", "leve")
    elif nome in ("dig", "host", "nslookup"):
        frases = rf"^({HOST}) has address |^Name:\s+({HOST})$"
        nomes = nomes or [a or b for a, b in re.findall(frases, t, re.M)]
        ips = re.findall(r"(?:\sIN\s+A\s+| has address |^Address:\s+)([\d.]+)$", t, re.M)
        if nomes and "NXDOMAIN" not in t:
            poe("Ver as tecnologias do site", f"whatweb {nomes[0]}", "leve")
        if ips and _interno(ips[0]) is False:
            poe("Ver o registro completo deste IP", f"whois {ips[0]}", "passivo")
    elif nome == "nbtscan":
        servidores = re.findall(r"^([\d.]+)\s+\S+\s+<server>", t, re.M)
        for ip in servidores[:2]:
            poe(f"Ver o que {ip} compartilha", f"smbclient -N -L //{ip}", "ativo")
    elif nome == "smbclient" and "Sharename" in t and alvo:
        ip = alvo.strip("/").split("/")[0]
        if SEGURO.fullmatch(ip):
            poe("Ver nomes, usuários e regras de senha", f"enum4linux-ng -A {ip}", "ativo")
    elif nome == "whatweb":
        m = re.search(r"^ERROR Opening: (https?://\S+) -", t, re.M)
        if m and SEGURO.fullmatch(m.group(1)):
            poe("Testar se o site responde", f"curl -I -m 10 {m.group(1)}", "leve")
        meu = re.sub(r"^\w+://", "", alvo or "").split("/")[0].split(":")[0]
        # o servidor pode escrever um IP[…] falso no nome dele: com dois diferentes, não escolho nenhum
        ips = {x or y for x, y in re.findall(r"\bIP\[([\d.]+)\]|^IP\s+:\s+([\d.]+)", t, re.M)}
        ip = meu if _interno(meu) is not None else ips.pop() if len(ips) == 1 else None
        if ip and _interno(ip):
            poe("Ver as outras portas desta máquina", f"nmap -sV {ip}", "ativo")
        elif ip and _interno(ip) is False:
            poe("Ver o registro completo deste IP", f"whois {ip}", "passivo")
    return s


def defesa(nome, usadas=()):
    """Como o uso da ferramenta aparece para o alvo e como se proteger."""
    d = FERRAMENTAS[nome]["defesa"]
    extra = [d["opcoes"][o] for o in usadas if o in d.get("opcoes", {})]
    return bloco(
        "defesa",
        "Visão de defesa",
        "Como aparece: " + " ".join([d["aparece"], *extra]) + "\nComo se proteger: " + d["proteger"],
    )
