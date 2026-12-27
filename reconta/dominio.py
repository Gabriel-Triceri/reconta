"""Junta o que fontes públicas sabem de um domínio, sem tocar no site dele.

- RDAP: quando o domínio foi registrado e quando vence.
- DNS do Google: IPs, proteção do e-mail, servidores de nomes e quem pode emitir certificado.
- Cert Spotter, ou crt.sh se ele falhar: nomes que já apareceram em certificados.
- RIPEstat: empresa que cuida de cada IP.

Só é usado quando a pessoa clica. Envia apenas o domínio e os IPs públicos dele. As respostas ficam
só na memória.
"""

import datetime
import ipaddress
import re
import urllib.error

import curiosidades
import ip_publico
from comum import HOST, carregar
from leitor_nomes import pista
from rede import baixar

DADOS = carregar("dominio.json")
DNS = "https://dns.google/resolve?name={}&type={}"
CERT_SPOTTER = "https://api.certspotter.com/v1/issuances?domain={}&include_subdomains=true&expand=dns_names"
CRT_SH = "https://crt.sh/?q=%25.{}&output=json"
TIPOS = {"A": 1, "NS": 2, "MX": 15, "TXT": 16, "CAA": 257}  # números dos registros na resposta do DNS
NOERROR, NXDOMAIN = 0, 3
ESPERA, ESPERA_NOMES = 12, 25  # segundos
MAX_IPS = 5
MAX_NO_COMANDO = 5
FALHOU = ip_publico.FALHOU
ERROS = (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError)
FONTES_TEXTO = "RDAP, DNS do Google, Cert Spotter ou crt.sh, e RIPEstat"
_memoria = {}


# ---- Qual domínio investigar ----


def investigavel(nome):
    """Domínio principal, se ele puder existir na internet, ou None. Nomes internos nunca são enviados."""
    nome = (nome or "").lower().rstrip(".")
    final = nome.rsplit(".", 1)[-1]
    if not re.fullmatch(HOST, nome) or final in curiosidades.FINAIS_DE_TESTE | curiosidades.INTERNOS:
        return None
    return curiosidades.principal(nome)


def sozinho(texto):
    """Domínio investigável quando o texto é só um nome ou um endereço de site. Senão, None."""
    m = re.fullmatch(rf"(https?://)?({HOST})\.?(?::\d+)?(/\S*)?", texto.strip())
    if not m or (not m[1] and m[2].lower().rsplit(".", 1)[-1] in DADOS["arquivos"]):
        return None
    return investigavel(m[2])


# ---- Consultas ----


def _dns(nome, tipo):
    """Lista de respostas do DNS, ou None se o nome não existir."""
    dados = baixar(DNS.format(nome, tipo), ESPERA)
    if dados["Status"] == NXDOMAIN:
        return None
    if dados["Status"] != NOERROR:
        raise ValueError("o DNS não conseguiu responder")
    # a resposta também traz os apelidos (CNAME) do caminho, que têm outro número
    return [
        a["data"].replace('" "', "").strip('"') for a in dados.get("Answer", []) if a["type"] == TIPOS[tipo]
    ]


def _registro(dominio):
    """Datas do registro. {} se o final não tiver consulta pública; None se o domínio não existir."""
    try:
        return curiosidades.dados_registro(dominio) or {}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def _enderecos_e_email(dominio):
    """{existe, ips: {ip: nomes que o usam}, mx, spf, dmarc, ns, caa, txt}."""
    principal = _dns(dominio, "A")
    if principal is None:
        return {"existe": False, "ips": {}, "mx": [], "spf": None, "dmarc": None}
    ips = {}
    for nome, achados in ((dominio, principal), ("www", _dns(f"www.{dominio}", "A") or [])):
        for ip in achados:
            ips.setdefault(str(ipaddress.ip_address(ip)), []).append(nome)
    mx = [resposta.split()[-1].rstrip(".").lower() for resposta in _dns(dominio, "MX") or []]
    textos = _dns(dominio, "TXT") or []
    regras = _dns(f"_dmarc.{dominio}", "TXT") or []
    return {
        "existe": True,
        "ips": ips,
        "mx": mx,  # [""] quer dizer que o domínio avisa que não recebe e-mail
        "spf": next((t for t in textos if re.match(r"v=spf1(\s|$)", t, re.I)), None),
        "dmarc": next((t for t in regras if re.match(r"v=DMARC1\b", t, re.I)), None),
        "txt": textos,
        **_quem_cuida(dominio),
    }


def _quem_cuida(dominio):
    """{ns: servidores do DNS, caa: quem pode emitir certificado}. None no que não deu para saber."""
    try:
        servidores = sorted(ns.rstrip(".").lower() for ns in _dns(dominio, "NS") or [])
        regras = _dns(dominio, "CAA") or []
    except ERROS:  # o resto da ficha não depende disso
        return {"ns": None, "caa": None}
    # cada regra vem como: 0 issue "letsencrypt.org". Um ; no lugar do nome quer dizer ninguém
    emissores = [m[1].lower() for x in regras if (m := re.search(r'\bissue(?:wild)?\s+"?([^";\s]*)', x))]
    return {"ns": servidores, "caa": list(dict.fromkeys(emissores))}


def _limpar_nomes(brutos, dominio):
    """Nomes abaixo do domínio, sem repetir e sem o * dos certificados."""
    nomes = {n.strip().lower().removeprefix("*.") for n in brutos}
    return sorted(n for n in nomes if n.endswith(f".{dominio}") and re.fullmatch(HOST, n))


def _nomes(dominio):
    """{nomes, fonte}. O crt.sh só é consultado se o Cert Spotter falhar."""
    try:
        dados = baixar(CERT_SPOTTER.format(dominio), ESPERA_NOMES)
        return {
            "nomes": _limpar_nomes([n for c in dados for n in c["dns_names"]], dominio),
            "fonte": "Cert Spotter",
        }
    except ERROS:
        dados = baixar(CRT_SH.format(dominio), ESPERA_NOMES)
        brutos = [n for c in dados for n in c["name_value"].split("\n")]
        return {"nomes": _limpar_nomes(brutos, dominio), "fonte": "crt.sh"}


FONTES = {"registro": _registro, "dns": _enderecos_e_email, "nomes": _nomes}


def consultar(fonte, dominio):
    """Resposta de uma fonte, ou FALHOU se a consulta não der certo."""
    if (fonte, dominio) not in _memoria:
        try:
            _memoria[fonte, dominio] = FONTES[fonte](dominio)
        except ERROS:
            return FALHOU  # não guarda, para a pessoa poder tentar de novo
    return _memoria[fonte, dominio]


def donos(dns):
    """{ip: empresa, None ou FALHOU} para os primeiros IPs. Um IP interno não é enviado."""
    if dns == FALHOU:
        return {}
    ips = list(dns["ips"])[:MAX_IPS]
    return {
        ip: ip_publico.consultar("rede", ip) if ipaddress.ip_address(ip).is_global else None for ip in ips
    }


# ---- O que as respostas querem dizer ----


def nao_existe(r):
    """Diz se o domínio não existe: sem registro e sem DNS."""
    dns = r.get("dns")
    return isinstance(dns, dict) and not dns["existe"] and r.get("registro", FALHOU) in (None, {})


def falhas(r):
    """Fontes que não responderam."""
    lista = [f for f in FONTES if r.get(f) == FALHOU]
    if FALHOU in (r.get("donos") or {}).values():
        lista.append("donos")
    return lista


def completo(r):
    """Diz se todas as fontes já terminaram, com ou sem resposta."""
    return all(f in r for f in (*FONTES, "donos"))


def separar(nomes, dominio):
    """([(nome, o que sugere)], [outros nomes, sem o domínio])."""
    com_pista, outros = [], []
    for nome in nomes:
        curto = nome.removesuffix(f".{dominio}")
        if sugere := pista(curto):
            com_pista.append((nome, sugere))
        else:
            outros.append(curto)
    return com_pista, outros


def empresa(ip, r):
    """Nome da empresa que cuida do IP, ou uma frase curta dizendo por que ele não aparece."""
    if not ipaddress.ip_address(ip).is_global:
        return "IP interno, não consulto"
    if "donos" not in r:
        return "Consultando…"
    if ip not in r["donos"]:
        return "Não consultado"
    return ip_publico.dono({"rede": r["donos"][ip]})


def cdn(r):
    """Nome da CDN que fica na frente do site, ou None."""
    for rede in (r.get("donos") or {}).values():
        if isinstance(rede, dict) and any(c in rede["dono"].lower() for c in DADOS["cdns"]):
            return rede["dono"]
    return None


def quem_cuida_do_email(dns):
    """Empresa do e-mail, pelo servidor que recebe as mensagens."""
    if not dns["mx"]:
        return "nenhum servidor anunciado"
    servidor = dns["mx"][0]
    if servidor in ("", "."):
        return "não recebe e-mail"
    return next((n for fim, n in DADOS["provedores"].items() if f".{servidor}".endswith(f".{fim}")), servidor)


def protecao(dns):
    """{"spf": (título, texto, classe), "dmarc": (…)}."""
    spf, dmarc = dns["spf"], dns["dmarc"]
    situacao_spf = "falta" if not spf else "aberto" if re.search(r"\s\+?all\b", spf, re.I) else "tem"
    fraco = dmarc and not re.search(r";\s*p\s*=\s*(quarantine|reject)\b", dmarc, re.I)
    situacao_dmarc = "falta" if not dmarc else "observa" if fraco else "tem"
    return {"spf": tuple(DADOS["spf"][situacao_spf]), "dmarc": tuple(DADOS["dmarc"][situacao_dmarc])}


def selo_email(dns):
    """(destaque, legenda, classe) do quadro de e-mail."""
    for sigla, (titulo, _, classe) in reversed(protecao(dns).items()):  # o DMARC é o que mais falta
        if classe == "aviso":
            return "falta" if titulo.endswith("falta") else "fraco", sigla.upper(), "aviso"
    return "ok", "e-mail", "ok"


def linhas(r):
    """Linhas (nome, valor) do resumo, com o que já chegou."""
    lista, registro, dns = [], r.get("registro"), r.get("dns")
    if isinstance(registro, dict) and registro:
        if criado := registro["criado"]:
            anos = curiosidades.anos_desde(criado)
            quando = f", há {anos} ano{'s' if anos > 1 else ''}" if anos else ""
            lista.append(("Registrado", curiosidades.data(criado) + quando))
        if registro["vence"]:
            lista.append(("Vence em", curiosidades.data(registro["vence"])))
    if isinstance(dns, dict) and dns["existe"]:
        lista.append(("Hospedagem", empresa(next(iter(dns["ips"])), r) if dns["ips"] else "nenhum IP no DNS"))
        lista.append(("E-mail", quem_cuida_do_email(dns)))
    if isinstance(registro, dict) and registro:
        lista.append(("DNSSEC", "ligado" if registro["dnssec"] else "desligado"))
    return lista


def comando_sites(dominio, r):
    """Comando que mostra quais nomes têm site no ar, ou None se não houver nomes."""
    nomes = r["nomes"]["nomes"] if isinstance(r.get("nomes"), dict) else []
    if not nomes:
        return None
    com_pista = [n for n, _ in separar(nomes, dominio)[0]]
    www = [f"www.{dominio}"] if f"www.{dominio}" in nomes else []
    escolhidos = list(dict.fromkeys(www + com_pista + nomes))[:MAX_NO_COMANDO]
    return f"httpx-toolkit -u {','.join(escolhidos)}"


def ficha(dominio, r):
    """Texto da ficha inteira, para copiar."""
    partes = [f"Domínio {dominio}"] + [f"{nome}: {valor}" for nome, valor in linhas(r)]
    dns, nomes = r.get("dns"), r.get("nomes")
    if isinstance(dns, dict) and dns["existe"]:
        partes += [f"{ip}: {empresa(ip, r)} ({', '.join(usam)})" for ip, usam in dns["ips"].items()]
        partes += [titulo for titulo, _, _ in protecao(dns).values()]
    if isinstance(nomes, dict):
        com_pista, outros = separar(nomes["nomes"], dominio)
        partes.append(f"Nomes achados: {len(nomes['nomes'])}")
        partes += [f"- {nome} ({sugere})" for nome, sugere in com_pista]
        partes += [f"- {nome}.{dominio}" for nome in outros]
    partes += [f"Não consegui buscar {DADOS['falhas'][f][0]}." for f in falhas(r)]
    return "\n".join([*partes, f"Fontes: {FONTES_TEXTO}, {datetime.date.today():%d/%m/%Y}."])
