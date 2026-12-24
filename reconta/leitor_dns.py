"""Lê resultados das ferramentas de DNS: dig, host, nslookup e dnsrecon.

Cada leitor recebe as linhas do resultado e devolve (blocos, linhas desconhecidas).
Um registro é uma tupla (nome, TTL, tipo, valor).
"""

import re

from comum import HOST, RES, bloco

SEM_RESPOSTA = bloco(
    "mensagem",
    "Sem resposta do DNS",
    "Não consegui falar com o servidor DNS.\nPróximo passo: confira a internet da VM ou tente outro servidor,"
    " como 1.1.1.1.",
    resumo="O DNS não respondeu.",
)
ZONA_RECUSADA = bloco(
    "mensagem",
    "Transferência recusada",
    "O servidor não entregou a cópia da zona. É o comportamento correto e seguro.",
    resumo="O servidor recusou a cópia da zona.",
)
ZONA_ABERTA = bloco(
    "aviso",
    "O DNS entrega a lista completa",
    "O servidor aceitou a transferência de zona: qualquer pessoa pode copiar todos os nomes do domínio.\n"
    "Como corrigir: permita a transferência (AXFR) só para os seus servidores DNS secundários.",
    resumo="O servidor entregou a cópia da zona.",
)
# Frases do host e do nslookup que trazem um registro: (padrão, tipo ou None se for o IP)
FRASES = [
    (r"(\S+) has (?:IPv6 )?address (\S+)$", None),
    (r"(\S+) mail is handled by (.+)$", "MX"),
    (r"(\S+) is an alias for (\S+)$", "CNAME"),
    (r"(\S+) name server (\S+)$", "NS"),
    (r"(\S+) descriptive text (.+)$", "TXT"),
    (r"(\S+) domain name pointer (\S+)$", "PTR"),
    (r"(\S+) has SOA record (.+)$", "SOA"),
    (r"(\S+)\s+canonical name = (\S+)$", "CNAME"),
    (r"(\S+)\s+mail exchanger = (.+)$", "MX"),
    (r"(\S+)\s+nameserver = (\S+)$", "NS"),
    (r"(\S+)\s+text = (.+)$", "TXT"),
    (r"(\S+)\s+name = (\S+)$", "PTR"),
]
ENDERECOS = ("A", "AAAA", "CNAME")
REGISTRO_DNSRECON = re.compile(
    r"(?:\[[*+]\]|\S+ INFO)\s+(SOA|NS(?! Servers)|MX|AAAA|A|CNAME|TXT|SRV|PTR|CAA)\s+(\S+)\s*(.*)$"
)


def tipo_do_ip(ip):
    """AAAA para IPv6, A para IPv4."""
    return "AAAA" if ":" in ip else "A"


def situacao(codigo):
    """Explica o código de resposta do DNS, como NXDOMAIN."""
    titulo, texto = RES["dns_status"].get(codigo, (f"Situação {codigo}", "Código de resposta do DNS."))
    return bloco("mensagem", f"{codigo}: {titulo}", texto, resumo="" if codigo == "NOERROR" else titulo + ".")


def registros(regs):
    """Bloco com os registros encontrados e o que cada tipo significa."""
    if not regs:
        return []
    varios = len({r[0] for r in regs}) > 1 and not any(r[1] for r in regs)
    linhas_txt, tipos = [], []
    for nome, _, tipo, valor in regs[:12]:
        linhas_txt.append((f"{nome}: " if varios else "") + f"{tipo} {valor}".strip())
        if tipo and tipo not in tipos:
            tipos.append(tipo)
    texto = "\n".join(linhas_txt) + (f"\n… e mais {len(regs) - 12}" if len(regs) > 12 else "")
    for t in tipos:
        texto += f"\n{t}: {RES['dns_tipos'].get(t, 'tipo de registro DNS')}."
    if any(r[1] for r in regs):
        texto += "\nO número antes de IN é o TTL: por quantos segundos a resposta pode ser reaproveitada."
    if any("v=spf1" in r[3] for r in regs):
        texto += '\nO texto "v=spf1" diz quais servidores podem enviar e-mail pelo domínio.'
    nome = regs[0][0].rstrip(".")
    if regs[0][2] in ENDERECOS:  # o resumo fala só dos endereços, sem misturar com e-mail e outros
        regs = [r for r in regs if r[2] in ENDERECOS and (r[0].rstrip(".") == nome or "CNAME" in tipos)]
    res = ", ".join(r[3].rstrip(".") for r in regs[:2]) + (
        f" e mais {len(regs) - 2}" if len(regs) > 2 else ""
    )
    return [
        bloco(
            "mensagem",
            "Respostas",
            texto,
            resumo=(
                f"{nome} aponta para {res}." if nome and regs[0][2] in ENDERECOS else f"Resposta: {res}."
            ),
        )
    ]


def dig(linhas, curto):
    """Resultado do dig. curto: o comando usou +short."""
    blocos, desconhecidas, regs = [], [], []
    for linha in linhas:
        if m := re.search(r"status: (\w+)", linha):
            blocos.append(situacao(m.group(1)))
        elif re.search(r"flags:.*ANSWER: 0", linha):
            blocos.append(
                bloco(
                    "mensagem",
                    "ANSWER: 0",
                    "Não veio nenhum registro na resposta.",
                    resumo="A resposta veio vazia.",
                )
            )
        elif m := re.match(r"(\S+)\s+(\d+)\s+IN\s+([A-Z0-9]+)\s+(.+)$", linha):
            regs.append(m.groups())
        elif re.search(r"communications error|no servers could be reached|connection timed out", linha):
            if SEM_RESPOSTA not in blocos:
                blocos.append(SEM_RESPOSTA)
        elif "Transfer failed" in linha:
            blocos.append(ZONA_RECUSADA)
        elif m := re.match(r";; SERVER: ([^#\s]+)", linha):
            blocos.append(
                bloco(
                    "mensagem",
                    f"Quem respondeu: {m.group(1)}",
                    "É o servidor DNS que atendeu a pergunta, não o alvo.",
                )
            )
        elif linha.startswith(";") or not linha:
            continue
        elif curto and re.fullmatch(rf"(?:\d+ )?(?:[\d.]+|[0-9a-fA-F:]+|{HOST}\.?|\".*\")", linha):
            regs.append(("", "", "", linha))
        else:
            desconhecidas.append(linha)
    return blocos + registros(regs), desconhecidas


def frases(linhas):
    """Resultado do host e do nslookup, que respondem com frases em inglês."""
    blocos, desconhecidas, regs, nome = [], [], [], ""
    for linha in linhas:
        achado = next(((m, tipo) for padrao, tipo in FRASES if (m := re.match(padrao, linha))), None)
        if achado:
            m, tipo = achado
            regs.append((m.group(1), "", tipo or tipo_do_ip(m.group(2)), m.group(2).rstrip(".")))
        elif m := re.search(r"(?:not found: \d+\(|can't find \S+: )(\w+)", linha):
            blocos.append(situacao(m.group(1)))
        elif re.search(r"communications error|no servers could be reached|timed out", linha):
            if SEM_RESPOSTA not in blocos:
                blocos.append(SEM_RESPOSTA)
        elif "Transfer failed" in linha:
            blocos.append(ZONA_RECUSADA)
        elif m := re.match(r"Name:\s+(\S+)$", linha):
            nome = m.group(1)
        elif (m := re.match(r"Address:\s+([\w.:]+)$", linha)) and nome:
            regs.append((nome, "", tipo_do_ip(m.group(1)), m.group(1)))
        elif re.match(
            r"(Server|Address|Aliases|Using domain server|Non-authoritative answer|Authoritative answers)\b",
            linha,
        ):
            nome = ""
        else:
            desconhecidas.append(linha)
    return blocos + registros(regs), desconhecidas


def _registro_dnsrecon(tipo, primeiro, resto, dominio):
    """Põe um registro do dnsrecon na ordem (nome, TTL, tipo, valor)."""
    primeiro = primeiro.removeprefix("@.")
    if tipo in ("SOA", "NS", "MX") and primeiro != dominio:  # aqui o nome é a resposta, não a pergunta
        return dominio, "", tipo, f"{primeiro} ({resto})" if resto else primeiro
    if not resto or not re.fullmatch(HOST, primeiro):
        return dominio, "", tipo, f"{primeiro} {resto}".strip()
    return primeiro, "", tipo, resto


def dnsrecon(linhas):
    """Resultado do dnsrecon, nos formatos antigo ([*]) e novo (data e INFO)."""
    blocos, regs, texto = [], [], "\n".join(linhas)
    dominio = re.search(r"(?:against: |for domain: |Transfer for )([\w.-]+?)(?:\.\.\.|\s|$)", texto)
    if "Zone Transfer was successful" in texto:
        blocos.append(ZONA_ABERTA)
    elif re.search(r"Zone Transfer Failed", texto, re.I):
        blocos.append(ZONA_RECUSADA)
    if re.search(r"timeout error occurred|Could not resolve", texto, re.I):
        blocos.append(SEM_RESPOSTA)
    for linha in linhas:
        if not (m := REGISTRO_DNSRECON.match(linha)):
            continue
        registro = _registro_dnsrecon(*m.groups(), dominio.group(1) if dominio else "")
        if registro not in regs:
            regs.append(registro)
    if regs:
        dono = dominio.group(1) if dominio else "este domínio"
        blocos += [{**b, "resumo": f"{len(regs)} registros de DNS de {dono}."} for b in registros(regs)]
    elif not blocos:
        blocos.append(
            bloco(
                "mensagem",
                "Nenhum registro encontrado",
                "O DNS não trouxe nada para este nome.\nPróximo passo: confira a digitação do domínio.",
                resumo="Nenhum registro encontrado.",
            )
        )
    if re.search(r"DNSSEC is not configured|No answer for DNSSEC", texto):
        blocos.append(
            bloco(
                "mensagem",
                "Sem DNSSEC",
                "O domínio não usa assinaturas para proteger o DNS. É comum, e não é uma falha por si só.",
            )
        )
    if re.search(r"Bind Version for", texto):
        blocos.append(
            bloco(
                "mensagem",
                "O servidor mostra a versão do BIND",
                "O programa de DNS revela a própria versão. Quem administra pode esconder isso com a opção"
                " version do BIND.",
            )
        )
    return blocos, []
