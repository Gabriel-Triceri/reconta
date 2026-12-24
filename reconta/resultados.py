"""Explica resultados das ferramentas de reconhecimento que não são o nmap."""

import re

from comum import HOST, RES, SEM_CORES, bloco

PRINCIPAIS = ("Apache", "nginx", "Microsoft-IIS", "PHP", "WordPress", "Joomla", "Drupal")


def detectar(linhas):
    """Descobre de qual ferramenta é um resultado, ou None."""
    t = "\n".join(linhas)
    if re.search(
        r"^(Starting Nmap|Nmap scan report|Nmap done|Note: Host seems down)|^\d+/(tcp|udp|sctp)\s", t, re.M
    ):
        return "nmap"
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
        r" (Source .* skipped|Missing API key)",
        t,
        re.M,
    ):
        return "theHarvester"
    if re.search(r"^\[(INF|WRN|ERR|FTL)\] .*(subdomain|subfinder|provider)", t, re.M | re.I):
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


def _whatweb(linhas):
    blocos, desconhecidas, detalhado = [], [], any(linha.startswith("WhatWeb report for") for linha in linhas)
    for linha in linhas:
        if m := re.match(r"(https?://\S+) \[(\d{3})[^\]]*\]\s*(.*)$", linha):
            url, cod, itens = m.groups()
        elif m := re.match(r"WhatWeb report for (\S+)", linha):
            blocos.append(bloco("secao", f"Site: {m.group(1)}"))
            continue
        elif m := re.match(r"Status\s+:\s+(\d{3})", linha):
            blocos.append(
                bloco(
                    "mensagem",
                    f"Resposta {m.group(1)}",
                    RES["http"].get(m.group(1), "Código de resposta do site."),
                    resumo=f"O site respondeu com o código {m.group(1)}.",
                )
            )
            continue
        elif m := re.match(r"Summary\s+:\s+(.*)", linha):
            url, cod, itens = None, None, m.group(1)
        elif m := re.match(r"ERROR Opening: (\S+) - (.*)", linha):
            motivo = m.group(2)
            t = (
                "O endereço respondeu, mas nenhum site usa essa porta. Confira a porta."
                if "refused" in motivo
                else (
                    "O whatweb desistiu de esperar. O site pode estar lento ou fora do ar, mas o próprio"
                    " whatweb também pode estar lento nesta VM. Teste com o comando sugerido: se ele"
                    " responder, o problema não é o site."
                    if re.search("expired|timed? ?out", motivo, re.I)
                    else (
                        "O nome do site não foi encontrado. Confira a digitação."
                        if re.search("getaddrinfo|resolve|known", motivo)
                        else f"Motivo original: {motivo}"
                    )
                )
            )
            blocos.append(
                bloco(
                    "mensagem", "Não consegui abrir o site", t, resumo="O whatweb não conseguiu abrir o site."
                )
            )
            continue
        else:
            if not detalhado:
                desconhecidas.append(linha)
            continue
        if url:
            blocos.append(bloco("secao", f"Site: {url}"))
            blocos.append(
                bloco(
                    "mensagem",
                    f"Resposta {cod}",
                    RES["http"].get(cod, "Código de resposta do site."),
                    resumo=f"O site respondeu com o código {cod}.",
                )
            )
        partes, outros, principais = [], [], []
        for nome, valores in re.findall(r"([A-Za-z][\w .:+/-]*?)((?:\[[^\[\]]*\])*)(?:,\s|$)", itens):
            valor = ", ".join(v for v in re.findall(r"\[([^\[\]]*)\]", valores) if v)
            if nome == "Email" and valor:
                valor = f"{len(valor.split(','))} encontrado(s)"
            if nome in PRINCIPAIS:
                principais.append(f"{nome} {valor}".strip())
            if nome in RES["whatweb"]:
                partes.append(f"{nome}{' ' + valor if valor else ''}: {RES['whatweb'][nome]}")
            else:
                outros.append(nome + (f" {valor}" if valor else ""))
        if partes:
            blocos.append(
                bloco(
                    "mensagem",
                    "Tecnologias e dados do site",
                    "\n".join(partes) + "\nAtenção: o site pode esconder ou falsificar a versão.",
                    resumo=f"Usa {', '.join(principais)}." if principais else "",
                )
            )
        if outros:
            blocos.append(
                bloco(
                    "mensagem",
                    "Outros itens encontrados",
                    ", ".join(outros[:15]) + "\nAinda não explico cada um destes.",
                )
            )
    return blocos, desconhecidas


def _dig(linhas, curto):
    blocos, desconhecidas, regs = [], [], []
    for linha in linhas:
        if m := re.search(r"status: (\w+)", linha):
            tit, txt = RES["dns_status"].get(
                m.group(1), (f"Situação {m.group(1)}", "Código de resposta do DNS.")
            )
            blocos.append(
                bloco(
                    "mensagem",
                    f"{m.group(1)}: {tit}",
                    txt,
                    resumo="" if m.group(1) == "NOERROR" else tit + ".",
                )
            )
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
            if not any(b["titulo"] == "Sem resposta do DNS" for b in blocos):
                blocos.append(
                    bloco(
                        "mensagem",
                        "Sem resposta do DNS",
                        "O dig não conseguiu falar com o servidor.\nPróximo passo: confira a internet da VM"
                        " ou tente outro servidor, como @1.1.1.1.",
                        resumo="O DNS não respondeu.",
                    )
                )
        elif "Transfer failed" in linha:
            blocos.append(
                bloco(
                    "mensagem",
                    "Transferência recusada",
                    "O servidor não entregou a cópia da zona. É o comportamento correto e seguro.",
                    resumo="O servidor recusou a cópia da zona.",
                )
            )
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
    if regs:
        linhas_txt, tipos = [], []
        for _, _, tipo, valor in regs[:12]:
            linhas_txt.append(f"{tipo} {valor}".strip())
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
        res = ", ".join(r[3] for r in regs[:2]) + (f" e mais {len(regs) - 2}" if len(regs) > 2 else "")
        blocos.append(
            bloco(
                "mensagem",
                "Respostas",
                texto,
                resumo=(
                    f"{nome} aponta para {res}."
                    if nome and regs[0][2] in ("A", "AAAA", "CNAME")
                    else f"Resposta: {res}."
                ),
            )
        )
    return blocos, desconhecidas


def _whois(linhas):
    campos, blocos = {}, []
    t = "\n".join(linhas)
    if re.search(r"No match for|NOT FOUND|No Data Found|Domain not found|No entries found", t, re.I):
        return [
            bloco(
                "mensagem",
                "Domínio não encontrado",
                "Não há registro com esse nome. Confira a digitação e use só o domínio principal, sem www.",
                resumo="Este domínio não tem registro.",
            )
        ], []
    if re.search(r"rate limit|quota exceeded|too many (queries|requests)", t, re.I):
        blocos.append(
            bloco("mensagem", "Muitas consultas", "O servidor whois limitou você. Espere alguns minutos.")
        )
    if re.search(r"connect: |Connection refused|timed out", t):
        blocos.append(
            bloco(
                "mensagem",
                "Sem resposta do servidor whois",
                "Confira a internet da VM. Algumas redes bloqueiam a porta 43, usada pelo whois.",
                resumo="O servidor whois não respondeu.",
            )
        )
    for linha in linhas:
        if m := re.match(r"\s*([A-Za-z][\w /-]*?):\s+(.+)$", linha):
            rot = RES["whois"].get(m.group(1).lower().strip())
            if rot and (v := m.group(2).strip().split(" https://")[0]) not in campos.setdefault(rot, []):
                campos[rot].append(v)
    if campos:

        def data(v):
            return re.sub(
                r"^(\d{4})(\d\d)(\d\d)\b.*", r"\3/\2/\1", re.sub(r"^(\d{4})-(\d\d)-(\d\d)T.*", r"\3/\2/\1", v)
            )

        texto = "\n".join(
            f"{r}: {', '.join(data(x) if ' em' in r else x for x in v[:6])}" for r, v in campos.items()
        )
        quem = (campos.get("Domínio") or campos.get("Faixa de IPs") or campos.get("Bloco de IPs") or [""])[0]
        dono = (campos.get("Titular") or campos.get("Organização dona") or [""])[0]
        res = (
            quem
            + (f", de {dono}" if dono else "")
            + (f", vence em {data(campos['Vence em'][0])}" if "Vence em" in campos else "")
        )
        blocos.append(
            bloco(
                "mensagem",
                "O que o registro mostra",
                texto + "\nMostrei só os campos mais úteis.",
                resumo=res.strip(", ") + "." if res else "",
            )
        )
        if any("clienttransferprohibited" in v.lower() for v in campos.get("Situação", [])):
            blocos.append(
                bloco(
                    "mensagem",
                    "clientTransferProhibited",
                    "É uma trava contra a transferência do domínio sem autorização. É normal e boa.",
                )
            )
    if re.search(r"REDACTED|Privacy|Proxy", t, re.I):
        blocos.append(
            bloco(
                "mensagem",
                "Dados do dono escondidos",
                "O registro usa proteção de privacidade. Isso é comum e não é suspeito.",
            )
        )
    return blocos, []


def _lista_nomes(nomes):
    nomes = list(dict.fromkeys(nomes))
    blocos = [
        bloco(
            "mensagem",
            f"{len(nomes)} nome{'s' if len(nomes) > 1 else ''} encontrado{'s' if len(nomes) > 1 else ''}",
            "\n".join(nomes[:8])
            + ("\n…" if len(nomes) > 8 else "")
            + "\nAtenção: a lista vem de fontes públicas e pode ter nomes que já não existem.",
            resumo=f"{len(nomes)} nome{'s' if len(nomes) > 1 else ''} em fontes públicas.",
        )
    ]
    pistas = []
    for n in nomes:
        for p in re.split(r"[.-]", n.lower())[:-2]:
            p = p.rstrip("0123456789")
            if p in RES["nomes_atencao"]:
                pistas.append(f"{n}: {RES['nomes_atencao'][p]}")
                break
    if pistas:
        blocos.append(
            bloco(
                "mensagem",
                "Nomes que dão pistas",
                "\n".join(pistas[:8]) + "\nO nome sugere o uso, mas não confirma.",
            )
        )
    return blocos


def _subfinder(linhas):
    blocos, nomes, desconhecidas = [], [], []
    for linha in linhas:
        if linha == "projectdiscovery.io":  # letreiro do próprio subfinder
            continue
        if re.fullmatch(HOST, linha):
            nomes.append(linha)
        elif m := re.search(r"Found (\d+) subdomains? for (\S+)", linha):
            if m.group(1) == "0":
                blocos.append(
                    bloco(
                        "mensagem",
                        "Nenhum subdomínio encontrado",
                        "As fontes consultadas não conhecem nomes desse domínio.\nPróximo passo: confira a"
                        " digitação e tente -all.",
                        resumo="Nenhum subdomínio encontrado.",
                    )
                )
            elif int(m.group(1)) < 10:
                blocos.append(
                    bloco(
                        "mensagem",
                        f"Só {m.group(1)} subdomínio(s)",
                        "Pode ser um domínio pequeno. Outra causa comum: muitas fontes só funcionam com chave"
                        " gratuita, no arquivo provider-config.yaml.",
                    )
                )
        elif "outdated" in linha:
            blocos.append(
                bloco(
                    "mensagem",
                    "Versão antiga do subfinder",
                    "Há uma versão mais nova. No Kali, atualize com: sudo apt update && sudo apt install"
                    " subfinder",
                )
            )
        elif (
            re.match(r"\[(INF|WRN)\]", linha)
            or "projectdiscovery" in linha
            or not re.search(r"[A-Za-z]{3}", linha)
        ):
            continue
        else:
            desconhecidas.append(linha)
    return blocos + (_lista_nomes(nomes) if nomes else []), desconhecidas


def _harvester(linhas):
    blocos, nomes, emails, ips, puladas, nada = [], [], 0, 0, [], []
    for linha in linhas:
        if re.fullmatch(r"\S+@\S+\.\S+", linha):
            emails += 1
        elif m := re.fullmatch(rf"({HOST})(?::\s*[\d., ]+)?", linha):
            nomes.append(m.group(1))
        elif re.fullmatch(r"[\d.]+", linha) and linha.count(".") == 3:
            ips += 1
        elif m := re.match(r"\[\*\] No (hosts|emails|IPs|people) found", linha):
            nada.append(
                {"hosts": "subdomínios", "emails": "e-mails", "IPs": "IPs", "people": "pessoas"}[m.group(1)]
            )
        elif m := re.match(r"\[!\] (?:Source (\S+) skipped: missing|Missing API key for ([\w ]+))", linha):
            puladas.append(m.group(1) or m.group(2))
    if nada:
        lista = ", ".join(nada[:-1]) + (" nem " if len(nada) > 1 else "") + nada[-1]
        blocos.append(
            bloco(
                "mensagem",
                f"Não encontrei {lista}",
                "As fontes escolhidas não tinham isso. Não quer dizer que não existe.\nPróximo passo: tente"
                " outra fonte com -b.",
                resumo="" if nomes or emails or ips else "As fontes escolhidas não acharam nada.",
            )
        )
    if puladas:
        blocos.append(
            bloco(
                "mensagem",
                "Fontes puladas",
                f"{', '.join(puladas[:8])}: precisam de uma chave, que muitas vezes é gratuita. Não é um erro"
                " do comando.",
            )
        )
    if nomes:
        blocos += _lista_nomes(nomes)
    if emails:
        blocos.append(
            bloco(
                "mensagem",
                f"{emails} e-mail(s) no resultado",
                "Atenção: são dados pessoais, mesmo sendo públicos. Use só no que o trabalho pede e não"
                " compartilhe (LGPD).",
                resumo=f"{emails} e-mail(s).",
            )
        )
    if ips:
        blocos.append(
            bloco(
                "mensagem",
                f"{ips} IP(s) no resultado",
                "Atenção: o IP pode ser de um provedor de nuvem, e não do dono do domínio.\nPróximo passo:"
                " consulte o dono com whois.",
            )
        )
    return blocos, []


def explicar_resultado(nome, linhas, usadas=None):
    """Explica o resultado de uma ferramenta. Devolve (blocos, linhas desconhecidas)."""
    linhas = [SEM_CORES.sub("", linha).strip() for linha in linhas]
    linhas = [linha for linha in linhas if linha]
    if nome == "whatweb":
        return _whatweb(linhas)
    if nome == "dig":
        return _dig(linhas, "+short" in (usadas or {}))
    return {"whois": _whois, "subfinder": _subfinder, "theHarvester": _harvester}[nome](linhas)
