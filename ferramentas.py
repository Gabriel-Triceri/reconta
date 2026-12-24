"""Explica comandos e resultados das ferramentas de reconhecimento que não são o nmap."""
import ipaddress
import re

import manual

FERRAMENTAS = {k: v for k, v in manual.FERRAMENTAS.items() if not k.startswith("_")}
RES = manual.FERRAMENTAS["_resultados"]
ORDEM = {None: 0, "passivo": 1, "leve": 2, "ativo": 3}
HOST = r"(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]*[A-Za-z0-9]"
SEGURO = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:/-]*")
EXEMPLO = re.compile(r"[<>\[\]{}]|^(ip|alvo|target|dominio|domínio|domain|site)$", re.I)


def bloco(tipo, titulo, texto="", **extra):
    return {"tipo": tipo, "titulo": titulo, "texto": texto, **extra}


def maior(a, b):
    return a if ORDEM[a] >= ORDEM[b] else b


def nome_oficial(palavra):
    return next((n for n in FERRAMENTAS if n.lower() == palavra.lower()), None)


def opcao_desconhecida(nome, tok):
    """Bloco para uma opção que não está nas explicações em português."""
    original = manual.procurar(nome, tok)
    if original:
        return bloco("parte", tok, f"Ainda não tenho explicação em português. O manual do seu {nome} diz: {original[:300]}", manual=True)
    extra = f" Também não a encontrei na ajuda do seu {nome}. Confira a digitação." if manual.opcoes(nome) else f" Procure com: man {nome}"
    return bloco("parte", tok, "Ainda não conheço esta opção." + extra, desconhecida=True)


def tudo_certo(partes):
    if any(p.get("manual") or p.get("desconhecida") for p in partes):
        return bloco("info", "Conferi só uma parte", "Não achei erros no que conheço, mas há opção que ainda não sei conferir.")
    return bloco("ok", "Não achei erros no comando", "Mesmo assim, confira o alvo antes de rodar.")


def aviso_versao(nome, opcao, apelidos=()):
    if manual.sumiu(nome, opcao, apelidos):
        return [bloco("aviso", f"{opcao} pode ter mudado", f"Não encontrei esta opção na ajuda do {nome} instalado aqui. A sua versão pode ser diferente.")]
    return []


def aviso_instalacao(nome):
    if manual.instalada(nome):
        return []
    return [bloco("info", f"{nome} não está instalado", "Você pode instalar com o comando abaixo.", comando=f"sudo apt install {FERRAMENTAS[nome]['pacote']}")]


# ---------------------------------------------------------------- comandos

def _achar(ops, tok, colado):
    por_nome = {a: n for n, o in ops.items() for a in (n, *o.get("apelidos", []))}
    for t in (tok, "-" + tok if re.match(r"-[^-]", tok) else tok, tok[1:] if tok.startswith("--") else tok):
        if t in por_nome:
            return por_nome[t], None
        nome, igual, valor = t.partition("=")
        if igual and nome in por_nome and ops[por_nome[nome]].get("valor"):
            return por_nome[nome], valor
    if colado and re.match(r"-[A-Za-z].", tok) and tok[:2] in ops and ops[tok[:2]].get("valor"):
        return tok[:2], tok[2:]
    return None


def explicar_comando(nome, toks, sobra, ver_ip):
    """ver_ip(alvo) devolve (parte, avisos) para endereços IP, usando a rede da VM."""
    f = FERRAMENTAS[nome]
    ops, problemas, avisos, partes = f["opcoes"], [], [], [bloco("parte", nome, f["descricao"])]
    nivel, alvos, usadas, i = f["nivel"], [], {}, 0
    while i < len(toks):
        tok = toks[i]
        i += 1
        if nome == "dig" and tok.startswith("@"):
            partes.append(bloco("parte", tok, "Pergunta direto a este servidor DNS, em vez do seu."))
            continue
        if nome == "dig" and tok.upper() in f["tipos"]:
            tipo = tok.upper()
            partes.append(bloco("parte", tok, f["tipos"][tipo]))
            usadas["tipo"] = tipo
            continue
        if not (re.match(r"-\S", tok) or (nome == "dig" and tok.startswith("+"))):
            alvos.append(tok)
            continue
        achada = _achar(ops, tok, f.get("colado") or nome in ("whois", "theHarvester", "dig"))
        if not achada:
            b = opcao_desconhecida(nome, tok)
            if b.get("desconhecida"):
                parecida = next((o for o in ops if o.lower() == tok.lower()), None)
                if parecida:
                    problemas.append(bloco("erro", f"{tok} não existe", f"Você quis dizer {parecida}? Maiúsculas fazem diferença."))
            if manual.pede_valor(nome, tok) and i < len(toks) and not toks[i].startswith("-"):
                b["titulo"] += f" {toks[i]}"
                i += 1
            partes.append(b)
            continue
        op, valor = achada
        o = ops[op]
        if o.get("valor") and valor is None:
            if i < len(toks) and not toks[i].startswith("-"):
                valor = toks[i]
                i += 1
            else:
                problemas.append(bloco("erro", f"Faltou o valor de {tok}", f"Depois de {tok} vem: {o['valor']}."))
        texto = o["texto"]
        if valor is not None and o.get("valores"):
            texto += " " + o["valores"].get(valor, "Este valor não existe.")
        partes.append(bloco("parte", tok if valor is None or "=" in tok or tok.endswith(valor) else f"{tok} {valor}", texto))
        usadas[op] = valor
        nivel = maior(nivel, o.get("nivel"))
        nivel = maior(nivel, o.get("nivel_valor", {}).get(valor))
        if o.get("aviso"):
            avisos.append(bloco("aviso", f"Atenção com {tok}", o["aviso"]))
        avisos += aviso_versao(nome, op, o.get("apelidos", ()))
        if op == "-t" and nome == "dig" and valor:
            usadas["tipo"] = valor.upper()
            partes[-1]["texto"] += " " + f["tipos"].get(valor.upper(), "")
        if o.get("alvo") and valor and o["valor"] != "arquivo":
            alvos.append(("opcao", valor))
    if usadas.get("tipo") == "AXFR":
        nivel = "ativo"
        avisos.insert(0, bloco("aviso", "Transferência de zona", "Pede uma cópia do DNS inteiro. Faça só em domínio seu ou com autorização por escrito."))
    ajuda = any(ops.get(o, {}).get("ajuda") for o in usadas)

    achou_alvo = any(ops.get(o, {}).get("alvo") for o in usadas)
    for a in alvos:
        solto = not isinstance(a, tuple)
        valor = a if solto else a[1]
        if solto and f["alvo"] == "opcao":
            problemas.append(bloco("erro", f"\"{valor}\" ficou solto", f"No {nome}, o domínio vem depois de -d. Exemplo: {f['exemplo']}"))
            continue
        achou_alvo = True
        b, av = _ver_alvo(nome, valor, nivel, ver_ip)
        if solto:
            partes.append(b)
        for x in av:
            (problemas if x["tipo"] == "erro" else avisos).append(x)
    if not ajuda and not achou_alvo:
        if nome == "dig":
            avisos.append(bloco("info", "Sem nome para consultar", "Assim o dig só lista os servidores raiz do DNS."))
        elif not any(p["titulo"].endswith("ficou solto") for p in problemas):
            problemas.append(bloco("erro", "Faltou o alvo", f"Exemplo: {f['exemplo']}"))
    if nome == "theHarvester" and not ajuda and "-b" not in usadas:
        avisos.append(bloco("info", "Escolha a fonte com -b", "Sem isso, algumas versões não pesquisam nada."))
    if sobra:
        partes.append(bloco("parte", sobra, f"Esta parte é do terminal, não do {nome}. Ainda não explico."))
    if ajuda:
        nivel = None
    elif not problemas:
        problemas = [tudo_certo(partes)]
    return {"nivel": nivel, "blocos": problemas + avisos + aviso_instalacao(nome) + partes, "usadas": usadas,
            "alvo": next((a if isinstance(a, str) else a[1] for a in alvos), None)}


def _ver_alvo(nome, alvo, nivel, ver_ip):
    site = nome == "whatweb"
    parte = bloco("parte", alvo, "O site a analisar." if site else "O que você quer consultar.")
    if EXEMPLO.search(alvo):
        return parte, [bloco("erro", "Troque pelo alvo de verdade", f"\"{alvo}\" é só um exemplo.")]
    host = re.sub(r"^\w+://", "", alvo).split("/")[0] if site or "://" in alvo else alvo
    if "://" in alvo and not site:
        return parte, [bloco("erro", f"O {nome} não aceita http://", f"Use só o domínio: {host}")]
    so_host = re.sub(r":\d+$", "", host)
    ip = re.fullmatch(r"[\d.]+(?:/\d+)?", alvo if re.fullmatch(r"[\d./]+", alvo) else so_host)
    if ip:
        if nome in ("subfinder", "theHarvester"):
            return parte, [bloco("erro", "Aqui vai um domínio, não um IP", f"Exemplo: {FERRAMENTAS[nome]['exemplo']}")]
        _, av = ver_ip(ip.group())
        if site:
            if nivel != "ativo":
                av = [a for a in av if "internet" not in a["titulo"]]
            return parte, av
        try:
            priv = ipaddress.ip_network(ip.group(), strict=False).is_private
        except ValueError:
            return parte, [a for a in av if a["tipo"] == "erro"]
        if priv and nome == "whois":
            return parte, [bloco("info", "IP de rede interna", "Endereços internos não têm dono registrado, então o whois não ajuda aqui.")]
        if nome == "dig":
            return parte, [bloco("info", "Consulta de IP", f"Para achar o nome deste IP, use: dig -x {ip.group()}")] if not priv else []
        return parte, []
    if site:
        if nivel == "ativo":
            return parte, [bloco("aviso", "Este site é seu?", "Neste nível, continue só se for seu ou se você tiver autorização por escrito.")]
        return parte, [bloco("info", "Parecido com uma visita comum", "Em sites de outras pessoas, não aumente a intensidade.")]
    if nome == "whois" and alvo.lower().startswith("www."):
        return parte, [bloco("info", "Tire o www", f"O registro é do domínio principal: {alvo[4:]}")]
    if nome != "dig" and "." not in alvo and nome != "theHarvester":
        return parte, [bloco("erro", "Domínio incompleto", "Faltou o final, como .com ou .com.br.")] if not re.match(r"(?i)as\d+$", alvo) else []
    return parte, []


# ---------------------------------------------------------------- resultados

def detectar(linhas):
    """Descobre de qual ferramenta é um resultado, ou None."""
    t = "\n".join(linhas)
    if re.search(r"^(Starting Nmap|Nmap scan report|Nmap done|Note: Host seems down)|^\d+/(tcp|udp|sctp)\s", t, re.M):
        return "nmap"
    if re.search(r"<<>> DiG|^;; (Got answer|ANSWER SECTION|communications error|no servers)|->>HEADER<<-|^; Transfer failed", t, re.M) or \
            re.search(rf"^{HOST}\.\s+\d+\s+IN\s+[A-Z]+\s", t, re.M):
        return "dig"
    if re.search(r"^https?://\S+ \[\d{3}|^WhatWeb report for|^ERROR Opening:", t, re.M):
        return "whatweb"
    if re.search(r"^\[\*\] (Target:|Searching |Hosts found|Emails found|IPs found|No (hosts|emails|IPs) found)|^\[!\] (Source .* skipped|Missing API key)", t, re.M):
        return "theHarvester"
    if re.search(r"^\[(INF|WRN|ERR|FTL)\] .*(subdomain|subfinder|provider)", t, re.M | re.I):
        return "subfinder"
    chaves = {m.lower().strip() for m in re.findall(r"^\s*([A-Za-z][\w /-]*?):\s+\S", t, re.M)}
    if len(chaves & RES["whois"].keys()) >= 2 or re.search(r"^\W*(No match for|NOT FOUND|No Data Found|Domain not found)", t, re.M | re.I):
        return "whois"
    hosts = [l for l in linhas if l]
    if len(hosts) >= 2 and all(re.fullmatch(HOST, h) for h in hosts):
        return "subfinder"
    return None


PRINCIPAIS = ("Apache", "nginx", "Microsoft-IIS", "PHP", "WordPress", "Joomla", "Drupal")


def _whatweb(linhas):
    blocos, desconhecidas, detalhado = [], [], any(l.startswith("WhatWeb report for") for l in linhas)
    for l in linhas:
        if m := re.match(r"(https?://\S+) \[(\d{3})[^\]]*\]\s*(.*)$", l):
            url, cod, itens = m.groups()
        elif m := re.match(r"WhatWeb report for (\S+)", l):
            blocos.append(bloco("secao", f"Site: {m.group(1)}"))
            continue
        elif m := re.match(r"Status\s+:\s+(\d{3})", l):
            blocos.append(bloco("mensagem", f"Resposta {m.group(1)}", RES["http"].get(m.group(1), "Código de resposta do site."), resumo=f"O site respondeu com o código {m.group(1)}."))
            continue
        elif m := re.match(r"Summary\s+:\s+(.*)", l):
            url, cod, itens = None, None, m.group(1)
        elif m := re.match(r"ERROR Opening: (\S+) - (.*)", l):
            motivo = m.group(2)
            t = ("O endereço respondeu, mas nenhum site usa essa porta. Confira a porta." if "refused" in motivo else
                 "O whatweb desistiu de esperar. O site pode estar lento ou fora do ar, mas o próprio whatweb também pode estar lento nesta VM. Teste com o comando sugerido: se ele responder, o problema não é o site." if re.search("expired|timed? ?out", motivo, re.I) else
                 "O nome do site não foi encontrado. Confira a digitação." if re.search("getaddrinfo|resolve|known", motivo) else f"Motivo original: {motivo}")
            blocos.append(bloco("mensagem", "Não consegui abrir o site", t, resumo="O whatweb não conseguiu abrir o site."))
            continue
        else:
            if not detalhado:
                desconhecidas.append(l)
            continue
        if url:
            blocos.append(bloco("secao", f"Site: {url}"))
            blocos.append(bloco("mensagem", f"Resposta {cod}", RES["http"].get(cod, "Código de resposta do site."), resumo=f"O site respondeu com o código {cod}."))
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
            blocos.append(bloco("mensagem", "Tecnologias e dados do site", "\n".join(partes) +
                                "\nAtenção: o site pode esconder ou falsificar a versão.",
                                resumo=f"Usa {', '.join(principais)}." if principais else ""))
        if outros:
            blocos.append(bloco("mensagem", "Outros itens encontrados", ", ".join(outros[:15]) + "\nAinda não explico cada um destes."))
    return blocos, desconhecidas


def _dig(linhas, curto):
    blocos, desconhecidas, regs = [], [], []
    for l in linhas:
        if m := re.search(r"status: (\w+)", l):
            tit, txt = RES["dns_status"].get(m.group(1), (f"Situação {m.group(1)}", "Código de resposta do DNS."))
            blocos.append(bloco("mensagem", f"{m.group(1)}: {tit}", txt, resumo="" if m.group(1) == "NOERROR" else tit + "."))
        elif re.search(r"flags:.*ANSWER: 0", l):
            blocos.append(bloco("mensagem", "ANSWER: 0", "Não veio nenhum registro na resposta.", resumo="A resposta veio vazia."))
        elif m := re.match(r"(\S+)\s+(\d+)\s+IN\s+([A-Z0-9]+)\s+(.+)$", l):
            regs.append(m.groups())
        elif re.search(r"communications error|no servers could be reached|connection timed out", l):
            if not any(b["titulo"] == "Sem resposta do DNS" for b in blocos):
                blocos.append(bloco("mensagem", "Sem resposta do DNS", "O dig não conseguiu falar com o servidor.\nPróximo passo: confira a internet da VM ou tente outro servidor, como @1.1.1.1.", resumo="O DNS não respondeu."))
        elif "Transfer failed" in l:
            blocos.append(bloco("mensagem", "Transferência recusada", "O servidor não entregou a cópia da zona. É o comportamento correto e seguro.", resumo="O servidor recusou a cópia da zona."))
        elif m := re.match(r";; SERVER: ([^#\s]+)", l):
            blocos.append(bloco("mensagem", f"Quem respondeu: {m.group(1)}", "É o servidor DNS que atendeu a pergunta, não o alvo."))
        elif l.startswith(";") or not l:
            continue
        elif curto and re.fullmatch(rf"(?:\d+ )?(?:[\d.]+|[0-9a-fA-F:]+|{HOST}\.?|\".*\")", l):
            regs.append(("", "", "", l))
        else:
            desconhecidas.append(l)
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
            texto += "\nO texto \"v=spf1\" diz quais servidores podem enviar e-mail pelo domínio."
        nome = regs[0][0].rstrip(".")
        res = ", ".join(r[3] for r in regs[:2]) + (f" e mais {len(regs) - 2}" if len(regs) > 2 else "")
        blocos.append(bloco("mensagem", "Respostas", texto, resumo=f"{nome} aponta para {res}." if nome and regs[0][2] in ("A", "AAAA", "CNAME") else f"Resposta: {res}."))
    return blocos, desconhecidas


def _whois(linhas):
    campos, blocos = {}, []
    t = "\n".join(linhas)
    if re.search(r"No match for|NOT FOUND|No Data Found|Domain not found|No entries found", t, re.I):
        return [bloco("mensagem", "Domínio não encontrado", "Não há registro com esse nome. Confira a digitação e use só o domínio principal, sem www.", resumo="Este domínio não tem registro.")], []
    if re.search(r"rate limit|quota exceeded|too many (queries|requests)", t, re.I):
        blocos.append(bloco("mensagem", "Muitas consultas", "O servidor whois limitou você. Espere alguns minutos."))
    if re.search(r"connect: |Connection refused|timed out", t):
        blocos.append(bloco("mensagem", "Sem resposta do servidor whois", "Confira a internet da VM. Algumas redes bloqueiam a porta 43, usada pelo whois.", resumo="O servidor whois não respondeu."))
    for l in linhas:
        if m := re.match(r"\s*([A-Za-z][\w /-]*?):\s+(.+)$", l):
            rot = RES["whois"].get(m.group(1).lower().strip())
            if rot and (v := m.group(2).strip().split(" https://")[0]) not in campos.setdefault(rot, []):
                campos[rot].append(v)
    if campos:
        def data(v):
            return re.sub(r"^(\d{4})(\d\d)(\d\d)\b.*", r"\3/\2/\1", re.sub(r"^(\d{4})-(\d\d)-(\d\d)T.*", r"\3/\2/\1", v))
        texto = "\n".join(f"{r}: {', '.join(data(x) if ' em' in r else x for x in v[:6])}" for r, v in campos.items())
        quem = (campos.get("Domínio") or campos.get("Faixa de IPs") or campos.get("Bloco de IPs") or [""])[0]
        dono = (campos.get("Titular") or campos.get("Organização dona") or [""])[0]
        res = quem + (f", de {dono}" if dono else "") + (f", vence em {data(campos['Vence em'][0])}" if "Vence em" in campos else "")
        blocos.append(bloco("mensagem", "O que o registro mostra", texto + "\nMostrei só os campos mais úteis.", resumo=res.strip(", ") + "." if res else ""))
        if any("clienttransferprohibited" in v.lower() for v in campos.get("Situação", [])):
            blocos.append(bloco("mensagem", "clientTransferProhibited", "É uma trava contra a transferência do domínio sem autorização. É normal e boa."))
    if re.search(r"REDACTED|Privacy|Proxy", t, re.I):
        blocos.append(bloco("mensagem", "Dados do dono escondidos", "O registro usa proteção de privacidade. Isso é comum e não é suspeito."))
    return blocos, []


def _lista_nomes(nomes):
    nomes = list(dict.fromkeys(nomes))
    blocos = [bloco("mensagem", f"{len(nomes)} nome{'s' if len(nomes) > 1 else ''} encontrado{'s' if len(nomes) > 1 else ''}",
                    "\n".join(nomes[:8]) + ("\n…" if len(nomes) > 8 else "") +
                    "\nAtenção: a lista vem de fontes públicas e pode ter nomes que já não existem.",
                    resumo=f"{len(nomes)} nome{'s' if len(nomes) > 1 else ''} em fontes públicas.")]
    pistas = []
    for n in nomes:
        for p in re.split(r"[.-]", n.lower())[:-2]:
            p = p.rstrip("0123456789")
            if p in RES["nomes_atencao"]:
                pistas.append(f"{n}: {RES['nomes_atencao'][p]}")
                break
    if pistas:
        blocos.append(bloco("mensagem", "Nomes que dão pistas", "\n".join(pistas[:8]) + "\nO nome sugere o uso, mas não confirma."))
    return blocos


def _subfinder(linhas):
    blocos, nomes, desconhecidas = [], [], []
    for l in linhas:
        if l == "projectdiscovery.io":                       # letreiro do próprio subfinder
            continue
        if re.fullmatch(HOST, l):
            nomes.append(l)
        elif m := re.search(r"Found (\d+) subdomains? for (\S+)", l):
            if m.group(1) == "0":
                blocos.append(bloco("mensagem", "Nenhum subdomínio encontrado", "As fontes consultadas não conhecem nomes desse domínio.\nPróximo passo: confira a digitação e tente -all.", resumo="Nenhum subdomínio encontrado."))
            elif int(m.group(1)) < 10:
                blocos.append(bloco("mensagem", f"Só {m.group(1)} subdomínio(s)", "Pode ser um domínio pequeno. Outra causa comum: muitas fontes só funcionam com chave gratuita, no arquivo provider-config.yaml."))
        elif "outdated" in l:
            blocos.append(bloco("mensagem", "Versão antiga do subfinder", "Há uma versão mais nova. No Kali, atualize com: sudo apt update && sudo apt install subfinder"))
        elif re.match(r"\[(INF|WRN)\]", l) or "projectdiscovery" in l or not re.search(r"[A-Za-z]{3}", l):
            continue
        else:
            desconhecidas.append(l)
    return blocos + (_lista_nomes(nomes) if nomes else []), desconhecidas


def _harvester(linhas):
    blocos, nomes, emails, ips, puladas, nada = [], [], 0, 0, [], []
    for l in linhas:
        if re.fullmatch(r"\S+@\S+\.\S+", l):
            emails += 1
        elif m := re.fullmatch(rf"({HOST})(?::\s*[\d., ]+)?", l):
            nomes.append(m.group(1))
        elif re.fullmatch(r"[\d.]+", l) and l.count(".") == 3:
            ips += 1
        elif m := re.match(r"\[\*\] No (hosts|emails|IPs|people) found", l):
            nada.append({"hosts": "subdomínios", "emails": "e-mails", "IPs": "IPs", "people": "pessoas"}[m.group(1)])
        elif m := re.match(r"\[!\] (?:Source (\S+) skipped: missing|Missing API key for ([\w ]+))", l):
            puladas.append(m.group(1) or m.group(2))
    if nada:
        lista = ", ".join(nada[:-1]) + (" nem " if len(nada) > 1 else "") + nada[-1]
        blocos.append(bloco("mensagem", f"Não encontrei {lista}", "As fontes escolhidas não tinham isso. Não quer dizer que não existe.\nPróximo passo: tente outra fonte com -b.",
                            resumo="" if nomes or emails or ips else "As fontes escolhidas não acharam nada."))
    if puladas:
        blocos.append(bloco("mensagem", "Fontes puladas", f"{', '.join(puladas[:8])}: precisam de uma chave, que muitas vezes é gratuita. Não é um erro do comando."))
    if nomes:
        blocos += _lista_nomes(nomes)
    if emails:
        blocos.append(bloco("mensagem", f"{emails} e-mail(s) no resultado", "Atenção: são dados pessoais, mesmo sendo públicos. Use só no que o trabalho pede e não compartilhe (LGPD).", resumo=f"{emails} e-mail(s)."))
    if ips:
        blocos.append(bloco("mensagem", f"{ips} IP(s) no resultado", "Atenção: o IP pode ser de um provedor de nuvem, e não do dono do domínio.\nPróximo passo: consulte o dono com whois."))
    return blocos, []


def explicar_resultado(nome, linhas, usadas=None):
    linhas = [manual.SEM_CORES.sub("", l).strip() for l in linhas]
    linhas = [l for l in linhas if l]
    if nome == "whatweb":
        return _whatweb(linhas)
    if nome == "dig":
        return _dig(linhas, "+short" in (usadas or {}))
    return {"whois": _whois, "subfinder": _subfinder, "theHarvester": _harvester}[nome](linhas)


# ---------------------------------------------------------------- próximo comando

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
        if len(s) < 3 and comando not in [x[1] for x in s]:
            s.append((titulo, comando, nivel))
    if nome == "nmap":
        partes = re.split(r"^Nmap scan report for ", t, flags=re.M)
        for p in partes[1:] or [t]:
            m = re.match(r"(?:\S+ \(([\d.]+)\)|(\S+))\s*$", p.split("\n")[0]) if len(partes) > 1 else None
            ip = (m.group(1) or m.group(2)) if m else alvo
            if not ip or not SEGURO.fullmatch(ip):            # o texto vem de fora: nada estranho entra num comando pronto
                continue
            abertas = re.findall(r"^(\d+)/tcp\s+open\s+(\S+)[ \t]*(.*)$", p, re.M)
            sem_versao = [a[0] for a in abertas if not a[2].strip()]
            if sem_versao:
                poe("Descobrir programas e versões", f"nmap -sV -p {','.join(sem_versao[:20])} {ip}", "ativo")
            for porta, serv, _ in abertas:
                if "http" in serv:
                    https = "https" in serv or serv.startswith("ssl")
                    fim = "" if porta == ("443" if https else "80") else f":{porta}"
                    poe(f"Ver as tecnologias do site na porta {porta}", f"whatweb {'https' if https else 'http'}://{ip}{fim}", "leve")
            filtradas = re.findall(r"^(\d+)/tcp\s+filtered\b(.*)$", p, re.M)
            if filtradas and not abertas and not re.search(r"no-response|prohibited|unreach", filtradas[0][1]):
                poe("Ver por que as portas não responderam", f"nmap --reason -p {','.join(f[0] for f in filtradas[:20])} {ip}", "ativo")
            if re.search(r"All \d+ scanned ports|Not shown: 1000", p):
                poe("Testar todas as portas e ver o motivo", f"nmap -p- --reason {ip}", "ativo")
            elif not re.search(r"^\d+/", p, re.M) and "Host is up" in p:
                poe("Ver as portas desta máquina", f"nmap {ip}", "ativo")
        if "Host seems down" in t and alvo and SEGURO.fullmatch(alvo):
            poe("Tentar sem o teste inicial, depois de conferir o IP e a rede", f"nmap -Pn --reason {alvo}", "ativo")
        return s
    t = re.sub(r"^\s*projectdiscovery\.io\s*$", "", t, flags=re.M)
    nomes = [n.rstrip(".") for n in re.findall(rf"^({HOST})\.?(?=$|:|\s+\d+\s+IN)", t, re.M)]
    if nome in ("subfinder", "theHarvester") and nomes:
        poe("Ver se um dos nomes existe hoje", f"dig +short {nomes[0]}", "leve")
        poe("Ver as tecnologias desse site", f"whatweb {nomes[0]}", "leve")
    elif nome == "whois":
        m = re.search(r"^\s*domain(?: name)?:\s+(\S+)", t, re.M | re.I)
        if m and re.fullmatch(HOST, m.group(1)):
            d = m.group(1).lower()
            poe("Ver os servidores de e-mail", f"dig MX {d}", "leve")
            poe("Procurar subdomínios", f"subfinder -d {d}", "passivo")
    elif nome == "dig":
        ips = re.findall(r"\sIN\s+A\s+([\d.]+)", t)
        if ips and _interno(ips[0]) is False:
            poe("Ver de quem é este IP", f"whois {ips[0]}", "passivo")
        if nomes and "NXDOMAIN" not in t:
            poe("Ver as tecnologias do site", f"whatweb {nomes[0]}", "leve")
    elif nome == "whatweb":
        m = re.search(r"^ERROR Opening: (https?://\S+) -", t, re.M)
        if m and SEGURO.fullmatch(m.group(1)):
            poe("Testar se o site responde", f"curl -I -m 10 {m.group(1)}", "leve")
        m = re.search(r"\bIP\[([\d.]+)\]|^IP\s+:\s+([\d.]+)", t, re.M)
        ip = m and (m.group(1) or m.group(2))
        if ip and _interno(ip):
            poe("Ver as outras portas desta máquina", f"nmap -sV {ip}", "ativo")
        elif ip and _interno(ip) is False:
            poe("Ver de quem é este IP", f"whois {ip}", "passivo")
    return s


def defesa(nome, usadas=()):
    d = FERRAMENTAS[nome]["defesa"]
    extra = [d["opcoes"][o] for o in usadas if o in d.get("opcoes", {})]
    return bloco("defesa", "Visão de defesa", "Como aparece: " + " ".join([d["aparece"], *extra]) + "\nComo se proteger: " + d["proteger"])
