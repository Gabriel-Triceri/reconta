"""Explica comandos das ferramentas de reconhecimento que não são o nmap."""

import ipaddress
import re

import manual
import ritmo
from comum import FERRAMENTAS, bloco, maior

EXEMPLO = re.compile(r"[<>\[\]{}]|^(ip|alvo|target|dominio|domínio|domain|site)$", re.I)


def opcao_desconhecida(nome, tok):
    """Bloco para uma opção que não está nas explicações em português."""
    original = manual.procurar(nome, tok)
    if original:
        return bloco(
            "parte",
            tok,
            f"Ainda não tenho explicação em português. O manual do seu {nome} diz: {original[:300]}",
            manual=True,
        )
    extra = (
        f" Também não a encontrei na ajuda do seu {nome}. Confira a digitação."
        if manual.opcoes(nome)
        else f" Procure com: man {nome}"
    )
    return bloco("parte", tok, "Ainda não conheço esta opção." + extra, desconhecida=True)


def tudo_certo(partes):
    """Bloco para quando nenhum erro foi achado, sem prometer mais do que foi conferido."""
    if any(p.get("manual") or p.get("desconhecida") for p in partes):
        return bloco(
            "info",
            "Conferi só uma parte",
            "Não achei erros no que conheço, mas há opção que ainda não sei conferir.",
        )
    return bloco("ok", "Não achei erros no comando", "Mesmo assim, confira o alvo antes de rodar.")


def aviso_versao(nome, opcao, apelidos=()):
    """Avisa se a ajuda instalada não cita uma opção que deveria citar."""
    if manual.sumiu(nome, opcao, apelidos):
        return [
            bloco(
                "aviso",
                f"{opcao} pode ter mudado",
                f"Não encontrei esta opção na ajuda do {nome} instalado aqui. A sua versão pode ser"
                " diferente.",
            )
        ]
    return []


def aviso_instalacao(nome):
    """Avisa se a ferramenta não está instalada e mostra como instalar."""
    if manual.instalada(nome):
        return []
    return [
        bloco(
            "info",
            f"{nome} não está instalado",
            "Você pode instalar com o comando abaixo.",
            comando=f"sudo apt install {FERRAMENTAS[nome]['pacote']}",
        )
    ]


def achar(ops, tok, colado):
    """Devolve (opção, valor colado ou None), ou None se for desconhecida."""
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


def explicar_comando(nome, cabeca, toks, ver_ip):
    """Explica um comando. cabeca é o que vem antes das opções, como ["sudo", "arp-scan"].

    ver_ip(alvo) devolve (parte, avisos) para endereços IP, usando a rede da VM.
    """
    f = FERRAMENTAS[nome]
    ops, problemas, avisos, partes = f["opcoes"], [], [], [bloco("parte", nome, f["descricao"])]
    nivel, alvos, usadas, itens, i = f["nivel"], [], {}, [], 0
    tipos = FERRAMENTAS["dig"]["tipos"]
    while i < len(toks):
        tok, comeco = toks[i], i
        i += 1
        if nome == "dig" and tok.startswith("@"):
            partes.append(bloco("parte", tok, "Pergunta direto a este servidor DNS, em vez do seu."))
            continue
        if nome == "dig" and (tok.upper() in tipos or re.fullmatch(r"(?i)TYPE\d+", tok)):
            tipo = tok.upper()
            partes.append(bloco("parte", tok, tipos.get(tipo, "Escolhe o tipo de registro pelo número.")))
            usadas["tipo"] = tipo
            continue
        if not (re.match(r"-\S", tok) or (nome == "dig" and tok.startswith("+"))):
            if f.get("dns") and nome != "dig" and alvos:
                partes.append(bloco("parte", tok, "Pergunta a este servidor DNS, em vez do seu."))
            else:
                alvos.append(tok)
            continue
        achada = achar(ops, tok, f.get("colado"))
        if not achada:
            b = opcao_desconhecida(nome, tok)
            if b.get("desconhecida"):
                parecida = next((o for o in ops if o.lower() == tok.lower()), None)
                if parecida:
                    problemas.append(
                        bloco(
                            "erro",
                            f"{tok} não existe",
                            f"Você quis dizer {parecida}? Maiúsculas fazem diferença.",
                        )
                    )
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
                problemas.append(
                    bloco("erro", f"Faltou o valor de {tok}", f"Depois de {tok} vem: {o['valor']}.")
                )
        texto = o["texto"]
        if valor is not None and o.get("valores"):
            escolhidos = valor.split(",") if o.get("lista") else [valor]
            texto += " " + " ".join(o["valores"].get(v, "Este valor não existe.") for v in escolhidos)
            for v in escolhidos:
                nivel = maior(nivel, o.get("nivel_valor", {}).get(v))
        partes.append(
            bloco(
                "parte",
                tok if valor is None or "=" in tok or tok.endswith(valor) else f"{tok} {valor}",
                texto,
            )
        )
        usadas[op] = valor
        itens.append(([op], toks[comeco:i]))
        nivel = maior(nivel, o.get("nivel"))
        if o.get("aviso"):
            avisos.append(bloco("aviso", f"Atenção com {tok}", o["aviso"]))
        avisos += aviso_versao(nome, op, o.get("apelidos", ()))
        if o.get("tipo_dns") and valor:
            usadas["tipo"] = valor.upper()
            partes[-1]["texto"] += " " + tipos.get(valor.upper(), "")
        if o.get("alvo") and valor and o["valor"] not in ("arquivo", "faixa"):
            alvos.append(("opcao", valor))
    if f.get("atencao"):
        avisos.insert(0, bloco("aviso", *f["atencao"]))
    if usadas.get("tipo") == "AXFR":
        nivel = "ativo"
        avisos.insert(
            0,
            bloco(
                "aviso",
                "Transferência de zona",
                "Pede uma cópia do DNS inteiro. Faça só em domínio seu ou com autorização por escrito.",
            ),
        )
    ajuda = any(ops.get(o, {}).get("ajuda") for o in usadas)

    achou_alvo = any(ops.get(o, {}).get("alvo") for o in usadas)
    for a in alvos:
        solto = not isinstance(a, tuple)
        valor = a if solto else a[1]
        if solto and f["alvo"] == "opcao":
            problemas.append(
                bloco(
                    "erro",
                    f'"{valor}" ficou solto',
                    f"No {nome}, o domínio vem depois de -d. Exemplo: {f['exemplo']}",
                )
            )
            continue
        achou_alvo = True
        b, av = _ver_alvo(nome, valor, nivel, ver_ip)
        if solto:
            partes.append(b)
        for x in av:
            if x["titulo"] == "Consulta de IP" and "-x" in usadas:
                continue  # já está fazendo a consulta reversa
            (problemas if x["tipo"] == "erro" else avisos).append(x)
    if not ajuda and not achou_alvo:
        if nome == "nslookup":
            avisos.append(
                bloco(
                    "info",
                    "Modo interativo",
                    "Sem um nome, o nslookup fica esperando perguntas. Para sair, digite exit.",
                )
            )
        elif nome == "dig":
            avisos.append(
                bloco("info", "Sem nome para consultar", "Assim o dig só lista os servidores raiz do DNS.")
            )
        elif not any(p["titulo"].endswith("ficou solto") for p in problemas):
            problemas.append(bloco("erro", "Faltou o alvo", f"Exemplo: {f['exemplo']}"))
    if nome == "theHarvester" and not ajuda and "-b" not in usadas:
        avisos.append(
            bloco("info", "Escolha a fonte com -b", "Sem isso, algumas versões não pesquisam nada.")
        )
    if f.get("root") and not ajuda and "sudo" not in cabeca:
        avisos.append(
            bloco(
                "info",
                "Precisa de administrador",
                f"O {nome} envia pacotes especiais. Rode com sudo no começo.",
            )
        )
    leve = None
    if ajuda:
        nivel, avisos = None, [a for a in avisos if a["tipo"] != "aviso"]
    else:
        lentos, leve = ritmo.avaliar_outra(
            nome, cabeca, usadas, itens, [a for a in alvos if isinstance(a, str)]
        )
        avisos = lentos + avisos
    if not ajuda and not problemas:
        problemas = [tudo_certo(partes)]
    return {
        "nivel": nivel,
        "blocos": problemas + avisos + aviso_instalacao(nome) + partes,
        "usadas": usadas,
        "leve": leve,
        "alvo": next((a if isinstance(a, str) else a[1] for a in alvos), None),
    }


def _ver_alvo(nome, alvo, nivel, ver_ip):
    """Confere o alvo e devolve (parte, avisos)."""
    f = FERRAMENTAS[nome]
    if f["alvo"] == "rede":
        primeiro, faixa, _ = alvo.partition("-")
        parte, avisos = ver_ip(primeiro)
        return (bloco("parte", alvo, "O alvo: uma faixa de endereços") if faixa else parte), avisos
    site = f["alvo"] == "site"
    parte = bloco("parte", alvo, "O site a analisar." if site else "O que você quer consultar.")
    if EXEMPLO.search(alvo):
        return parte, [bloco("erro", "Troque pelo alvo de verdade", f'"{alvo}" é só um exemplo.')]
    host = re.sub(r"^\w+://", "", alvo).split("/")[0] if site or "://" in alvo else alvo
    if "://" in alvo and not site:
        return parte, [bloco("erro", f"O {nome} não aceita http://", f"Use só o domínio: {host}")]
    so_host = re.sub(r":\d+$", "", host)
    ip = re.fullmatch(r"[\d.]+(?:/\d+)?", alvo if re.fullmatch(r"[\d./]+", alvo) else so_host)
    if ip:
        if f["alvo"] == "opcao":
            return parte, [
                bloco("erro", "Aqui vai um domínio, não um IP", f"Exemplo: {FERRAMENTAS[nome]['exemplo']}")
            ]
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
            return parte, [
                bloco(
                    "info",
                    "IP de rede interna",
                    "Endereços internos não têm dono registrado, então o whois não ajuda aqui.",
                )
            ]
        if nome == "dig":
            return parte, (
                [bloco("info", "Consulta de IP", f"Para achar o nome deste IP, use: dig -x {ip.group()}")]
                if not priv
                else []
            )
        return parte, []
    if site:
        if so_host == "localhost":
            return parte, []
        if nivel == "ativo":
            return parte, [
                bloco(
                    "aviso",
                    "Este site é seu?",
                    "Neste nível, continue só se for seu ou se você tiver autorização por escrito.",
                )
            ]
        return parte, [
            bloco(
                "info",
                "Parecido com uma visita comum",
                "Em sites de outras pessoas, não aumente a intensidade.",
            )
        ]
    if nome == "whois" and alvo.lower().startswith("www."):
        return parte, [bloco("info", "Tire o www", f"O registro é do domínio principal: {alvo[4:]}")]
    if not f.get("dns") and "." not in alvo and nome != "theHarvester":
        return parte, (
            [bloco("erro", "Domínio incompleto", "Faltou o final, como .com ou .com.br.")]
            if not re.match(r"(?i)as\d+$", alvo)
            else []
        )
    return parte, []
