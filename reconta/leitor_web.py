"""Lê resultados que falam de sites: whatweb, wafw00f e sslscan.

Cada leitor recebe as linhas do resultado e devolve (blocos, linhas desconhecidas).
"""

import datetime
import re

from comum import RES, bloco

PRINCIPAIS = ("Apache", "nginx", "Microsoft-IIS", "PHP", "WordPress", "Joomla", "Drupal")
MESES = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
ANTIGOS = ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")
CIFRA_FRACA = re.compile(r"RC4|3DES|DES-CBC|NULL|EXP-|ADH|AECDH|MD5")


def whatweb(linhas):
    """Resultado do whatweb, nos formatos curto e detalhado."""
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


def wafw00f(linhas):
    """Resultado do wafw00f. O desenho do começo é ignorado."""
    blocos, texto = [], "\n".join(linhas)
    for m in re.finditer(r"The site (\S+) is behind (.+?) WAF\.", texto):
        waf = re.sub(r"\s*\(.*?\)", "", m.group(2))
        blocos.append(
            bloco(
                "mensagem",
                f"Protegido por {waf}",
                "Há um firewall de aplicação (WAF) entre você e o site. Ele filtra pedidos"
                " suspeitos.\nAtenção: outras ferramentas podem mostrar o WAF, e não o servidor de"
                " verdade.\nPróximo passo: anote o nome dele. Bloqueios em outros testes podem vir daí.",
                resumo=f"O site usa um WAF: {waf}.",
            )
        )
    if "seems to be behind a WAF" in texto:
        blocos.append(
            bloco(
                "mensagem",
                "Parece haver um WAF",
                "O site reagiu diferente a pedidos suspeitos, mas o programa não reconheceu qual é o"
                " produto.",
                resumo="Parece haver um WAF, sem nome conhecido.",
            )
        )
    if "No WAF detected" in texto:
        blocos.append(
            bloco(
                "mensagem",
                "Nenhum WAF identificado",
                "O site não reagiu como se tivesse um firewall de aplicação.\nAtenção: não prova que não"
                " existe. Ele pode estar só observando ou ser desconhecido pelo programa.",
                resumo="Nenhum WAF identificado.",
            )
        )
    if re.search(r"appears to be down|Something went wrong", texto):
        blocos.append(
            bloco(
                "mensagem",
                "Não consegui abrir o site",
                "O endereço não respondeu. Confira o nome, a porta e se é http ou https.",
                resumo="O wafw00f não conseguiu abrir o site.",
            )
        )
    return blocos, []


def _certificado(texto):
    """Bloco com dono, emissor e validade do certificado, ou None."""
    campos = {k: v.strip() for k, v in re.findall(r"^(Subject|Issuer|Not valid after):\s+(.+)$", texto, re.M)}
    if not campos:
        return None
    dono, emissor = campos.get("Subject", ""), campos.get("Issuer", "")
    partes = [f"Site: {dono}" if dono else "", f"Emitido por: {emissor}" if emissor else ""]
    m = re.match(r"(\w{3})\s+(\d{1,2}) [\d:]+ (\d{4})", campos.get("Not valid after", ""))
    vencido = False
    if m and m.group(1) in MESES:
        dia, mes, ano = int(m.group(2)), MESES.index(m.group(1)) + 1, int(m.group(3))
        partes.append(f"Vale até: {dia:02}/{mes:02}/{ano}")
        vencido = (ano, mes, dia) < datetime.date.today().timetuple()[:3]
    if vencido:
        partes.append(
            "Atenção: o certificado venceu. O navegador vai mostrar um alerta.\nComo corrigir: renove o"
            " certificado."
        )
    if dono and dono == emissor:
        partes.append(
            "Atenção: o próprio site emitiu o certificado (autoassinado). É comum em laboratório, mas o"
            " navegador não confia nele."
        )
    return bloco(
        "mensagem",
        "Certificado",
        "\n".join(p for p in partes if p),
        resumo="O certificado venceu." if vencido else "",
    )


def sslscan(linhas):
    """Resultado do sslscan: protocolos, cifras fracas, Heartbleed e certificado."""
    texto = "\n".join(linhas)
    if re.search(r"^ERROR: Could not", texto, re.M) or not re.search(r"^(SSLv|TLSv)[\d.]+\s", texto, re.M):
        return [
            bloco(
                "mensagem",
                "Não consegui testar o servidor",
                "Não veio resposta HTTPS. Confira o endereço, a porta e se o serviço usa HTTPS.",
                resumo="O sslscan não conseguiu testar o servidor.",
            )
        ], []
    blocos = []
    if re.search(r"^\S+ vulnerable to heartbleed", texto, re.M):
        blocos.append(
            bloco(
                "mensagem",
                "Afetado pela Heartbleed",
                "Esta falha (CVE-2014-0160) deixa vazar pedaços da memória do servidor.\nComo corrigir:"
                " atualize o OpenSSL, troque o certificado com uma chave nova e troque as senhas.",
                resumo="Afetado pela falha Heartbleed.",
            )
        )
    ligados = re.findall(r"^((?:SSLv|TLSv)[\d.]+)\s+enabled", texto, re.M)
    velhos = [p for p in ligados if p in ANTIGOS]
    if velhos:
        blocos.append(
            bloco(
                "mensagem",
                "Protocolos antigos ligados",
                f"{', '.join(velhos)}: versões ultrapassadas e consideradas inseguras.\nComo corrigir: deixe"
                " só o TLS 1.2 e o 1.3.",
                resumo=f"Aceita protocolos antigos: {', '.join(velhos)}.",
            )
        )
    elif ligados:
        blocos.append(
            bloco(
                "mensagem",
                "Só protocolos atuais",
                f"Ligados: {', '.join(ligados)}. É o recomendado.",
                resumo=f"Só aceita protocolos atuais: {', '.join(ligados)}.",
            )
        )
    fracas = list(
        dict.fromkeys(
            c
            for c in re.findall(r"^(?:Preferred|Accepted)\s+\S+\s+\d+\s+bits\s+(\S+)", texto, re.M)
            if CIFRA_FRACA.search(c)
        )
    )
    if fracas:
        blocos.append(
            bloco(
                "mensagem",
                "Cifras fracas aceitas",
                f"{', '.join(fracas[:6])}\nComo corrigir: desligue essas cifras na configuração do servidor.",
                resumo="Aceita cifras fracas.",
            )
        )
    certificado = _certificado(texto)
    return blocos + ([certificado] if certificado else []), []
