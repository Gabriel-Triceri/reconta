"""Lê resultados que falam de domínios e nomes: whois, subfinder, theHarvester e amass.

Cada leitor recebe as linhas do resultado e devolve (blocos, linhas desconhecidas).
"""

import re

import leitor_chaves
from comum import HOST, RES, bloco, mensagens_prontas


def whois(linhas):
    """Resultado do whois: mostra só os campos mais úteis."""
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


def pista(nome):
    """O que um nome sugere, ou None. Recebe só a parte antes do domínio, como dev em dev.exemplo.com."""
    partes = (p.rstrip("0123456789") for p in re.split(r"[.-]", nome.lower()))
    return next((RES["nomes_atencao"][p] for p in partes if p in RES["nomes_atencao"]), None)


def _lista_nomes(nomes):
    """Resume uma lista de nomes e destaca os que dão pistas."""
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
        if sugere := pista(".".join(n.split(".")[:-2])):
            pistas.append(f"{n}: {sugere}")
    if pistas:
        blocos.append(
            bloco(
                "mensagem",
                "Nomes que dão pistas",
                "\n".join(pistas[:8]) + "\nO nome sugere o uso, mas não confirma.",
            )
        )
    return blocos


def subfinder(linhas):
    """Resultado do subfinder."""
    if any("Sources marked with" in linha for linha in linhas):
        return leitor_chaves.lista_de_fontes(linhas), []
    blocos, nomes, desconhecidas = leitor_chaves.explicar("subfinder", linhas), [], []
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
                        "Pode ser um domínio pequeno. Outra causa comum: muitas fontes só funcionam com"
                        " chave.\nPróximo passo: rode subfinder -ls e selecione o resultado. Eu mostro quais"
                        " são e como cadastrar.",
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
            re.match(r"\[(INF|WRN|DBG)\]", linha)
            or leitor_chaves.MAL_ESCRITO.search(linha)
            or "projectdiscovery" in linha
            or not re.search(r"[A-Za-z]{3}", linha)
        ):
            continue
        else:
            desconhecidas.append(linha)
    return blocos + (_lista_nomes(nomes) if nomes else []), desconhecidas


def amass(linhas):
    """Resultado do amass 5: nomes do amass subs, resumo das redes e mensagens."""
    texto = "\n".join(linhas)
    nomes, com_ip = [], []
    for nome, ips in re.findall(rf"^({HOST})(?: ([\da-f.:,]+))?$", texto, re.M):
        nomes.append(nome)
        if ips:
            com_ip.append(f"{nome}: {ips.replace(',', ', ')}")
    blocos = mensagens_prontas("amass", texto)
    if any(b["titulo"] == "A busca terminou" for b in blocos):
        return blocos, []  # os nomes que aparecem aqui são só o alvo da busca
    if nomes:
        blocos += _lista_nomes(nomes)
    if com_ip:
        blocos.append(
            bloco("mensagem", "IP de cada nome", "\n".join(com_ip[:12]) + ("\n…" if com_ip[12:] else ""))
        )
    redes = re.findall(r"^ASN: (\d+) - (.+)$", texto, re.M)
    if redes:
        lista = "\n".join(f"{dono} (AS{numero})" for numero, dono in redes[:12])
        blocos.append(
            bloco(
                "mensagem",
                "Empresas onde os nomes ficam",
                f"{lista}\nÉ a dona da rede, que pode ser um provedor de nuvem, e não a dona do site.",
                resumo=""
                if nomes
                else f"Os nomes ficam em {len(redes)} rede{'s' if len(redes) > 1 else ''}.",
            )
        )
    return blocos, []


def harvester(linhas):
    """Resultado do theHarvester. Conta os e-mails, mas não os mostra: são dados pessoais."""
    nomes, emails, ips, nada = [], 0, 0, []
    blocos = leitor_chaves.explicar("theHarvester", linhas)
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
