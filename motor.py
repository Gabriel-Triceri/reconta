"""Analisa o texto do usuário e devolve explicações. A parte do nmap fica aqui; as outras, em ferramentas.py.

Este arquivo não usa a rede e não executa nenhum comando do usuário.
As explicações ficam em conhecimento.json e ferramentas.json, que qualquer pessoa pode editar.
"""
import ipaddress
import json
import re
import shlex
import subprocess
import unicodedata
from pathlib import Path

import ferramentas as fer

BASE = json.loads((Path(__file__).parent / "conhecimento.json").read_text("utf-8"))
OPCOES = BASE["opcoes"]
SCRIPTS_FORA = {"vuln", "exploit", "brute", "dos", "intrusive", "fuzzer", "malware", "external", "all"}
SO_PORTAS = {"-p", "-p-", "-F", "--top-ports", "-sV", "-sC", "-O", "-A", "--open"}
TRACOS = dict.fromkeys(map(ord, "‐‑‒–−"), "-") | {ord("—"): "--"}
LINHA_CMD = re.compile(r"^(?:.*?[$#]\s+)?((?:sudo\s+(?:-\S+\s+)*)?(?:/usr/bin/)?(nmap|whois|dig|subfinder|the[Hh]arvester|whatweb)(?:\s+(.*))?)$")
LINHA_PORTA = re.compile(
    r"^(\d+)/(tcp|udp|sctp)\s+(open\|filtered|closed\|filtered|open|closed|filtered|unfiltered)\b\s*(\S+)?\s*(.*)$")
RAZAO = re.compile(r"^(?:" + "|".join(BASE["razoes"]) + r")(?: ttl \d+)?(?:\s+|$)")


def bloco(tipo, titulo, texto="", **extra):
    return {"tipo": tipo, "titulo": titulo, "texto": texto, **extra}


def redes_da_maquina():
    """Redes IPv4 desta VM, como [IPv4Interface]. Lista vazia se não der para saber."""
    try:
        saida = subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True, timeout=3).stdout
        return [ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")
                for i in json.loads(saida) for a in i.get("addr_info", [])
                if not a["local"].startswith("127.")]
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return []


# ---------------------------------------------------------------- comando

def _achar_opcao(tok):
    """Devolve [(opção, valor colado ou None)], ou None se for desconhecida."""
    if tok in OPCOES:
        return [(tok, None)]
    if "=" in tok:
        nome, valor = tok.split("=", 1)
        nome = nome if nome.startswith("--") else "-" + nome
        if OPCOES.get(nome, {}).get("valor"):
            return [(nome, valor)]
    if not tok.startswith("--") and "-" + tok in OPCOES:      # o nmap aceita -script como --script
        return [("-" + tok, None)]
    if re.fullmatch(r"-v+|-v\d", tok):
        return [("-vv", None)]
    if re.fullmatch(r"-d+|-d\d", tok):
        return [("-d", None)]
    if re.fullmatch(r"-s[A-Za-z]{2,}", tok) and all(f"-s{c}" in OPCOES for c in tok[2:]):
        return [(f"-s{c}", None) for c in tok[2:]]            # -sSCV = -sS -sC -sV
    for nome in sorted(OPCOES, key=len, reverse=True):
        if OPCOES[nome].get("colado") and tok.startswith(nome) and len(tok) > len(nome):
            return [(nome, tok[len(nome):])]
    return None


def _ver_alvo(alvo, redes):
    """Explica um alvo e devolve (bloco da parte, [avisos])."""
    if "://" in alvo:
        return bloco("parte", alvo, "Endereço de site"), [
            bloco("erro", "O nmap não aceita http://", f"Use só o nome: {alvo.split('://')[1].split('/')[0]}")]
    if re.search(r"[<>\[\]{}]|^(ip|alvo|target|IP|ALVO|TARGET)$", alvo):
        return bloco("parte", alvo, "Lugar onde vai o endereço do alvo"), [
            bloco("erro", "Troque pelo IP de verdade", f"\"{alvo}\" é só um exemplo. Coloque o IP da sua máquina de laboratório.")]
    if re.fullmatch(r"[\d.]+", alvo):
        partes = alvo.split(".")
        if len(partes) != 4 or any(not p or int(p) > 255 for p in partes):
            return bloco("parte", alvo, "Endereço IP inválido"), [
                bloco("erro", "Este IP está escrito errado", "Um IP tem 4 números, de 0 a 255, separados por pontos.")]
    rede, texto = None, f"O alvo: {alvo}"
    try:
        rede = ipaddress.ip_network(alvo, strict=False)
        n = rede.num_addresses
        texto = "O alvo: uma única máquina" if n == 1 else f"O alvo: uma rede com {n:,} endereços".replace(",", ".")
    except ValueError:
        if re.fullmatch(r"[\d.,*-]+", alvo) and alvo.count(".") == 3:
            texto = "O alvo: uma faixa de endereços"
            ini = ".".join("0" if p == "*" else re.split("[-,]", p)[0] or "0" for p in alvo.split("."))
            try:
                rede = ipaddress.ip_network(ini)
            except ValueError:
                pass
        elif re.search(r"/\d+$", alvo) and re.match(r"[\d.]+/", alvo):
            return bloco("parte", alvo, "Rede inválida"), [
                bloco("erro", "Esta rede está escrita errado", "Exemplo certo: 192.168.56.0/24")]
        else:
            texto = "O alvo, indicado pelo nome"
    parte, avisos = bloco("parte", alvo, texto), []
    if rede is None:
        if alvo == "localhost":
            avisos.append(bloco("info", "Alvo: sua própria máquina", "É seguro para praticar."))
        elif alvo == "scanme.nmap.org":
            avisos.append(bloco("info", "Alvo de treino do projeto Nmap", "Eles permitem varreduras leves. Não exagere na quantidade."))
        else:
            avisos.append(bloco("aviso", "Este alvo é seu?", "Continue só se for seu ou se você tiver autorização por escrito."))
        return parte, avisos
    if rede.version == 4 and rede.prefixlen < 24:
        avisos.append(bloco("aviso", "Rede muito grande", "Pode demorar bastante. Comece por uma faixa menor, como /24."))
    if rede.is_loopback:
        avisos.append(bloco("info", "Alvo: sua própria máquina", "É seguro para praticar."))
    elif rede.version == 4 and any(rede.num_addresses == 1 and i.ip == rede.network_address for i in redes):
        avisos.append(bloco("info", "Alvo: esta própria VM", "Este IP é do seu Kali. Se queria outra máquina, confira o endereço."))
    elif rede.version == 4 and any(i.network.overlaps(rede) for i in redes):
        avisos.append(bloco("info", "Alvo na mesma rede da VM", "Confirme que essa máquina é do seu laboratório."))
    elif rede.is_private:
        minhas = ", ".join(str(i.network) for i in redes)
        avisos.append(bloco("aviso", "Este IP está fora da rede da sua VM",
                            (f"Sua VM está em: {minhas}. " if minhas else "") +
                            "Confira se digitou certo. Se for uma rede de VPN ou outra sub-rede do laboratório, tudo bem."))
    else:
        avisos.append(bloco("aviso", "Este IP é da internet", "Continue só se o alvo for seu ou se você tiver autorização por escrito."))
    return parte, avisos


def explicar_comando(linha, redes=None):
    """Devolve nivel, blocos, ferramenta, usadas e alvo."""
    redes = redes_da_maquina() if redes is None else redes
    problemas, partes = [], []
    corrigida = linha.translate(TRACOS)
    if corrigida != linha:
        problemas.append(bloco("erro", "O traço está errado", "Um traço do comando foi trocado por outro parecido, o que acontece ao copiar "
                               "de PDF ou site. Digite de novo com o traço do teclado (-)."))
    try:
        lex = shlex.shlex(corrigida, posix=True, punctuation_chars="|;<>&")
        lex.whitespace_split, lex.commenters = True, ""
        toks = list(lex)
    except ValueError:
        return {"nivel": None, "blocos": [bloco("erro", "Aspas sem fechar", "Há uma aspa aberta que não foi fechada.")], "usadas": {}, "alvo": None}
    # <alvo> é um exemplo comum em aulas; não confundir com redirecionamento
    juntos = []
    for t in toks:
        if juntos and juntos[-1].startswith("<") and not juntos[-1].endswith(">"):
            juntos[-1] += (" " if juntos[-1] != "<" and t != ">" else "") + t
        else:
            juntos.append(t)
    toks, sobra = juntos, None
    for i, t in enumerate(toks):
        if re.fullmatch(r"[|;<>&]+", t):
            toks, sobra = toks[:i], " ".join(toks[i:])
            break
    sudo = "sudo" in toks[:1]
    while toks and not fer.nome_oficial(Path(toks[0]).name):
        toks.pop(0)
    nome = fer.nome_oficial(Path(toks[0]).name) if toks else "nmap"
    toks = toks[1:]
    if nome != "nmap":
        r = fer.explicar_comando(nome, toks, sobra, lambda a: _ver_alvo(a, redes))
        r["blocos"] = problemas + [b for b in r["blocos"] if not (problemas and b["tipo"] == "ok")]
        return r
    if sudo:
        partes.append(bloco("parte", "sudo", "Roda o comando como administrador."))
    partes.append(bloco("parte", "nmap", "Programa que descobre máquinas, portas e serviços na rede."))

    usadas, alvos, avisos, i = {}, [], [], 0
    while i < len(toks):
        tok = toks[i]
        i += 1
        if not tok.startswith("-") or tok == "-":
            alvos.append(tok)
            continue
        achadas = _achar_opcao(tok)
        if not achadas:
            b = fer.opcao_desconhecida("nmap", tok)
            if fer.manual.pede_valor("nmap", tok) and i < len(toks) and not toks[i].startswith("-"):
                b["titulo"] += f" {toks[i]}"
                i += 1
            partes.append(b)
            similar = [o for o in OPCOES if o.lower() == tok.lower()] if b.get("desconhecida") else []
            if similar:
                problemas.append(bloco("erro", f"{tok} não existe", f"Você quis dizer {similar[0]}? Maiúsculas fazem diferença."))
            continue
        for nome, valor in achadas:
            op, texto, rotulo = OPCOES[nome], OPCOES[nome]["texto"], nome
            if op.get("valor") and valor is None:
                if i < len(toks) and not (toks[i].startswith("-") and len(toks[i]) > 1 and nome != "-p"):
                    valor = toks[i]
                    i += 1
                else:
                    problemas.append(bloco("erro", f"Faltou o valor de {nome}", f"Depois de {nome} vem: {op['valor']}."))
            if len(achadas) == 1:
                rotulo = tok if tok != nome and "=" not in tok else nome
            if valor is not None and rotulo == nome:
                rotulo = f"{nome} {valor}"
            if valor is not None and op.get("valores"):
                texto += " " + op["valores"].get(valor, "Este valor não existe.")
            usadas[nome] = valor
            partes.append(bloco("parte", rotulo, texto))
            if op.get("aviso"):
                avisos.append(bloco("aviso", f"Atenção com {nome}", op["aviso"]))
            avisos += fer.aviso_versao("nmap", nome)
            if op.get("erro"):
                problemas.append(bloco("erro", f"Não use {nome}", op["erro"]))
    ajuda = any(OPCOES[o].get("ajuda") for o in usadas)
    for a in alvos:
        parte, av = _ver_alvo(a, redes)
        partes.append(parte)
        for b in av:
            (problemas if b["tipo"] == "erro" else avisos).append(b)

    if not ajuda and not alvos and not any(OPCOES[o].get("alvo") for o in usadas):
        dica = ""
        if usadas.get("-p") and "." in usadas["-p"]:
            dica = " Parece que o IP foi lido como se fosse a porta: coloque as portas logo depois de -p."
        problemas.append(bloco("erro", "Faltou o alvo", "O nmap não sabe o que varrer. Coloque o IP no final." + dica))
    if "-sn" in usadas or "-sL" in usadas:
        base = "-sn" if "-sn" in usadas else "-sL"
        conflito = sorted(SO_PORTAS & usadas.keys())
        if conflito:
            problemas.append(bloco("erro", f"{base} não combina com {', '.join(conflito)}",
                                   f"{base} desliga a varredura de portas. Se você quer ver portas, tire {base}."))
    if usadas.get("--script"):
        fora = SCRIPTS_FORA & set(re.split(r"[^\w-]+", usadas["--script"]))
        if fora:
            avisos.insert(0, bloco("aviso", "Isso passa do reconhecimento",
                                   f"A categoria \"{', '.join(sorted(fora))}\" pode testar ou explorar falhas, ou atrapalhar o serviço. "
                                   "Só com autorização que inclua isso."))
    root = [o for o in usadas if OPCOES[o].get("root")]
    if root and not sudo:
        avisos.append(bloco("info", "Pode pedir administrador", f"{', '.join(root)} usa recursos de administrador. Se der erro, rode com sudo."))
    if sobra:
        partes.append(bloco("parte", sobra, "Esta parte é do terminal, não do nmap. Ainda não explico."))

    nivel = None if ajuda else ("leve" if "-sL" in usadas else "ativo")
    if not problemas and not ajuda:
        problemas = [fer.tudo_certo(partes)]
    return {"nivel": nivel, "blocos": problemas + avisos + fer.aviso_instalacao("nmap") + partes, "usadas": usadas, "alvo": alvos[0] if alvos else None}


def corrigir_comando(linha, redes=None):
    """Conserta erros comuns. Só devolve {comando, mudancas} se o resultado não tiver nenhum erro."""
    limpa = linha.translate(TRACOS)
    if re.search(r"[|;<>&`$\n]", limpa):
        return None
    try:
        toks = shlex.split(limpa)
    except ValueError:
        return None
    i = next((n for n, t in enumerate(toks) if fer.nome_oficial(Path(t).name)), None)
    if i is None:
        return None
    nome, cabeca, args = fer.nome_oficial(Path(toks[i]).name), toks[:i + 1], toks[i + 1:]
    mudancas = ["troquei o traço errado"] if limpa != linha else []
    ops = OPCOES if nome == "nmap" else fer.FERRAMENTAS[nome]["opcoes"]
    for n, t in enumerate(args):
        if t.startswith("-") and not (_achar_opcao(t) if nome == "nmap" else fer._achar(ops, t, True)) and not fer.manual.procurar(nome, t):
            iguais = [o for o in ops if o.lower() == t.lower()]
            if len(iguais) == 1:
                args[n] = iguais[0]
                mudancas.append(f"{t} virou {iguais[0]}")
        elif "://" in t and nome != "whatweb":
            args[n] = re.sub(r"^\w+://", "", t).split("/")[0]
            mudancas.append("tirei o http://")
    if nome == "nmap":
        nomes = {o for t in args if t.startswith("-") for o, _ in _achar_opcao(t) or []}
        for base in ("-sn", "-sL"):
            if base in args and nomes & SO_PORTAS:
                args.remove(base)
                mudancas.append(f"tirei {base} para ver as portas")
    if nome in ("subfinder", "theHarvester"):
        solto = [b["titulo"].split('"')[1] for b in explicar_comando(shlex.join(cabeca + args), redes)["blocos"] if b["titulo"].endswith("ficou solto")]
        if len(solto) == 1 and "-d" not in args and solto[0] in args:
            args.insert(args.index(solto[0]), "-d")
            mudancas.append("coloquei -d antes do domínio")
    if not mudancas:
        return None
    novo = shlex.join(cabeca + args)
    blocos = explicar_comando(novo, redes)["blocos"]
    if any(b["tipo"] == "erro" or b["titulo"] == "Isso passa do reconhecimento" for b in blocos):
        return None
    texto = ", ".join(mudancas)
    return {"comando": novo, "mudancas": texto[0].upper() + texto[1:] + "."}


# ---------------------------------------------------------------- resultado

def resumir(blocos):
    """Uma ou duas frases com o principal, para mostrar no topo."""
    portas = {}
    for b in blocos:
        if b["tipo"] == "porta" and "/" in b["titulo"]:
            portas.setdefault(b["estado"], []).append(b["titulo"].split("/")[0])
    if portas:
        def lista(p):
            return ", ".join(p[:6]) + ("…" if len(p) > 6 else "")
        partes = [f"{len(p)} porta{'s' if len(p) > 1 else ''} {nome[len(p) > 1]} ({lista(p)})" for est, nome in
                  (("open", ("aberta", "abertas")), ("filtered", ("sem resposta clara", "sem resposta clara")), ("closed", ("fechada", "fechadas"))) if (p := portas.get(est))]
        outros = sum(len(p) for e, p in portas.items() if e not in ("open", "filtered", "closed"))
        if outros:
            partes.append(f"{outros} indefinida{'s' if outros > 1 else ''}")
        return (", ".join(partes[:-1]) + " e " + partes[-1] if len(partes) > 1 else partes[0]) + "."
    prontos = list(dict.fromkeys(b["resumo"] for b in blocos if b.get("resumo")))
    if prontos:
        return " ".join(prontos[:2])
    for b in blocos:
        if b["tipo"] == "mensagem" and b["titulo"] in ("O host parece desligado", "Nenhuma porta foi confirmada como aberta", "O nome do alvo não foi encontrado"):
            return b["titulo"] + "."
    ligadas = sum(b["tipo"] == "secao" and b["titulo"].startswith("Resultado de") for b in blocos)
    if ligadas:
        return "1 máquina respondeu." if ligadas == 1 else f"{ligadas} máquinas responderam."
    erros = [b for b in blocos if b["tipo"] == "erro"]
    if erros:
        return f"O comando tem {len(erros)} problema{'s' if len(erros) > 1 else ''} para corrigir."
    return ""


def achar_versoes(texto):
    """Tecnologias com versão que sabemos consultar, sem repetir."""
    achadas, vistos = [], set()
    for p in BASE["produtos"]:
        for m in re.finditer(p["padrao"], texto):
            chave = (p["nome"], m.group(1))
            if chave in vistos:
                continue
            vistos.add(chave)
            fim = texto.find("\n", m.end())
            linha = texto[texto.rfind("\n", 0, m.start()) + 1: fim if fim >= 0 else len(texto)]
            achadas.append({"nome": p["nome"], "versao": m.group(1), "cpe": p["cpe"],
                            "distro": bool(re.search(r"Ubuntu|Debian|deb\d|\.el\d|Red ?Hat|CentOS|Fedora", linha))})
    return achadas


def explicar_resultado(linhas):
    blocos, desconhecidas, vistas = [], [], set()
    tudo = "\n".join(linhas)
    for bruta in linhas:
        l = bruta.strip()
        if m := re.match(r"Nmap scan report for (.+)", l):
            blocos.append(bloco("secao", f"Resultado de {m.group(1)}"))
            continue
        if m := LINHA_PORTA.match(l):
            porta, proto, estado, serv, versao = m.groups()
            razao = RAZAO.match(versao or "")
            versao = RAZAO.sub("", versao or "").strip()
            e = BASE["estados"][estado]
            serv = serv or ""
            nome = serv.rstrip("?")
            desc = BASE["servicos"].get(nome)
            texto = e["significa"]
            if nome == "unknown" or not nome:
                texto += "\nServiço: desconhecido."
            else:
                texto += f"\nServiço: {nome}" + (f", {desc}." if desc else ".")
                if serv.endswith("?") or not versao:
                    texto += " É um palpite pelo número da porta."
            if versao:
                texto += f"\nPrograma: {versao}"
            if razao:
                motivo = razao.group().split()[0]
                texto += f"\nMotivo ({motivo}): {BASE['razoes'][motivo]}"
            passo = e["passo"]
            if estado == "open" and versao:
                passo = "Veja em \"Falhas conhecidas\" se esta versão tem problema." if achar_versoes(versao) else "Anote o programa e a versão."
            if razao:                                   # o motivo já está na tela: não mandar usar --reason de novo
                passo = passo.replace(" A opção --reason mostra o motivo.", "")
            texto += f"\nAtenção: {e['atencao']}\nPróximo passo: {passo}"
            blocos.append(bloco("porta", f"{porta}/{proto}  {estado}", texto, estado=estado, servico=versao or serv))
            continue
        achou = False
        for msg in BASE["mensagens"]:
            if re.search(msg["padrao"], l):
                achou = True
                if msg["titulo"] not in vistas:
                    vistas.add(msg["titulo"])
                    t = msg["significa"]
                    t += f"\nAtenção: {msg['atencao']}" if msg.get("atencao") else ""
                    t += f"\nPróximo passo: {msg['passo']}" if msg.get("passo") else ""
                    blocos.append(bloco("mensagem", msg["titulo"], t))
                break
        if achou or any(re.search(p, l) for p in BASE["ignorar"]):
            continue
        if l.startswith("|"):
            if "script" not in vistas:
                vistas.add("script")
                blocos.append(bloco("mensagem", "Linhas que começam com |", "São respostas dos scripts do nmap (-sC ou --script). Ainda não explico cada uma."))
            continue
        desconhecidas.append(l)
    return blocos, desconhecidas, achar_versoes(tudo)


# ---------------------------------------------------------------- dúvida digitada

def _simples(s):
    return "".join(c for c in unicodedata.normalize("NFD", s.lower()) if unicodedata.category(c) != "Mn")


def responder_duvida(texto):
    t = texto.strip()
    blocos = []
    simples = _simples(t)
    palavras = set(re.findall(r"[\w|]+", simples))
    citada = next((n for n in fer.FERRAMENTAS if n.lower() in palavras), None)
    for tok in re.findall(r"(?<!\S)(?:--?|\+)[A-Za-z][\w-]*", t.translate(TRACOS)):
        if citada and citada != "nmap":
            ops = fer.FERRAMENTAS[citada]["opcoes"]
            achada = fer._achar(ops, tok, False)
            blocos.append(bloco("parte", tok, ops[achada[0]]["texto"]) if achada else fer.opcao_desconhecida(citada, tok))
            continue
        for nome, _ in _achar_opcao(tok) or []:
            blocos.append(bloco("parte", nome, OPCOES[nome]["texto"] + ("" if citada else " (no nmap)")))
        if not _achar_opcao(tok):
            blocos.append(fer.opcao_desconhecida("nmap", tok))
    for estado, e in BASE["estados"].items():
        if estado in palavras:
            blocos.append(bloco("porta", estado, f"{e['significa']}\nAtenção: {e['atencao']}\nPróximo passo: {e['passo']}", estado=estado))
    if blocos:
        return blocos
    if citada and len(palavras) <= 6:
        f = fer.FERRAMENTAS[citada]
        return [bloco("sugestao", citada, f["descricao"] + " Exemplo:", comando=f["exemplo"])]
    if re.search(r"seems down|parece desligado|host.*(desligado|down)", simples):
        m = BASE["mensagens"][0]
        return [bloco("mensagem", m["titulo"], f"{m['significa']}\nAtenção: {m['atencao']}\nPróximo passo: {m['passo']}")]
    notas = []
    for d in BASE["duvidas"]:
        nota = sum(any(p[:5] == w[:5] and len(p) > 2 for p in palavras) for w in d["palavras"]) / len(d["palavras"]) ** 0.5
        if nota:
            notas.append((nota, d))
    notas.sort(key=lambda x: -x[0])
    return [bloco("sugestao", d["titulo"], d["texto"], comando=d["comando"]) for _, d in notas[:2]]


def explicar(texto, redes=None):
    """Ponto de entrada. Devolve nivel, blocos, versoes, desconhecidas, ferramenta, proximos, defesa e lacuna."""
    texto = fer.manual.SEM_CORES.sub("", texto.replace("\r", "").replace("\u00a0", " ")).strip()[:20000]
    r = {"nivel": None, "blocos": [], "versoes": [], "desconhecidas": [], "ferramenta": None, "proximos": [], "defesa": None, "lacuna": False, "resumo": "", "corrigido": None}
    if not texto:
        return r
    texto = re.sub(r"\\\n\s*", " ", texto)                   # comando quebrado com barra
    trechos = [[None, []]]                                    # cada comando com as linhas que vieram depois dele
    for l in (x.strip() for x in texto.split("\n")):
        m = LINHA_CMD.match(l)
        if m and not (l.endswith("?") or re.match(r"(?:e|é|faz|serve|scan report)\b", m.group(3) or "")):
            trechos.append([m.group(1), []])
        elif l and not re.match(r"^[┌└]", l):
            trechos[-1][1].append(l)
    trechos = [t for t in trechos if t[0] or t[1]][:4]
    varios, usadas = len(trechos) > 1 or bool(trechos and trechos[0][0] and trechos[0][1]), {}
    for cmd, linhas in trechos:
        a = {"usadas": {}, "alvo": None}
        nome = None
        if cmd:
            a = explicar_comando(cmd, redes)
            nome = fer.nome_oficial(LINHA_CMD.match(cmd).group(2))
            r["nivel"] = fer.maior(r["nivel"], a["nivel"])
            if varios:
                r["blocos"].append(bloco("secao", cmd))
            r["blocos"] += a["blocos"]
            if any(b["tipo"] == "erro" for b in a["blocos"]):
                r["corrigido"] = corrigir_comando(cmd, redes) or r["corrigido"]
            usadas = a["usadas"]
        if linhas:
            nome = fer.detectar(linhas) or nome
            if nome == "nmap" or nome is None:
                blocos, desc, versoes = explicar_resultado(linhas)
            else:
                blocos, desc = fer.explicar_resultado(nome, linhas, a["usadas"])
                versoes = achar_versoes("\n".join(linhas))
            r["versoes"] += [v for v in versoes if v not in r["versoes"]]
            if blocos:
                nome = nome or "nmap"
                r["nivel"] = fer.maior(r["nivel"], None if cmd else fer.FERRAMENTAS[nome]["nivel"])
                r["blocos"] += blocos
                r["desconhecidas"] += desc
            elif cmd:
                r["desconhecidas"] += desc
            elif not versoes:
                r["blocos"] += responder_duvida("\n".join(linhas))
            if nome:
                r["proximos"] += [p for p in fer.proximos(nome, linhas, a["alvo"]) if p not in r["proximos"]]
        r["ferramenta"] = nome or r["ferramenta"]
    if not r["blocos"] and not r["versoes"]:
        r["blocos"] = [bloco("vazio", "Ainda não conheço isso", "Eu entendo comandos e resultados de: " + ", ".join(fer.FERRAMENTAS) +
                             ". Também respondo dúvidas simples, como \"o que é filtered\".")]
        r["lacuna"] = True
    if r["ferramenta"] and r["nivel"]:
        r["defesa"] = fer.defesa(r["ferramenta"], usadas)
    r["proximos"] = r["proximos"][:3]
    r["resumo"] = resumir(r["blocos"]) if r["nivel"] else ""
    r["lacuna"] = r["lacuna"] or bool(r["desconhecidas"]) or any(b.get("manual") or b.get("desconhecida") for b in r["blocos"])
    return r


if __name__ == "__main__":                                  # uso rápido no terminal: python3 motor.py < arquivo
    import sys
    saida = explicar(" ".join(sys.argv[1:]) or sys.stdin.read())
    print("NÍVEL:", saida["nivel"])
    for b in saida["blocos"]:
        print(f"[{b['tipo']}] {b['titulo']}\n    " + b["texto"].replace("\n", "\n    "))
    print("corrigido:", saida["corrigido"])
    print("RESUMO:", saida["resumo"])
    print("próximos:", saida["proximos"], "| defesa:", bool(saida["defesa"]), "| lacuna:", saida["lacuna"])
    print("versões:", saida["versoes"], "| não conheço:", saida["desconhecidas"])
