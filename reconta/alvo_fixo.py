"""O alvo que a pessoa está estudando. Fica só na memória e some quando o programa fecha.

O texto pode vir de qualquer lugar. Na dúvida, este módulo não oferece, não avisa e não troca nada.
"""

import ipaddress
import re

import comandos as comandos_
import montador
import nmap
from comando_nmap import faixa, partes
from comum import FERRAMENTAS, HOST, SEGURO, nome_oficial
from motor import LINHA_CMD, MAX_LINHA
from sugestoes import COMANDO

MAX_NOME = 253  # o maior nome que o DNS aceita
PEDACOS = re.compile(r"((?:https?://|//)?)([^/\s@\\]{1,300})(/\S*)?", re.I)
SO_NUMEROS = re.compile(r"0x[0-9a-f]+|[\d.]+", re.I)  # 0x7f000001 e 10.1 são jeitos raros de escrever um IP
ARQUIVO = re.compile(r"\.(?:txt|csv|list)$", re.I)  # o rustscan aceita uma lista no lugar do alvo
RELATO = re.compile(r"Nmap scan report for (?:(\S{1,300}) \(([0-9A-Fa-f:.]{2,45})\)|(\S{1,300}))")
OUTROS_IPS = re.compile(r"Other addresses for \S{1,300} \(not scanned\): (.+)")
PREFIXOS = re.compile(
    r"(?:sudo +|time +|proxychains4? +(?:-q +)?|timeout +\d{1,6}[smhd]? +)*(?:/usr/s?bin/)?", re.A
)
RITMO = r"\d{1,4}"  # pacotes por segundo. Mais que isso pode derrubar uma rede pequena
NUMERO = r"[\d.,-]+(?:ms|[smhKMG])?"  # tempo, quantidade ou lista de portas e códigos
PORTAS = r"[\w:,-]+"
PLACA = r"[A-Za-z][\w.-]*"
# só leem o que o serviço mostra. Ficam de fora o grupo safe, que também fala com outras máquinas, e o
# smb-enum-shares, que cria e apaga um arquivo de teste nas pastas
SCRIPTS = set(
    "default banner nbstat http-title http-headers http-server-header http-security-headers"
    " http-generator http-favicon ssl-cert ssl-date ssl-enum-ciphers ssh-hostkey ssh2-enum-algos"
    " smb-os-discovery smb-protocols smb-security-mode smb2-security-mode smb2-time"
    " smtp-commands ftp-syst dns-nsid rpcinfo nfs-showmount snmp-info snmp-sysdescr mysql-info ms-sql-info"
    " rdp-ntlm-info vnc-info".split()
)


def _aceitas(sem_valor, valores=()):
    """{opção: padrão do valor, ou None se ela não tiver valor}."""
    return dict.fromkeys(sem_valor.split()) | dict(valores)


# Só monto o comando com estas opções, que apenas leem. As outras podem gravar por cima de um arquivo, enviar
# dados ou senhas, testar falhas, escolher outra máquina ou servir para se esconder.
ACEITA = {
    "nmap": _aceitas(
        "-A -F -n -R -r -6 -vv --open --reason --version-all --version-light --traceroute --osscan-guess"
        " --osscan-limit --fuzzy --privileged --unprivileged --disable-arp-ping --packet-trace",
        valores={
            "-s": r"[STUVCnL]+",
            "-p": PORTAS,
            "-P": r"[n0ND]|[EPMR]|[SAU][\d,-]*",
            "-T": r"[2-5]|(?i:polite|normal|aggressive|insane)",
            "-O": r"\d?",
            "-v": r"v*|\d",
            "-d": r"d*|\d",
            "-e": PLACA,
            "--min-rate": RITMO,
            "--max-rate": RITMO,
            "--script": r"[a-z\d,-]+",  # cada nome é conferido em SCRIPTS
            **dict.fromkeys(
                "--top-ports --version-intensity --max-retries --host-timeout"
                " --scan-delay --exclude-ports --stats-every".split(),
                NUMERO,
            ),
        },
    ),
    "rustscan": _aceitas(
        "--top -g --udp --no-banner --accessible -n",
        valores={
            "-a": r".+",
            "--scan-order": r"serial|random",
            "--scripts": r"none|default",
            **dict.fromkeys("-p -r -b -t --tries -u -e".split(), NUMERO),
        },
    ),
    "masscan": _aceitas(
        "--banners --open --ping -Pn -n -sS -v",
        valores={
            "-p": PORTAS,
            "-e": PLACA,
            "--rate": RITMO,
            **dict.fromkeys("--top-ports --wait --retries".split(), NUMERO),
        },
    ),
    "httpx": _aceitas(
        "-sc -title -td -server -cl -ct -location -ip -cname -cdn -asn -rt -lc -wc -method -favicon -jarm"
        " -bp -cpe -wp -ws -probe -tls-grab -http2 -fd -fr -j -csv -silent -nc -v -stats -duc",
        valores={"-u": r".+", **dict.fromkeys("-mc -fc -maxr -p -t -rl -timeout -retries".split(), NUMERO)},
    ),
    "curl": _aceitas(
        "-I -i -s -S -L -v -k -f -4 -6 --compressed",
        valores=dict.fromkeys(("-m", "--connect-timeout", "--limit-rate"), NUMERO),
    ),
    "whatweb": _aceitas(
        "-v -q --no-errors",
        valores={
            "-a": r"[13]",
            "-t": NUMERO,
            "--color": r"never|always|auto",
            "--follow-redirect": r"never|always|http-only|meta-only|same-site",
        },
    ),
    "wafw00f": _aceitas("-a -r -v"),
    "sslscan": _aceitas(
        "--show-certificate --no-check-certificate --no-ciphersuites --no-cipher-details --no-heartbleed"
        " --no-renegotiation --no-compression --no-fallback --no-groups --tlsall --ssl2 --ssl3 --tls10"
        " --tls11 --tls12 --tls13 --no-colour --verbose",
        valores=dict.fromkeys(("--timeout", "--sleep"), NUMERO),
    ),
    "nbtscan": _aceitas("-v -h -r -q -e -l -d", valores=dict.fromkeys(("-t", "-b", "-m"), NUMERO)),
    "smbclient": _aceitas("-N -g -q", valores={"-L": r".+", "-p": NUMERO, "-t": NUMERO, "-m": r"\w+"}),
    "enum4linux": _aceitas("-a -U -S -P -G -M -o -i -n -l -d -v"),
    "enum4linux-ng": _aceitas("-A -As -U -G -Gm -S -C -P -O -L -I -N -d -v", valores={"-t": NUMERO}),
    "snmpwalk": _aceitas(
        "", valores={"-v": r"1|2c", "-c": r"public", "-r": NUMERO, "-t": NUMERO, "-O": r"\w+"}
    ),
    "arp-scan": _aceitas(
        "-q -x -g -D -v", valores={"-I": PLACA, **dict.fromkeys(("-r", "-t", "-B"), NUMERO)}
    ),
}
PRONTOS = (  # (título na tela inicial, tipo de alvo e objetivo em montador.json)
    ("Portas abertas", "maquina", "Portas mais comuns"),
    ("Programas e versões", "maquina", "Programas e versões"),
    ("Tecnologias do site", "site", "Quais tecnologias ele usa"),
)


class Alvo(str):
    """O alvo fixo. enderecos são os IPs que o resultado mostrou para ele, quando o alvo é um nome."""

    enderecos = ()


# ---- Ler um alvo ----


def _separar(alvo):
    """(antes, máquina, depois) de um alvo, como em http://10.0.0.5:80/a, ou None. Juntos, dão o alvo."""
    m = PEDACOS.fullmatch(alvo or "") if len(alvo or "") <= MAX_LINHA else None
    if not m:
        return None
    antes, host, depois = m[1], m[2], m[3] or ""
    if com_colchetes := re.fullmatch(r"\[([^\[\]]*)\](:\d{1,5})?", host):
        return antes + "[", com_colchetes[1], "]" + (com_colchetes[2] or "") + depois
    if host.count(":") == 1:
        host, _, porta = host.partition(":")
        if not re.fullmatch(r"\d{1,5}", porta, re.A):
            return None
        depois = f":{porta}{depois}"
    return antes, host, depois


def _endereco(texto):
    """O IP escrito no texto, ou None. Um IPv4 escrito como IPv6 vira IPv4."""
    try:
        ip = ipaddress.ip_address(texto)
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def _maquina(alvo):
    """A máquina de um alvo, como IP ou nome em minúsculas. None para rede, lista e esta própria máquina."""
    separado = _separar(alvo)
    if not separado:
        return None
    antes, host, depois = separado
    if "," in depois or (not antes and re.match(r"/\d", depois) and depois not in ("/32", "/128")):
        return None  # é uma lista ou o tamanho de uma rede
    if ip := _endereco(host):
        fora = ip.is_loopback or ip.is_unspecified or ip.is_multicast or str(ip) == "255.255.255.255"
        return None if fora or "%" in host else ip
    nome = host.lower().removesuffix(".")
    if len(nome) > MAX_NOME or not re.fullmatch(rf"{HOST}|{montador.NOME}", nome):
        return None
    if SO_NUMEROS.fullmatch(nome) or ARQUIVO.search(nome) or comandos_.EXEMPLO.search(nome):
        return None
    local = nome.endswith((".localhost", ".localdomain")) or nome in ("localhost", "ip6-localhost")
    return None if local else nome


def _da_lista(alvo):
    """Os alvos inteiros de uma lista com vírgulas. 10.0.0.6,9 é uma faixa só, e fica como está."""
    pedacos = alvo.split(",")
    inteiros = all(re.search(r"[A-Za-z:]|(?:\d[\d*-]*\.){3}", p) for p in pedacos)
    return pedacos if inteiros else [alvo]


def _e_nome(maquina):
    return isinstance(maquina, str)


def _outra(fixo, maquina):
    """Dá para afirmar que não é o alvo fixo? Um nome e um IP podem ser da mesma máquina."""
    meu = _maquina(fixo)
    if meu is None or meu == maquina:
        return False
    if _e_nome(maquina):
        return _e_nome(meu) and not _parentes(meu, maquina)
    enderecos = getattr(fixo, "enderecos", ()) if _e_nome(meu) else (meu,)
    # a mesma máquina pode ter um IPv4, um IPv6 da internet e um IPv6 só da rede local
    return bool(enderecos) and all(
        ip != maquina and ip.version == maquina.version and ip.is_link_local == maquina.is_link_local
        for ip in enderecos
    )


def _parentes(a, b):
    """www.site.com e site.com, ou servidor e servidor.lan, costumam ser a mesma máquina."""
    a, b = sorted((a.removeprefix("www."), b.removeprefix("www.")), key=len)
    return a == b or ("." not in a and b.startswith(a + "."))


# ---- Ler uma resposta ----


def _fala_com_o_alvo(nome):
    """A ferramenta vai até a máquina? As de domínio, como whois e dig, perguntam a outros servidores."""
    return FERRAMENTAS[nome].get("alvo", "rede") in ("rede", "site")


def _opcoes(nome):
    return nmap.OPCOES if nome == "nmap" else FERRAMENTAS[nome]["opcoes"]


def _so_letra_trocada(nome, opcao):
    """É uma opção sem valor escrita com a letra maiúscula errada, como -sv no lugar de -sV?"""
    iguais = [o for n, o in _opcoes(nome).items() if n.lower() == opcao.lower()]
    return bool(iguais) and not any(o.get("valor") for o in iguais)


def _alvo_escondido(nome, titulo):
    """O alvo de rustscan -a10.0.0.5 e de masscan --range 10.0.0.5, que o Reconta ainda não explica."""
    padrao = {"rustscan": r"-a=?(\d\S*)", "masscan": r"--range[ =](\d\S*)"}.get(nome)
    achado = padrao and re.fullmatch(padrao, titulo)
    return achado[1] if achado else ""


def _do_comando(r):
    """Todos os alvos escritos nos comandos da resposta, ou None se não der para ter certeza."""
    alvos, nome = [r["alvo"]] if r["alvo"] else [], None
    for b in r["blocos"]:
        if b["tipo"] == "secao" and b.get("alvo"):
            alvos.append(b["alvo"])
        if b["tipo"] != "parte":
            continue
        opcao, _, valor = b["titulo"].partition(" ")
        if b.get("desconhecida"):
            if escondido := _alvo_escondido(nome, b["titulo"]):
                alvos.append(escondido)
                continue
            if b["titulo"] == "--range" and nome == "masscan":
                continue  # o alvo vem logo depois, e já conta como alvo
            if nome and _so_letra_trocada(nome, opcao):
                continue
            return None  # o que vem depois dela pode ser o valor, e não o alvo
        if b["titulo"] in FERRAMENTAS:
            nome = b["titulo"]
            if not _fala_com_o_alvo(nome):
                return None
        elif not opcao.startswith("-"):
            if b["texto"].startswith(("O alvo", "O site a analisar")):
                alvos.append(b["titulo"])
        elif nome:
            opcoes = _opcoes(nome)
            achada = comandos_.achar(opcoes, opcao, FERRAMENTAS[nome].get("colado"))
            if achada and opcoes[achada[0]].get("alvo"):
                if opcoes[achada[0]].get("valor") in (None, "arquivo", "faixa"):
                    return None  # os alvos estão em um arquivo ou são a rede toda
                alvos += [a for a in (achada[1] or valor).split(",") if a]
    return [a for alvo in alvos for a in _da_lista(alvo) if a]


def _do_resultado(r):
    """(máquinas de um resultado do nmap, nomes delas, os outros IPs que o DNS mostrou)."""
    maquinas, nomes, outros = [], {}, []
    for ferramenta, _, linhas in r["secoes"]:
        for linha in linhas if ferramenta in ("nmap", "rustscan", "masscan") else ():
            if m := RELATO.fullmatch(linha):
                maquina = _maquina(m[2] or m[3])
                maquinas.append(maquina)
                nomes[maquina] = m[1] and _maquina(m[1])
            elif m := OUTROS_IPS.fullmatch(linha):
                outros += [ip for texto in m[1].split() if (ip := _endereco(texto))]
    return list(dict.fromkeys(maquinas)), nomes, outros


def fixavel(r):
    """A máquina que esta resposta permite fixar (IP ou nome), ou None se não houver uma só."""
    if not r["nivel"] or any(b["titulo"] == "Confira o alvo antes de copiar" for b in r["blocos"]):
        return None
    if not all(_fala_com_o_alvo(nome) for nome, _, _ in r["secoes"]):
        return None
    if r["resultado"] and not r["secoes"]:
        return None  # é o código de uma página, que pode começar com um comando falso
    alvos = _do_comando(r)
    if alvos is None:
        return None
    escritas = [_maquina(a) for a in alvos]
    achadas, nomes, outros = _do_resultado(r)
    if not achadas:
        solto = r["alvo"] and any(not alvo for _, alvo, _ in r["secoes"])  # resultado de outro comando
        return Alvo(escritas[0]) if len(set(escritas)) == 1 and escritas[0] and not solto else None
    if len(achadas) > 1 or not achadas[0]:
        return None
    achada = achadas[0]
    if any(_rede_sem(achada, x) for x in alvos):
        return None  # o comando era para outra rede
    escritas = {m for m in escritas if m}  # em uma rede, vale a única máquina que apareceu
    if escritas <= {achada}:
        return Alvo(achada)
    if escritas != {nomes[achada]}:
        return None
    alvo = Alvo(nomes[achada])
    alvo.enderecos = tuple(dict.fromkeys([achada, *outros]))
    return alvo


def outros(fixo, r):
    """Todos os alvos de um comando sem resultado, se nenhum puder ser o fixo. Na dúvida, []."""
    if not fixo or not r["nivel"] or r["resultado"] or r["secoes"]:
        return []
    achados = {}
    for alvo in _do_comando(r) or ():
        maquina = _maquina(alvo)
        if not (_outra(fixo, maquina) if maquina else _rede_sem(fixo, alvo)):
            return []  # em uma lista, basta um que possa ser o meu
        achados[str(maquina or alvo)] = True
    return list(achados)


def diferente(fixo, r):
    """O alvo da resposta, se for outra máquina ou rede e ela for só um comando. Senão, None.

    Uma rede ou faixa que contém o alvo fixo não é diferente.
    """
    return next(iter(outros(fixo, r)), None)


def e_rede(alvo):
    """O alvo é uma rede ou uma faixa, e não uma máquina?"""
    return _maquina(alvo) is None


def _rede_sem(fixo, alvo):
    """Dá para afirmar que o IPv4 fixo está fora desta rede ou faixa? Um nome pode estar em qualquer uma."""
    meu = _maquina(str(fixo))
    if not isinstance(meu, ipaddress.IPv4Address) or not re.search(r"[/,*-]", alvo):
        return False
    if re.match(r"(?:127|0)\.", alvo) or re.search(r"\b0\d", alvo):
        return False  # esta própria máquina, ou zeros que cada programa lê de um jeito
    if pontas := re.fullmatch(r"(\d[\d.]{6,14})-(\d[\d.]{6,14})", alvo):  # 10.0.0.6-10.0.0.20
        inicio, fim = map(_endereco, pontas.groups())
        return bool(inicio and fim) and inicio <= fim and not inicio <= meu <= fim
    octetos = faixa(alvo)
    return bool(octetos) and not all(o >> n & 1 for o, n in zip(octetos, meu.packed, strict=True))


def sao_nomes(fixo, outro):
    """Os dois são nomes? Dois nomes podem levar à mesma máquina, e o aviso precisa dizer isso."""
    return _e_nome(_maquina(fixo)) and _e_nome(_maquina(outro))


def publico(fixo):
    """O alvo pode ser da internet? Na dúvida, sim."""
    maquina = _maquina(fixo)
    if maquina is None:
        return True
    return montador.ler_alvo("maquina", maquina)["publico"] if _e_nome(maquina) else not maquina.is_private


# ---- Trocar o alvo ----


def comando_de(texto):
    """O comando do texto, sem o que o terminal escreve antes dele. "" se não houver só um."""
    linhas = [x.strip() for x in re.sub(r"\\\n\s*", " ", texto).split("\n")]
    linhas = [x for x in linhas if x and not x.startswith("┌")]
    m = LINHA_CMD.match(linhas[0]) if len(linhas) == 1 and len(linhas[0]) <= MAX_LINHA else None
    return m[2] if m else ""


def _aceita(nome, opcao, valor):
    """A opção só lê, e o valor dela é um dos que eu conheço?"""
    if opcao not in ACEITA[nome]:
        return False
    padrao = ACEITA[nome][opcao]
    if padrao is None or valor is None:
        return valor is None and (padrao is None or bool(re.fullmatch(padrao, "")))
    certo = bool(re.fullmatch(padrao, valor, re.A))
    return certo and (opcao != "--script" or set(valor.split(",")) <= SCRIPTS)


def _alvos_do_nmap(toks):
    """[(posição da palavra, 0)] de cada alvo, ou None se alguma opção não servir."""
    posicao, achados = -1, []

    def contar():
        nonlocal posicao
        for tok in toks:
            posicao += 1
            yield tok

    for opcao, valor in partes(contar()):
        if not opcao:
            achados.append((posicao, 0))
        elif not _aceita("nmap", opcao, valor or None):
            return None
    return achados


def _alvos_da_linha(nome, toks):
    """[(posição da palavra, onde o alvo começa nela)], ou None se alguma opção não servir."""
    if nome == "nmap":
        return _alvos_do_nmap(toks)
    f, achados, i = FERRAMENTAS[nome], [], 0
    while i < len(toks):
        tok = toks[i]
        i += 1
        if tok == "--":  # daqui em diante, as opções são do nmap
            return achados if f.get("repassa") and _alvos_do_nmap(toks[i:]) == [] else None
        if not tok.startswith("-"):
            if not (f.get("segundo") and achados):
                achados.append((i - 1, 0))
            continue
        for letra in comandos_.separar_letras(f, [tok]):
            achada = comandos_.achar(f["opcoes"], letra, f.get("colado"))
            if not achada:
                return None
            o, valor, lugar = f["opcoes"][achada[0]], achada[1], (i - 1, len(tok) - len(achada[1] or ""))
            if o.get("valor") and valor is None:
                if i == len(toks) or toks[i].startswith("-"):
                    return None
                valor, lugar = toks[i], (i, 0)
                i += 1
            if not _aceita(nome, achada[0], valor):
                return None
            if o.get("alvo"):
                if o.get("valor") in (None, "arquivo", "faixa"):
                    return None
                achados.append(lugar)
    return achados


def _certo(comando):
    """A explicação do comando, ou None se ele tiver erro ou passar do reconhecimento."""
    r = nmap.explicar_comando(comando, [])
    ruim = any(b["tipo"] == "erro" or b["titulo"] == nmap.FORA_DO_ESCOPO for b in r["blocos"])
    return None if ruim or not r["nivel"] else r


def trocar(comando, outro, fixo):
    """O comando com o alvo fixo no lugar do outro, ou "" se não der para trocar com segurança."""
    meu, dele = _maquina(fixo), _maquina(outro)
    if not meu or not dele or not SEGURO.fullmatch(str(meu)) or len(comando) > MAX_LINHA:
        return ""
    m = LINHA_CMD.match(comando) if COMANDO.fullmatch(comando) else None
    if not m or m[1] or not PREFIXOS.fullmatch(comando[: m.start(3)]) or not _certo(comando):
        return ""
    nome = nome_oficial(m[3])
    palavras = list(re.finditer(r"\S+", comando[m.end(3) :]))
    achados = _alvos_da_linha(nome, [p[0] for p in palavras]) if _fala_com_o_alvo(nome) else None
    if not achados or len(achados) != 1:
        return ""
    if nome == "smbclient" and "-L" not in _certo(comando)["usadas"]:
        return ""  # sem -L, ele entra na pasta em vez de só listar
    posicao, comeco = achados[0]
    alvo = palavras[posicao][0][comeco:]
    separado = _separar(alvo)
    if not separado or _maquina(alvo) != dele or _versao(meu) != _versao(dele):
        return ""
    antes, host, depois = separado
    if ".." in depois or (not antes and depois in ("/32", "/128") and _e_nome(meu)):
        return ""
    inicio = m.end(3) + palavras[posicao].start() + comeco + len(antes)
    comeco_do_comando, fim = comando[:inicio], comando[inicio + len(host) :]
    if any(x in f"{comeco_do_comando} {fim}".lower() for x in (host.lower(), str(dele))):
        return ""  # sobraria um pedaço que ainda fala da outra máquina
    novo = comeco_do_comando + str(meu) + fim
    r = _certo(novo) if COMANDO.fullmatch(novo) else None
    return novo if r and _maquina(r["alvo"]) == meu else ""


def _versao(maquina):
    """6 para IPv6, que precisa de outras opções no comando. O resto é 4."""
    return 4 if _e_nome(maquina) else maquina.version


# ---- Comandos prontos ----


def comandos(fixo):
    """[(título, comando, nível)] para a tela inicial, já com o alvo."""
    maquina = _maquina(fixo)
    if not maquina or not SEGURO.fullmatch(str(maquina)):
        return []
    prontos = []
    for titulo, tipo, nome in PRONTOS:
        objetivos = next(t["objetivos"] for t in montador.ALVOS if t["id"] == tipo)
        opcao, falta = montador.escolher(next(o for o in objetivos if o["nome"] == nome))
        if _versao(maquina) == 6:  # o montador só faz IPv4
            if tipo == "maquina" and montador.instalado("nmap"):
                comando = "nmap -6 -sV" if "-sV" in opcao["comando"] else "nmap -6"
                prontos.append((titulo, f"{comando} {maquina}", "ativo"))
            continue
        if opcao is falta:
            continue  # nada do que serve está instalado
        alvo = montador.ler_alvo(tipo, f"http://{maquina}" if tipo == "site" else str(maquina))
        prontos.append((titulo, montador.montar(opcao, alvo), montador.nivel(opcao, FERRAMENTAS)))
    return prontos
