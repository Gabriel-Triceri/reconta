"""Lê scans salvos do nmap (-oX, -oG, -oN) e devolve o mesmo texto que ele mostra na tela.

Assim, o resto do Reconta não precisa saber de onde veio o resultado. Não usa a internet.
"""

import datetime
import re
import shlex
import xml.etree.ElementTree as ET
from pathlib import Path

import leitor_portas
import pagina
import segredos

MAX_ARQUIVO = 30_000_000  # bytes
MESES = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
XML = re.compile(r"<nmaprun\b|<host\b[^<>]{0,500}>\s{0,99}<status\b")
CABECALHO = re.compile(r"^# Nmap (\S+) scan initiated \w+ (\w+) +(\d+) (\d\d:\d\d):\d\d (\d{4})\b.*$", re.M)
FIM = re.compile(r"^# Nmap done at .*? -- (.+)$", re.M)
LINHA_G = re.compile(r"^Host: (\S+) \((\S*)\)\t(.+)$", re.M)
PORTA_G = re.compile(r"(\d+)/([^/]+)/(\w+)/[^/]*/([^/]*)/[^/]*/([^/]*)/")


class FalhaArquivo(Exception):
    """O arquivo não pode ser lido. A mensagem já está pronta para mostrar."""


def abrir(caminho):
    """Texto de um scan salvo, já convertido. Lança FalhaArquivo com o motivo se não der."""
    caminho = Path(caminho)
    try:
        if caminho.stat().st_size > MAX_ARQUIVO:
            raise FalhaArquivo("O arquivo é grande demais. Salve o scan de menos máquinas por vez.")
        texto = caminho.read_text("utf-8", errors="replace")
    except OSError as e:
        raise FalhaArquivo(
            "Não consegui abrir o arquivo. Se ele foi criado com sudo, rode: sudo chown $USER -- "
            + shlex.quote(segredos.limpar(caminho.name))
            if isinstance(e, PermissionError)
            else "Não encontrei esse arquivo."
        ) from e
    if pagina.parece(texto) and "\0" not in texto:
        return texto[: pagina.MAX_PAGINA + 1]
    if "\0" in texto or not (XML.search(texto) or "Nmap" in texto or leitor_portas.detectar(texto)):
        raise FalhaArquivo(
            "Não reconheci este arquivo. Escolha um scan do nmap (.nmap, .xml ou .gnmap)"
            " ou uma página (.html)."
        )
    return converter(texto)


def converter(texto):
    """Troca XML ou -oG pelo texto normal do nmap. Outros textos voltam iguais."""
    if leitor_portas.detectar(texto) == "masscan":
        return texto  # tem formatos próprios, lidos em leitor_portas
    if XML.search(texto):
        return _do_xml(texto) or texto
    texto = CABECALHO.sub(_inicio_do_comentario, texto)
    texto = FIM.sub(r"Nmap done: \1", texto)
    return _do_g(texto) if LINHA_G.search(texto) else texto


def _inicio_do_comentario(m):
    versao, mes, dia, hora, ano = m.groups()
    if mes not in MESES:
        return m.group()
    return _inicio(versao, f"{ano}-{MESES.index(mes) + 1:02}-{int(dia):02} {hora}")


def _inicio(versao, quando):
    """Primeira linha do nmap. A data serve para comparar dois scans do mesmo alvo."""
    return f"Starting Nmap {versao} ( https://nmap.org ) at {quando}"


def _tabela(portas, com_versao):
    """Tabela de portas. Cada porta é (porta/protocolo, estado, serviço, programa, linhas dos scripts)."""
    if not portas:
        return []
    linhas = ["PORT STATE SERVICE" + (" VERSION" if com_versao else "")]
    for porta, estado, servico, programa, scripts in portas:
        linhas += [f"{porta} {estado} {servico} {programa}".rstrip(), *scripts]
    return linhas


# ---------------------------------------------------------------- formato -oG


def _do_g(texto):
    """Junta as linhas de cada máquina, que no -oG vêm separadas por assunto."""
    maquinas = {}
    for ip, nome, resto in LINHA_G.findall(texto):
        maquinas.setdefault((ip, nome), []).append(resto)
    com_versao = any(p[4] for p in PORTA_G.findall(texto)) or "?/" in texto
    linhas = LINHA_G.sub("", texto).strip().split("\n")
    inicio = [x for x in linhas if x.startswith("Starting Nmap")]
    fim = [x for x in linhas if x.startswith("Nmap done")]
    saida = []
    for (ip, nome), partes in maquinas.items():
        tudo = "\t".join(partes)
        if "Status: Down" in tudo:
            continue
        saida += [
            f"Nmap scan report for {nome} ({ip})" if nome else f"Nmap scan report for {ip}",
            "Host is up.",
        ]
        portas = [
            (f"{porta}/{proto}", estado, servico.replace("|", "/"), programa.replace("|", "/"), [])
            for porta, estado, proto, servico, programa in PORTA_G.findall(tudo)
        ]
        if escondidas := re.search(r"Ignored State: (\S+) \((\d+)\)", tudo):
            estado, n = escondidas.groups()
            if not portas:
                saida.append(f"All {n} scanned ports on {ip} are in ignored states.")
            saida.append(f"Not shown: {n} {estado} ports")
        saida += _tabela(portas, com_versao)
        if sistema := re.search(r"\tOS: ([^\t]+)", tudo):
            saida.append(f"OS details: {sistema.group(1)}")
        saida.append("")
    return "\n".join([*inicio, *saida, *fim])


# ---------------------------------------------------------------- formato -oX


def _do_xml(texto):
    """Converte o XML. Se ele estiver cortado no meio, aproveita as máquinas que já terminaram."""
    texto = _sem_trechos(_sem_trechos(texto, "<?", "?>"), "<!--", "-->")
    texto = re.sub(r"<!DOCTYPE[^<>\[]{0,500}>", "", texto, count=1)
    if "<!" in texto.replace("<![CDATA[", ""):
        return None  # o nmap não define entidades: não abrir um XML preparado para travar o programa
    saida, fim, inicio, com_versao, aberta = [], [], [], False, None
    for momento, e in _eventos(texto):
        if momento == "start" and e.tag == "nmaprun":
            quando = datetime.datetime.fromtimestamp(_numero(e.get("start")))
            inicio = [_inicio(e.get("version", "?"), f"{quando:%Y-%m-%d %H:%M}")]
            com_versao = bool(re.search(r"\s-(?:\w*sV|A)\b", e.get("args", "")))
        elif momento == "start" and e.tag == "host":
            aberta = e
        elif momento == "end" and e.tag == "host":
            saida += _maquina(e, com_versao)
            aberta = None
        elif momento == "end" and e.tag == "runstats":
            fim = _resumo(e)
    if aberta is not None and aberta.find("ports/port") is not None:
        saida += _maquina(aberta, com_versao)  # o arquivo acabou no meio desta máquina
    if inicio and not fim:
        fim = ["O scan salvo não terminou."]
    if not saida and not inicio:
        return None
    return "\n".join([*inicio, *saida, *fim])


def _sem_trechos(texto, comeco, fim):
    """Tira os comentários do XML em uma passada só. Um que não fecha fica, e o arquivo é recusado depois."""
    partes, i = [], 0
    while (a := texto.find(comeco, i)) >= 0 and (b := texto.find(fim, a)) >= 0:
        partes.append(texto[i:a])
        i = b + len(fim)
    return "".join([*partes, texto[i:]])


def _numero(texto):
    """O número, ou 0 se o arquivo trouxer outra coisa. O limite cabe em uma data."""
    return int(texto) if re.fullmatch(r"[0-9]{1,10}", texto or "") else 0


def _eventos(texto):
    """Começo e fim de cada parte do XML, até o primeiro defeito."""
    leitor = ET.XMLPullParser(["start", "end"])
    try:
        leitor.feed("<raiz>")  # permite ler também só um pedaço, selecionado no terminal
        for linha in texto.split("\n"):
            leitor.feed(linha + "\n")
            yield from leitor.read_events()
    except ET.ParseError:
        pass


def _resumo(e):
    """Última linha do nmap, com o total de máquinas."""
    hosts, final = e.find("hosts"), e.find("finished")
    if hosts is None:
        return []
    total, ligadas = hosts.get("total", "0"), hosts.get("up", "0")
    tempo = f" scanned in {final.get('elapsed')} seconds" if final is not None else ""
    linhas = ["Note: Host seems down."] if (total, ligadas) == ("1", "0") else []
    plural = "" if total == "1" else "es"
    return linhas + [
        f"Nmap done: {total} IP address{plural} ({ligadas} host{'' if ligadas == '1' else 's'} up){tempo}"
    ]


def _maquina(host, com_versao):
    """Todas as linhas de uma máquina."""
    estado = host.find("status")
    if estado is not None and estado.get("state") != "up":
        return []
    enderecos = {a.get("addrtype"): a for a in host.findall("address")}
    ip = next((enderecos[t].get("addr") for t in ("ipv4", "ipv6") if t in enderecos), "?")
    nome = host.find("hostnames/hostname")
    titulo = f"{nome.get('name')} ({ip})" if nome is not None else ip
    linhas = [f"Nmap scan report for {titulo}", "Host is up."]
    portas = [_porta(p) for p in host.iterfind("ports/port")]
    extras = []
    for x in host.iterfind("ports/extraports"):
        motivo = x.find("extrareasons")
        proto = f" {motivo.get('proto')}" if motivo is not None and motivo.get("proto") else ""
        razao = f" ({motivo.get('reason')})" if motivo is not None else ""
        extras.append((_numero(x.get("count")), f"{x.get('count')} {x.get('state')}{proto} ports{razao}"))
    if extras and not portas:
        total = sum(n for n, _ in extras)
        linhas.append(f"All {total} scanned ports on {titulo} are in ignored states.")
    if extras:
        linhas.append("Not shown: " + ", ".join(t for _, t in extras))
    probed = any(s.get("method") == "probed" for s in host.iterfind("ports/port/service"))
    linhas += _tabela(portas, com_versao or probed)
    if "mac" in enderecos:
        fabricante = enderecos["mac"].get("vendor")
        linhas.append(f"MAC Address: {enderecos['mac'].get('addr')} ({fabricante or 'Unknown'})")
    linhas += [f"OS details: {o.get('name')}" for o in host.iterfind("os/osmatch[@accuracy='100']")][:1]
    if any(s.get("servicefp") for s in host.iterfind("ports/port/service")):
        linhas.append("1 service unrecognized despite returning data.")
    if scripts := [linha for s in host.iterfind("hostscript/script") for linha in _script(s)]:
        linhas += ["Host script results:", *scripts]
    return [*linhas, ""]


def _porta(p):
    """Dados de uma porta, no formato que _tabela recebe."""
    s = p.find("service")
    dados = s.attrib if s is not None else {}
    nome = ("ssl/" if dados.get("tunnel") == "ssl" else "") + dados.get("name", "unknown")
    if dados.get("servicefp"):  # o serviço respondeu, mas o nmap não o reconheceu
        nome += "?"
    programa = " ".join(dados[k] for k in ("product", "version") if dados.get(k))
    if dados.get("extrainfo"):
        programa += f" ({dados['extrainfo']})"
    scripts = [linha for x in p.findall("script") for linha in _script(x)]
    estado = p.find("state")
    return (
        f"{p.get('portid')}/{p.get('protocol')}",
        estado.get("state") if estado is not None else "unknown",
        nome,
        programa.strip(),
        scripts,
    )


def _script(s):
    """Resposta de um script, com os mesmos | e |_ que o nmap desenha."""
    linhas = f"{s.get('id')}: {s.get('output', '')}".rstrip("\n").split("\n")
    return [f"| {linha}" for linha in linhas[:-1]] + [f"|_{linhas[-1]}"]
