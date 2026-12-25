"""Lê o código-fonte de uma página salva e aponta o que ela mostra sem querer.

Não roda nada da página, não baixa nada e não usa a internet. O que sai daqui são sinais: ver um
caminho no código não quer dizer que dá para entrar nele.
"""

import bisect
import ipaddress
import itertools
import re
from html.parser import HTMLParser

import nmap
import segredos
import sugestoes
import trilha
from comum import HOST, SEGURO, bloco, carregar

SITE = carregar("site.json")
MAX_PAGINA = 3_000_000  # letras
MAX_ITENS = 12  # por assunto
MAX_TRECHO = 110
MAX_ACHADOS = 5000  # de cada padrão: uma página feita para travar pode ter milhões
PARECE = re.compile(r"<!doctype html|<html[\s>]|<head[\s>]|<body[\s>]", re.I)
PEDACO = re.compile(r"</?(?:script|form|input|meta|link|div|title|a)\b[^>]*>", re.I)
ENDERECO = re.compile(rf"https?://(?:{HOST}|[\d.]+)(?::\d+)?")
COMENTARIO = re.compile(
    r"(?i)\b(?:todo|fixme|senha|password|usu[aá]rio|login|admin|backup|servidor|debug|homolog\w*|tempor[aá]rio)\b"
)
NAO_E_SEGREDO = re.compile(r"(?i)csrf|xsrf|nonce|captcha|authenticity|verification|placeholder|label")
ERRO = re.compile(
    r"(?:Fatal error|Parse error|Warning)(?:</b>)?:\s.{0,200}? on line|You have an error in your SQL syntax"
    r"|Traceback \(most recent call last\)|Unhandled exception|ORA-\d{5}:"
)
IPV4 = re.compile(r"(?<![\w.-])(?:\d{1,3}\.){3}\d{1,3}(?![\w-]|\.\d)")
BIBLIOTECA = re.compile(
    r"(?i)\b(jquery|bootstrap)(?:@|/|-|\.|(?:\.bundle)?(?:\.min)?\.(?:js|css)\?v(?:er)?=)v?(\d+\.\d+\.\d+)\b"
)
NO_TEXTO = re.compile(r"\b(jQuery|Bootstrap)(?: JavaScript Library)? v(\d+\.\d+\.\d+)\b")
PLUGIN = re.compile(
    r"/wp-content/(plugins|themes)/([\w-]{1,60})/[^\"'\s]{0,200}?(?:\?ver=([\d.]+))?(?=[\"'\s&])"
)


def parece(texto):
    """O texto é o código de uma página?"""
    comeco = texto[:20_000]
    if re.search(r"<nmaprun|^Nmap scan report|^\|[ _]", comeco, re.M):
        return False
    return bool(PARECE.search(comeco)) or len(PEDACO.findall(comeco)) >= 4


class _Leitor(HTMLParser):
    """Anota as partes que interessam, com o número da linha."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.comentarios, self.formularios, self.scripts, self.links = [], [], [], []
        self.geradores, self.titulo, self.site, self._no_titulo = [], "", "", False

    def handle_starttag(self, nome, atributos):
        """Uma etiqueta que abre."""
        a, linha = {k: v or "" for k, v in atributos}, self.getpos()[0]
        if nome == "form":
            self.formularios.append({"linha": linha, "senha": False, **a})
        elif nome == "input" and a.get("type", "").lower() == "password" and self.formularios:
            self.formularios[-1]["senha"] = True
        elif nome == "script" and a.get("src"):
            self.scripts.append((linha, a["src"], bool(a.get("integrity"))))
        elif nome == "meta" and a.get("name", "").lower() == "generator":
            self.geradores.append((linha, a.get("content", "")))
        elif nome == "title":
            self._no_titulo = not self.titulo
        if (nome == "link" and a.get("rel") == "canonical") or a.get("property") == "og:url":
            self.site = self.site or a.get("href") or a.get("content", "")
        for campo in ("href", "src", "action", "data-url"):
            if a.get(campo):
                self.links.append((linha, a[campo]))

    def handle_endtag(self, nome):
        """Uma etiqueta que fecha."""
        if nome == "title":
            self._no_titulo = False

    def handle_data(self, texto):
        """Texto comum. Só o título interessa."""
        if self._no_titulo:
            self.titulo += texto.strip()[:200]

    def handle_comment(self, texto):
        """Um comentário."""
        self.comentarios.append((self.getpos()[0], " ".join(texto.split())))


class _Pagina:
    """O código e as linhas dele, para mostrar de onde cada achado saiu."""

    def __init__(self, texto, endereco):
        self.linhas = texto.split("\n")
        self.comecos = [0, *(m.end() for m in re.finditer("\n", texto))]  # onde cada linha começa
        self.texto = texto
        self.leitor = _Leitor()
        self.leitor.feed(texto)
        self.endereco = endereco

    def trecho(self, linha, procurado=""):
        """ "linha 48: …" com o pedaço em volta do que foi achado."""
        conteudo = self.linhas[linha - 1] if linha <= len(self.linhas) else ""
        i = max(0, conteudo.find(procurado) - 30) if procurado else 0
        pedaco = " ".join(conteudo[i : i + MAX_TRECHO].split())
        return f"linha {linha}: {'…' if i else ''}{pedaco}{'…' if len(conteudo) > i + MAX_TRECHO else ''}"

    def achar(self, padrao):
        """[(linha, trecho achado)] de um padrão no código todo."""
        achados = itertools.islice(padrao.finditer(self.texto), MAX_ACHADOS)
        return [(bisect.bisect_right(self.comecos, m.start()), m) for m in achados]


def _alerta(chave, provas, **dados):
    """Alerta com o texto de site.json e até 3 linhas da página como prova."""
    titulo, texto, grau = SITE["alertas"][chave]
    provas = list(dict.fromkeys(provas))[:3]
    return bloco("alerta", titulo, "\n".join([texto.format(**dados), *provas]), prova=provas, grau=grau)


def _segredos(p):
    """Segredos já escondidos: em comentário é mais grave do que em um script."""
    blocos = []
    com = [n for n, t in p.leitor.comentarios if segredos.ESCONDIDO in t]
    if com:
        blocos.append(_alerta("comentario", [_com_segredo(p, n) for n in com]))
    cobertas = {n + i for n, t in p.leitor.comentarios if segredos.ESCONDIDO in t for i in range(31)}
    outras = [
        n
        for n, linha in enumerate(p.linhas, 1)
        if segredos.ESCONDIDO in linha
        and n not in cobertas
        and not NAO_E_SEGREDO.search(linha[max(0, linha.find(segredos.ESCONDIDO) - 60) :][:80])
    ]
    if outras:
        blocos.append(_alerta("chave", [_com_segredo(p, n) for n in outras]))
    return blocos


def _com_segredo(p, linha):
    """Trecho em volta do segredo, que pode estar algumas linhas abaixo do começo do comentário."""
    for n in range(linha, min(linha + 30, len(p.linhas)) + 1):
        if segredos.ESCONDIDO in p.linhas[n - 1]:
            return p.trecho(n, segredos.ESCONDIDO)
    return p.trecho(linha)


def _formularios(p):
    blocos = []
    com_senha = [f for f in p.leitor.formularios if f["senha"]]
    abertos = [
        f
        for f in com_senha
        if f.get("action", "").lower().startswith("http://")
        or (p.endereco.startswith("http://") and not re.match(r"(?i)https:|javascript:", f.get("action", "")))
    ]
    if abertos:
        blocos.append(_alerta("login", [p.trecho(f["linha"], "<form") for f in abertos]))
    if no_endereco := [f for f in com_senha if f.get("method", "").lower() == "get"]:
        blocos.append(_alerta("endereco", [p.trecho(f["linha"], "<form") for f in no_endereco]))
    return blocos


def _host(url):
    m = re.match(r"(?:https?:)?//([^/:?#]+)", url)
    return m[1].lower() if m else ""


def _de_fora(p):
    """Scripts de outros sites sem integrity."""
    meu = _host(p.endereco)
    fora = [(n, src) for n, src, tem in p.leitor.scripts if not tem and _host(src) and _host(src) != meu]
    if not fora:
        return []
    donos = ", ".join(list(dict.fromkeys(_host(s) for _, s in fora))[:5])
    return [_alerta("de_fora", [p.trecho(n, src) for n, src in fora], donos=donos)]


def _erros_e_listas(p):
    blocos = []
    if erros := p.achar(ERRO):
        blocos.append(_alerta("erro", [p.trecho(n, m[0][:20]) for n, m in erros]))
    if re.match(r"Index of /", p.leitor.titulo):
        blocos.append(_alerta("lista", [f"título da página: {p.leitor.titulo[:80]}"]))
    return blocos


def _caminhos(p):
    """[(caminho, o que sugere)], IPs internos primeiro."""
    achados = {}
    for _, m in p.achar(IPV4):
        try:
            ip = ipaddress.ip_address(m[0])
        except ValueError:
            continue
        if ip.is_private and not ip.is_loopback and not ip.is_unspecified and m[0] not in p.endereco:
            achados[m[0]] = "endereço interno"
    for _, m in p.achar(re.compile(r"sourceMappingURL=([\w./-]+\.map)")):
        achados[m[1]] = SITE["finais"]["js.map"]
    for _, link in p.leitor.links:
        if _host(link) not in ("", _host(p.endereco)):
            continue  # é de outro site
        caminho = re.sub(r"^(?:https?:)?//[^/]+", "", link).split("?")[0].split("#")[0]
        partes = [x.lower() for x in caminho.split("/") if x]
        sugere = next((SITE["caminhos"][x] for x in partes if x in SITE["caminhos"]), None)
        if not sugere and partes:
            sugere = next((t for fim, t in SITE["finais"].items() if partes[-1].endswith(f".{fim}")), None)
        if sugere:
            achados.setdefault(caminho[:80], sugere)
    return list(achados.items())


def _programas(p):
    """Nomes com versão, escritos como o achador de versões espera: "jQuery 1.12.4"."""
    nomes = [texto[:80] for _, texto in p.leitor.geradores]
    for _, link in p.leitor.links:
        nomes += [f"{SITE['bibliotecas'][n.lower()]} {v}" for n, v in BIBLIOTECA.findall(link)]
    nomes += [f"{n} {v}" for n, v in NO_TEXTO.findall(p.texto)]
    for tipo, nome, versao in PLUGIN.findall(p.texto):
        nomes.append(f"{'plugin' if tipo == 'plugins' else 'tema'} {nome}{' ' + versao if versao else ''}")
    return list(dict.fromkeys(n for n in nomes if n))


def _informacoes(p):
    """Explicações que não são alertas."""
    blocos = []
    if programas := _programas(p):
        sobra = len(programas) - MAX_ITENS
        blocos.append(
            bloco(
                "mensagem",
                "Programas que a página cita",
                "\n".join(programas[:MAX_ITENS]) + (f"\n… e mais {sobra}" if sobra > 0 else ""),
            )
        )
    curiosos = [
        (n, t) for n, t in p.leitor.comentarios if COMENTARIO.search(t) and segredos.ESCONDIDO not in t
    ]
    if curiosos:
        blocos.append(
            bloco(
                "mensagem",
                "Comentários que valem uma leitura",
                "\n".join(f"linha {n}: {t[:MAX_TRECHO]}" for n, t in curiosos[:5])
                + "\nPodem mostrar tarefas esquecidas e nomes internos.",
            )
        )
    if caminhos := _caminhos(p):
        sobra = len(caminhos) - MAX_ITENS
        texto = "\n".join(f"{c}: {t}" for c, t in caminhos[:MAX_ITENS])
        blocos.append(
            bloco(
                "mensagem",
                "Caminhos e endereços",
                texto + (f"\n… e mais {sobra}" if sobra > 0 else ""),
                aba="Pistas",
                pares=caminhos[:MAX_ITENS],
                total=len(caminhos),
                nota="Ver um caminho no código não quer dizer que você pode entrar nele.",
            )
        )
    emails = set(re.findall(r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}\.[A-Za-z]{2,10}\b", p.texto))
    if emails:
        blocos.append(
            bloco(
                "mensagem",
                f"{len(emails)} e-mail{'s' if len(emails) > 1 else ''} na página",
                "Não mostro os endereços: são dados pessoais. Use só no que o trabalho pede (LGPD).",
            )
        )
    return blocos


def explicar(texto, r, alvo=""):
    """Preenche r, a resposta vazia do motor, com o que a página mostra.

    alvo é o endereço do comando da pessoa: o que a página diz de si mesma pode ser mentira.
    """
    antes = texto[: texto.find("<")]
    endereco = next(iter(ENDERECO.findall(alvo)), "")
    cortada = len(texto) > MAX_PAGINA
    codigo = texto[len(antes) :][:MAX_PAGINA]  # as linhas são contadas a partir do começo da página
    p = _Pagina(segredos.esconder(codigo)[0], endereco)
    alertas = _segredos(p) + _formularios(p) + _erros_e_listas(p) + _de_fora(p)
    informacoes = _informacoes(p)
    if not endereco and (diz := next(iter(ENDERECO.findall(p.leitor.site)), "")):
        texto = "Confira se é mesmo o seu alvo: quem fez a página escolhe o que escrever aqui."
        informacoes.append(bloco("mensagem", f"A página diz ser de {diz[:80]}", texto))
    n = len(alertas)
    frase = "Código da página" if n else "Nenhum alerta no código"
    titulo = f"Página: {p.leitor.titulo[:80]}" if p.leitor.titulo else "Código de uma página"
    aviso = "Li o código sem abrir a página e sem falar com o site. São sinais, e não provas."
    r["blocos"] = [bloco("mensagem", titulo, aviso, resumo=frase + "."), *alertas, *informacoes]
    if n:
        r["blocos"].append(bloco("dica", "Comece por aqui", f"{alertas[0]['titulo']}. Veja a aba Atenção."))
    if cortada:
        r["blocos"].insert(0, bloco("aviso", "Página grande demais", "Li só o começo do arquivo."))
    r["ferramenta"], r["nivel"], r["resultado"] = "curl", "passivo", True
    r["alvo"] = p.endereco if SEGURO.fullmatch(p.endereco) else None
    r["versoes"] = nmap.achar_versoes("\n".join(_programas(p)))
    r["resumo"] = frase + "."
    r["defesa"] = sugestoes.defesa("curl")
    r["trilha"] = trilha.montar("curl", {}, r["alvo"], "", r["blocos"], r["versoes"])
    provas = [linha for b in alertas for linha in b["prova"]]
    r["texto_curto"] = "\n".join(
        [titulo, *(x["titulo"] for x in alertas), *provas, *(b["texto"] for b in informacoes)]
    )
    if r["alvo"]:
        r["proximos"] = [("Ver os cabeçalhos do site", f"curl -sIL {r['alvo']}", "leve")]
    return r
