"""Lê a resposta do curl: cabeçalhos do site, proteções que faltam, cookies e erros."""

import datetime
import re
from email.utils import parsedate_to_datetime

from comum import RES, bloco, carregar

SITE = carregar("site.json")
INICIO = re.compile(r"^(?:< )?HTTP/\d(?:\.\d)? (\d{3})\b", re.M)
CABECALHO = re.compile(r"^(?:< )?([A-Za-z][\w-]*):\s?(.*)$")
ERRO = re.compile(r"^curl: \((\d+)\) (.+)$", re.M)
APAGADO = "está sendo apagado"
QUE_CONTAM = ("server", "x-powered-by", "x-aspnet-version", "x-generator", "via")
SESSAO = re.compile(r"sess|(?:^|[._-])s?id$|auth|token|login|jwt|remember|\.sid", re.I)
CSRF = re.compile(r"csrf|xsrf", re.I)  # protege formulários e precisa ser lido por script
EFEITOS = {
    "HttpOnly": "Sem HttpOnly, um script da página pode ler o cookie.",
    "Secure": "Sem Secure, ele pode viajar sem criptografia.",
    "SameSite": "Controla se outros sites podem fazer o navegador enviá-lo.",
}
RESSALVA = "Faltar uma proteção não é uma falha por si só. Ela reduz o estrago quando existe outra."


def respostas(linhas):
    """[(código, [(nome, valor)])] de cada resposta. Com redirecionamento, vem mais de uma."""
    lista = []
    for linha in linhas:
        if m := INICIO.match(linha):
            lista.append((m[1], []))
        elif lista and (m := CABECALHO.match(linha)):
            lista[-1][1].append((m[1].lower(), m[2].strip()))
    return lista


def _faltam(cabecalhos, https):
    """Um alerta para cada proteção ausente. O HSTS só vale em HTTPS."""
    tem = dict(cabecalhos)
    if "frame-ancestors" in tem.get("content-security-policy", ""):
        tem["x-frame-options"] = "vale a regra frame-ancestors"
    return [
        bloco("alerta", nome, f"{texto}\nComo corrigir: {correcao}", aba="Faltam", grau="baixa")
        for chave, (nome, texto, correcao) in SITE["protecoes"].items()
        if chave not in tem and (https or chave != "strict-transport-security")
    ]


def _duracao(marcas):
    """Quanto tempo o cookie vale, em palavras."""
    segundos = None
    if re.fullmatch(r"-?\d{1,12}", marcas.get("max-age", "")):
        segundos = int(marcas["max-age"])
    elif marcas.get("expires"):
        try:
            quando = parsedate_to_datetime(marcas["expires"].replace("-", " "))
            segundos = (quando - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
        except (ValueError, TypeError):
            return "tem data para acabar"
    if segundos is None:
        return "vale até fechar o navegador"
    if segundos <= 0:
        return APAGADO
    dias = round(segundos / 86400)
    return f"dura {dias} dia{'s' if dias > 1 else ''}" if dias else "dura menos de um dia"


def _cookies(cabecalhos, https):
    """Explica cada cookie, com alerta só nos de sessão ou login. O valor do cookie nunca é mostrado."""
    pares, alertas = [], []
    for valor in (v for n, v in cabecalhos if n == "set-cookie"):
        cookie, *resto = [p.strip() for p in valor.split(";")]
        nome = cookie.partition("=")[0][:40]
        marcas = {k.strip().lower(): v.strip() for k, _, v in (m.partition("=") for m in resto)}
        serve = next((t for padrao, t in SITE["cookies"].items() if re.search(padrao, nome, re.I)), None)
        sessao = bool(SESSAO.search(nome)) and not CSRF.search(nome)
        serve = serve or ("parece de sessão ou login" if sessao else "uso não identificado")
        duracao = _duracao(marcas)
        partes = [serve, duracao]
        if marcas.get("domain"):
            partes.append("vale em todos os subdomínios")
        tem = [m for m in EFEITOS if m.lower() in marcas]
        partes.append(f"tem {', '.join(tem)}" if tem else "sem marcas de proteção")
        pares.append((nome, "; ".join(partes)))
        faltam = [m for m in EFEITOS if m.lower() not in marcas and (https or m != "Secure")]
        if marcas.get("samesite", "").lower() == "none" and "SameSite" not in faltam:
            pares.append((nome, "usa SameSite=None: outros sites podem fazer o navegador enviá-lo"))
        graves = [m for m in faltam if m != "SameSite"]  # sem ele, os navegadores usam uma regra própria
        if sessao and graves and duracao != APAGADO:
            alertas.append(
                bloco(
                    "alerta",
                    f"Cookie {nome} sem {' e '.join(graves)}",
                    " ".join(EFEITOS[m] for m in graves)
                    + "\nAtenção: é um cookie de sessão. Quem o consegue pode entrar no lugar da pessoa."
                    + f"\nComo corrigir: acrescente {' e '.join(graves)}.",
                    aba="Cookies",
                    grau="baixa",
                    prova=[f"Set-Cookie: {nome}=…{''.join(f'; {m}' for m in tem)}"],
                )
            )
    if not pares:
        return []
    texto = "\n".join(f"{nome}: {explicacao}" for nome, explicacao in pares)
    total = len({nome for nome, _ in pares})
    nota = "Não mostro o valor: ele pode dar acesso à sessão."
    titulo = "Cookies que o site entrega"
    return [bloco("mensagem", titulo, texto, aba="Cookies", pares=pares, total=total, nota=nota), *alertas]


def curl(linhas, alvo=None):
    """Resultado do curl. Devolve (blocos, linhas desconhecidas)."""
    texto, blocos = "\n".join(linhas), []
    for codigo, original in ERRO.findall(texto):
        titulo, explicacao = SITE["erros_curl"].get(
            codigo, (f"O curl parou com o erro {codigo}", f"Mensagem original: {original}")
        )
        blocos.append(bloco("mensagem", titulo, explicacao, resumo=titulo + "."))
    lista = respostas(linhas)
    if not lista:
        return blocos, [] if blocos else linhas
    codigo, cabecalhos = lista[-1]
    caminho = [c for c, _ in lista]
    destinos = [v for _, cs in lista for n, v in cs if n == "location"]
    inteiros = [alvo or "", *(d for d in destinos if "://" in d)]  # "/login" continua no mesmo site
    https = inteiros[-1].lower().startswith("https://")
    frases = [f"{c}: {RES['http'].get(c, 'código de resposta do site.')}" for c in dict.fromkeys(caminho)]
    if destinos:
        frases.append(f"Foi mandado para: {destinos[-1]}")
    titulo = f"O site respondeu: {' → '.join(caminho)}"
    blocos.append(bloco("mensagem", titulo, "\n".join(frases), resumo=titulo + "."))
    conta = [f"{n}: {v}" for n, v in cabecalhos if n in QUE_CONTAM and v]
    if conta:
        blocos.append(
            bloco(
                "dica",
                "O site conta o que usa",
                "\n".join(conta) + "\nAtenção: o site pode esconder ou alterar essa informação.",
            )
        )
    if codigo.startswith("3"):
        blocos.append(
            bloco("mensagem", "Ainda não é a página final", "Rode de novo com -L, para seguir até o destino.")
        )
    elif codigo.startswith("2") and cabecalhos:  # página de erro costuma vir sem as proteções
        faltam = _faltam(cabecalhos, https)
        prova = [x.removeprefix("< ") for x in linhas if INICIO.match(x)][-1:] + conta[:2]
        for b in faltam:
            b["prova"] = prova
        if faltam:
            n = len(faltam)
            titulo = f"Falta{'m' if n > 1 else ''} {n} {'proteções' if n > 1 else 'proteção'} do navegador"
            blocos.append(bloco("dica", titulo, RESSALVA))
        blocos += faltam + _cookies(cabecalhos, https)
    return blocos, []
