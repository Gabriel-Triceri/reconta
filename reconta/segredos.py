"""Esconde senhas e chaves que vieram na seleção sem querer.

O segredo some antes de o texto ser mostrado, guardado ou enviado. Uma senha solta, sem nada em
volta que diga que é uma senha, não pode ser reconhecida.
"""

import re

from comum import SEM_CORES

ESCONDIDO = "[escondido]"
CHAVES = [  # (o que é, padrão que casa com o segredo inteiro)
    ("uma chave privada", r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    (
        "uma chave de acesso",
        r"\b(?:gsk_\w{20,}|sk-[\w-]{20,}|gh[pousr]_\w{30,}|github_pat_\w{30,}|xox[abprs]-[\w-]{10,}"
        r"|AKIA[0-9A-Z]{16}\b|AIza[\w-]{35}|AQ\.[\w-]{30,}|(?<![\w-])eyJ[\w-]{10,4000}\.eyJ[\w-]{10,8000}\.[\w-]+)",
    ),
    ("uma senha protegida (hash)", r"(?<=:)\$(?:1|5|6|y|2[aby])\$[^\s:]+"),
]
COM_ROTULO = re.compile(  # senha=abc, password: abc, key: abc, https://usuario:abc@site
    r"(?i)((?:senha|password|passwd|pwd|secret|token|api[_-]?key)(?:[\"']|&quot;|&#34;|&#39;)?\s*[:=]\s*(?:[\"']|&quot;|&#34;|&#39;)?"
    r"|(?:pass|hash|community)=[\"']?(?!public\b|private\b)|^[ \t]*key:[ \t]+(?=\S{12})|://[^\s/:@]+:(?=[^\s/@]+@))"
    r"(?!\[|<|\$|SUA_|none\b|null\b|true\b|false\b|Traceback\b|fallback_getpass\b)([^\s\"'&;,@]{4,})",
    re.M,
)

JA = r"(?!\[escondido\])"
CABECALHO = re.compile(  # Set-Cookie: id=abc; Authorization: Bearer abc, no curl ou em um script do nmap
    rf"(?im)^((?:[<>*]\s|\|_?\s*)?set-cookie:\s*[^=;\s]+=){JA}([^;\s]+)"
    rf"|^((?:[<>*]\s|\|_?\s*)?(?:proxy-)?authorization:[ \t]*(?:\w+[ \t]+)?){JA}(\S.*)$"
)
COOKIES = re.compile(r"(?im)^((?:[<>*]\s|\|_?\s*)?cookie:)(.+)$")  # um site recebe vários em uma linha

INVISIVEIS = dict.fromkeys(
    [0xAD, *range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x206A), 0xFEFF]
)
CONTROLE = dict.fromkeys([*range(9), *range(11, 32), *range(127, 160)])  # ficam a tabulação e a nova linha
# do nome da ferramenta até o fim do comando: ele pode continuar na outra linha, e acaba em | ; ou &
COM_OPCAO = re.compile(
    r"\b(smb|enum4linux|snmp|curl|wget|whatweb|httpx)[\w-]{0,20}\s(?:\"[^\"\n]*\"|'[^'\n]*'|\\[^\n]|\\\n|[^\n|;&])*"
)
_E = r"(?:(?:[ \t]|\\\n)+)"  # espaço entre a opção e o valor
_OU = rf"(?:=|{_E})?"
_VALOR = rf"{JA}(\"[^\"\n]+\"|'[^'\n]+'|(?:\\[^\n]|[^\s'\"\\])+)"  # com ou sem aspas
_CABECALHO = r"[\w-]{0,50}(?:cookie|authorization|auth|token|key|secret):[ \t]*"


def _com_dono(opcoes, separa):
    """Padrões para usuário e senha juntos: ana%senha e ana:senha, com aspas em qualquer lugar."""
    return tuple(
        rf"(?<=\s)({opcoes}{_OU}(?!['\"]?https?:){comeco}{separa}){JA}{valor}"
        for comeco, valor in (
            (rf"\"[^\"\n{separa}]+", r"([^\"\n]+)"),
            (rf"'[^'\n{separa}]+", r"([^'\n]+)"),
            (rf"(?:\"[^\"\n]*\"|[^\s'\"{separa}]+)", r"(\"[^\"\n]+\"|'[^'\n]+'|(?:\\[^\n]|[^\s'\"\\])+)"),
        )
    )


_H = r"(?:-[a-zA-Z]{0,10}H|--?header)"
_WEB = (  # -H "Cookie: id=abc"
    rf'(?i)(?<=\s)({_H}{_OU}"{_CABECALHO}){JA}([^"\n]+)',
    rf"(?i)(?<=\s)({_H}{_OU}'{_CABECALHO}){JA}([^'\n]+)",
    rf"(?i)(?<=\s)({_H}{_OU}{_CABECALHO.replace(' ', '')}(?:\\ )?){JA}((?:\\ |[^\s'\"])+)",
    rf"(?<=\s)(--cookie{_OU}){_VALOR}",
)
OPCOES = {  # (o que vem antes, a parte que some), para cada família de ferramentas
    "smb": (*_com_dono("(?:-U|--user)", "%"), rf"(?<=\s)(--password(?:=|{_E})){_VALOR}"),
    "enum4linux": (rf"(?<=\s)(-[pH]{_E}?){_VALOR}",),
    "snmp": (rf"(?<=\s)(-c{_E}?)(?!['\"]?(?:public|private)\b){_VALOR}", rf"(?<=\s)(-[AX]{_E}?){_VALOR}"),
    "curl": (
        *_com_dono(r"(?:-[a-zA-Z]{0,10}[uUE]|--(?:proxy-)?user|--cert)", ":"),
        *_WEB,
        rf"(?<=\s)(-[a-zA-Z]{{0,10}}b{_E}?)(?=\S{{0,200}}=){_VALOR}",  # sem o sinal de igual, é um arquivo
        rf"(?<=\s)(--(?:oauth2-bearer|pass){_OU}){_VALOR}",
    ),
    "whatweb": (*_com_dono("(?:-u|--user)", ":"), *_WEB, rf"(?<=\s)(-c{_E}?)(?=\S{{0,200}}=){_VALOR}"),
    "wget": _WEB,
    "httpx": _WEB,
}


def _das_opcoes(texto):
    """Esconde a senha escrita nas opções de um comando. Devolve (texto, quantas)."""
    total = 0

    def trocar(m):
        nonlocal total
        comando = m[0]
        for padrao in OPCOES[m[1]]:
            comando, n = re.subn(padrao, rf"\1{ESCONDIDO}", comando)
            total += n
        return comando

    return COM_OPCAO.sub(trocar, texto), total


def limpar(texto):
    """Tira cores e letras invisíveis, que separariam "senha" do valor dela ou inverteriam o texto."""
    return SEM_CORES.sub("", texto.replace("\u00a0", " ").translate(INVISIVEIS)).translate(CONTROLE)


def esconder(texto):
    """Devolve (texto sem os segredos, o que foi escondido). A lista vem vazia se não houver nada."""
    texto = limpar(texto)
    achados = []
    for nome, padrao in CHAVES:
        texto, n = re.subn(padrao, ESCONDIDO, texto, flags=re.S)
        if n:
            achados.append(nome)
    texto, n = CABECALHO.subn(lambda m: (m[1] or m[3]) + ESCONDIDO, texto)
    texto, varios = COOKIES.subn(lambda m: m[1] + re.sub(r"=[^;\s]+", f"={ESCONDIDO}", m[2]), texto)
    if n or varios:
        achados.append("um cookie ou uma credencial")
    texto, n = _das_opcoes(texto)
    if n:
        achados.append("uma senha do comando")
    texto, n = COM_ROTULO.subn(rf"\1{ESCONDIDO}", texto)
    if n:
        achados.append("uma senha ou chave")
    return texto, achados
