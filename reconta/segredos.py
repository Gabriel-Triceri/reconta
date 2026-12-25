"""Esconde senhas e chaves que vieram na seleção sem querer.

O segredo some antes de o texto ser mostrado, guardado ou enviado. Uma senha solta, sem nada em
volta que diga que é uma senha, não pode ser reconhecida.
"""

import re

ESCONDIDO = "[escondido]"
CHAVES = [  # (o que é, padrão que casa com o segredo inteiro)
    ("uma chave privada", r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    (
        "uma chave de acesso",
        r"\b(?:gsk_\w{20,}|sk-[\w-]{20,}|gh[pousr]_\w{30,}|github_pat_\w{30,}|xox[abprs]-[\w-]{10,}"
        r"|AKIA[0-9A-Z]{16}\b|AIza[\w-]{35}|eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]+)",
    ),
    ("uma senha protegida (hash)", r"(?<=:)\$(?:1|5|6|y|2[aby])\$[^\s:]+"),
]
COM_ROTULO = re.compile(  # senha=abc, password: abc, key: abc, https://usuario:abc@site
    r"(?i)((?:senha|password|passwd|pwd|secret|token|api[_-]?key)[\"']?\s*[:=]\s*[\"']?"
    r"|^\s*key:\s+(?=\S{12})|://[^\s/:@]+:(?=[^\s/@]+@))"
    r"(?!\[|<|\$|SUA_|none\b|null\b|true\b|false\b|Traceback\b|fallback_getpass\b)([^\s\"'&;,@]{4,})",
    re.M,
)

CABECALHO = re.compile(  # Set-Cookie: id=abc; Cookie: id=abc; Authorization: Bearer abc
    r"(?im)^((?:[<>] )?(?:(?:set-)?cookie:\s*[^=;\s]+=|authorization:\s*\w+\s+))([^;\s\[]{4,})"
)

COM_OPCAO = re.compile(r"\b(smb|enum4linux|snmp)[\w-]* .*")  # do nome da ferramenta até o fim da linha
OPCAO = {  # smbclient -U ana%senha, enum4linux -p senha, snmpwalk -c comunidade
    "smb": r"(?<=\s)((?:-U|--user)[ =]?['\"]?[^\s%'\"]+%|--password[ =])",
    "enum4linux": r"(?<=\s)(-p )",
    "snmp": r"(?<=\s)(-(?:c ?(?!public\b|private\b)|[AX] ))",
}


def _das_opcoes(texto):
    """Esconde a senha escrita nas opções de um comando. Devolve (texto, quantas)."""
    total = 0

    def trocar(m):
        nonlocal total
        linha, n = re.subn(OPCAO[m[1]] + r"([^\s'\"\[]+)", rf"\1{ESCONDIDO}", m[0])
        total += n
        return linha

    return COM_OPCAO.sub(trocar, texto), total


def esconder(texto):
    """Devolve (texto sem os segredos, o que foi escondido). A lista vem vazia se não houver nada."""
    achados = []
    for nome, padrao in CHAVES:
        texto, n = re.subn(padrao, ESCONDIDO, texto, flags=re.S)
        if n:
            achados.append(nome)
    texto, n = CABECALHO.subn(rf"\1{ESCONDIDO}", texto)
    if n:
        achados.append("um cookie ou uma credencial")
    texto, n = _das_opcoes(texto)
    if n:
        achados.append("uma senha do comando")
    texto, n = COM_ROTULO.subn(rf"\1{ESCONDIDO}", texto)
    if n:
        achados.append("uma senha ou chave")
    return texto, achados
