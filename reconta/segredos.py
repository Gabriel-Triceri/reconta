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

OPCAO = re.compile(  # smbclient -U ana%senha, enum4linux -p senha, snmpwalk -c comunidade
    r"(\bsmb\w+ [^\n]*?(?:-U|--user)[ =]?['\"]?[^\s%'\"]+%|\bsmb\w+ [^\n]*?--password[ =]"
    r"|\benum4linux(?:-ng)? [^\n]*?-p |\bsnmp\w+ [^\n]*?-(?:c ?(?!public\b|private\b)|[AX] ))"
    r"([^\s'\"\[]+)"
)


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
    texto, n = OPCAO.subn(rf"\1{ESCONDIDO}", texto)
    if n:
        achados.append("uma senha do comando")
    texto, n = COM_ROTULO.subn(rf"\1{ESCONDIDO}", texto)
    if n:
        achados.append("uma senha ou chave")
    return texto, achados
