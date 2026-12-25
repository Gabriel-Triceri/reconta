"""Explica avisos sobre chaves de API do subfinder e do theHarvester.

Muitas fontes dessas ferramentas só respondem a quem cadastrou uma chave. O caminho do arquivo e
o formato de cada ferramenta ficam em dados/ferramentas.json.
"""

import re

from comum import FERRAMENTAS, bloco

FALTOU = re.compile(
    r"^\[!\] (?:Source (?P<pulada>\S+) skipped: missing|Missing API key for (?P<sem_chave>[^.]+)"
    r"|Missing (?P<cse>CSE id))"
    r"|Cannot use the (?P<subfinder>\S+) source because there was no"
)
LIDO = re.compile(r"Read api-keys\.yaml from (\S+)|You can modify (\S+provider-config\.yaml)")
MAL_ESCRITO = re.compile(r"yaml\.(?:scanner|parser)\.\w+Error|Could not read providers from .*yaml: ")


def fonte_sem_chave(linha):
    """Nome da fonte que foi pulada por falta de chave, ou None."""
    m = FALTOU.search(linha)
    if not m:
        return None
    return "Google" if m["cse"] else (m["pulada"] or m["sem_chave"] or m["subfinder"]).strip()


def como_cadastrar(nome, texto=""):
    """Passo a passo para cadastrar uma chave. Usa o caminho que apareceu no resultado, se houver.

    A marca chaves diz ao balão para pôr o bloco no quadro "Chaves".
    """
    c = FERRAMENTAS[nome]["chaves"]
    lido = LIDO.search(texto)
    onde = f"Neste Kali, é {lido.group(1) or lido.group(2)}." if lido else c["onde"]
    return bloco(
        "mensagem",
        "Como cadastrar uma chave",
        "1. Crie uma conta no site da fonte e copie a chave.\n"
        f"2. Abra o arquivo {c['arquivo']}. {onde}\n"
        f"3. Preencha assim:\n{c['formato']}\n"
        f"Atenção: {c['cuidado']} A chave é só sua: não a mostre em prints nem a envie para o GitHub.",
        chaves="ver",
    )


def explicar(nome, linhas):
    """Blocos sobre chaves que faltam ou sobre o arquivo de chaves mal escrito."""
    texto, blocos = "\n".join(linhas), []
    if MAL_ESCRITO.search(texto):
        # o arquivo pode aparecer mais de uma vez; a última linha citada é a do erro
        numeros = re.findall(r"\bline (\d+)(?:, column|:)", texto)
        c = FERRAMENTAS[nome]["chaves"]
        blocos.append(
            bloco(
                "mensagem",
                "O arquivo de chaves está mal escrito",
                f"O {nome} não conseguiu ler o {c['arquivo']}."
                + (f" O problema está na linha {numeros[-1]}, ou logo antes dela." if numeros else "")
                + f"\nPróximo passo: compare com este formato:\n{c['formato']}\nAtenção: {c['cuidado']}",
                resumo="O arquivo de chaves está mal escrito.",
                chaves="erro",
            )
        )
    fontes = list(dict.fromkeys(f for linha in linhas if (f := fonte_sem_chave(linha))))
    if fontes:
        lista = ", ".join(fontes[:8]) + (f" e mais {len(fontes) - 8}" if len(fontes) > 8 else "")
        blocos += [
            bloco(
                "mensagem",
                "Fontes puladas",
                f"Faltou a chave de: {lista}. Sem ela, a fonte não é consultada. Não é um erro do comando,"
                " e as outras fontes continuam funcionando.\nMuitas chaves são gratuitas, com limite de uso.",
                chaves=str(len(fontes)),
            ),
            como_cadastrar(nome, texto),
        ]
    return blocos


def lista_de_fontes(linhas):
    """Blocos para o resultado de subfinder -ls: quantas fontes funcionam sem chave."""
    fontes = [m.groups() for x in linhas if (m := re.fullmatch(r"([a-z0-9][\w-]*)(?: ([*~]))?", x, re.I))]
    livres = [nome for nome, marca in fontes if not marca]
    com_chave = sum(marca == "*" for _, marca in fontes)
    opcional = sum(marca == "~" for _, marca in fontes)
    texto = f"Sem chave: {len(livres)}. Só com chave (*): {com_chave}."
    if opcional:
        texto += f" Chave opcional (~): {opcional}."
    if livres:
        texto += f"\nFuncionam sem chave: {', '.join(livres[:12])}" + ("…" if len(livres) > 12 else ".")
    return [
        bloco(
            "mensagem",
            f"{len(fontes)} fontes disponíveis",
            texto,
            resumo=f"{len(fontes)} fontes disponíveis.",
        ),
        como_cadastrar("subfinder", "\n".join(linhas)),
    ]
