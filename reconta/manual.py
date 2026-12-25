"""Lê a ajuda das ferramentas instaladas neste computador.

Só roda os pedidos de ajuda da lista fixa em ferramentas.json (como "nmap --help").
Nunca roda o comando que o usuário selecionou.
"""

import re
import shutil
import subprocess

from comum import FERRAMENTAS, SEM_CORES

AJUDA = {"-h", "--help", "-V", "--version", "-version", "-v"}
DOIS_PONTOS = ("nmap", "masscan")  # na ajuda deles, a explicação vem depois de ": "
NOME_LONGO = r"(?:/--[\w-]+)?"  # como em -g/--source-port
_textos, _opcoes = {}, {}


def caminho(nome):
    """Onde o programa está, mesmo que /usr/sbin não esteja no PATH da pessoa. None se não existir."""
    programa = FERRAMENTAS[nome]["ajuda"][0]
    return shutil.which(programa) or shutil.which(programa, path="/usr/sbin:/sbin")


def instalada(nome):
    """True se a ferramenta existe neste computador."""
    return caminho(nome) is not None


def texto(nome):
    """Texto da ajuda, ou '' se a ferramenta não estiver instalada ou não responder.

    sem_ajuda marca as que fazem mais do que mostrar a ajuda: o amass baixa arquivos ao abrir.
    """
    if nome not in _textos:
        saida = ""
        programa = None if FERRAMENTAS[nome].get("sem_ajuda") else caminho(nome)
        if programa:
            try:
                p = subprocess.run(
                    [programa, *FERRAMENTAS[nome]["ajuda"][1:]],
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=20,
                    stdin=subprocess.DEVNULL,
                    cwd="/",
                )
                saida = SEM_CORES.sub("", p.stdout + "\n" + p.stderr).replace("\t", "        ")
            except (OSError, subprocess.SubprocessError):
                saida = ""
        _textos[nome] = saida
    return _textos[nome]


def separar(ajuda, nome):
    """Transforma o texto da ajuda em {opção: explicação original}."""
    achadas, atual, recuo = {}, None, 0
    for linha in ajuda.split("\n"):
        limpa = linha.strip()
        if not limpa:
            atual = None
            continue
        espaco = len(linha) - len(linha.lstrip())
        if re.match(r"[-+]{1,2}(?:\[no\])?[A-Za-z0-9]", limpa):
            m = (
                re.match(r"(.+?):\s+(.*)$|(.+?)\s{2,}(.*)$|(.+)$", limpa)
                if nome in DOIS_PONTOS
                else re.match(r"()()(.+?)\s{2,}(.*)$|(.+)$", limpa)
            )
            cabeca = m.group(1) or m.group(3) or m.group(5)
            nomes = re.findall(r"(?<![\w\]])[-+]{1,2}(?:\[no\])?[A-Za-z0-9][\w-]*", cabeca)
            if nome == "nmap" and re.match(r"-\w+(/-?\w+)+", cabeca):
                nomes += ["-" + p.lstrip("-") for p in re.match(r"[-\w/]+", cabeca).group().split("/")]
            atual, recuo = [], espaco
            atual.append(limpa)
            for n in nomes:
                if "[no]" in n:
                    achadas.setdefault(n.replace("[no]", ""), atual)
                    achadas.setdefault(n.replace("[no]", "no"), atual)
                else:
                    achadas.setdefault(n, atual)
        elif atual is not None and espaco > recuo and len(atual) < 5:
            atual.append(limpa)
        else:
            atual = None
    return {k: re.sub(r"\s+", " ", " ".join(v)) for k, v in achadas.items()}


def opcoes(nome):
    """Opções da ajuda instalada, lidas uma vez e guardadas na memória."""
    if nome not in _opcoes:
        _opcoes[nome] = separar(texto(nome), nome)
    return _opcoes[nome]


def procurar(nome, opcao):
    """Explicação original da opção, ou None."""
    todas = opcoes(nome)
    opcao = opcao.split("=")[0]
    return todas.get(opcao) or (todas.get("-" + opcao) if opcao.startswith("-") else None)


def pede_valor(nome, opcao):
    """True se o manual mostra que a opção vem seguida de um valor.

    Exemplos: "-D <decoy1>" e "-g/--source-port <portnum>".
    """
    t = procurar(nome, opcao) or ""
    return "=" not in opcao and bool(
        re.search(
            re.escape(opcao) + r"(?:/--[\w-]+)?(?:\s+<|=|\s+[A-Z][A-Z_]+\b|\s+(?:string|int|value)\b)", t
        )
    )


def sumiu(nome, opcao, apelidos=()):
    """True se a ajuda desta versão existe, mas não cita uma opção que ela deveria citar."""
    if opcao in AJUDA or opcao in FERRAMENTAS[nome].get("fora_da_ajuda", []) or len(opcoes(nome)) < 8:
        return False
    return not any(procurar(nome, o) for o in (opcao, *apelidos))


if __name__ == "__main__":  # usado por instalar.sh: lista as ferramentas que faltam
    print(" ".join(nome for nome in FERRAMENTAS if not instalada(nome)))
