"""Grava em CSV uma linha por porta de cada máquina da investigação. Não usa o GTK.

O texto de cada serviço vem do alvo. Por isso, nenhuma célula pode virar fórmula no Excel ou no
LibreOffice. A planilha não guarda os achados, então gravar não marca a investigação como salva.
"""

import csv
import io
import unicodedata

import comparar
import investigacao
import relatorio_arquivo
from comum import SEM_CORES

FORMATO = ".csv"
CABECALHO = ("Máquina", "Porta", "Protocolo", "Estado", "Serviço", "Programa e versão")
FORMULA = ("=", "+", "-", "@")


def _celula(texto):
    """Texto em uma linha só, com um apóstrofo na frente se puder ser lido como fórmula."""
    texto = SEM_CORES.sub("", str(texto))
    perigo = texto.startswith(("\t", "\r"))
    texto = "".join(" " if unicodedata.category(c) in ("Cc", "Zl", "Zp") else c for c in texto)
    texto = relatorio_arquivo.cortar(texto).strip()
    # o NFKC pega também os sinais largos, como o "＝"
    perigo = perigo or unicodedata.normalize("NFKC", texto[:1]).startswith(FORMULA)
    return f"'{texto}" if perigo else texto


def _servicos(inv):
    """{(máquina, porta): nome do serviço}. Um nome conferido vale mais que o palpite pelo número."""
    nomes = {}
    for item in inv.itens:
        for maquina, b in investigacao.por_maquina(item.r) if item.r else ():
            if b["tipo"] != "porta" or not (nome := b.get("nome_servico")):
                continue
            chave = maquina, b["titulo"].split()[0]
            if not nome.endswith("?") or nomes.get(chave, "?").endswith("?"):
                nomes[chave] = nome
    return {chave: nome.rstrip("?") for chave, nome in nomes.items()}


def linhas(inv):
    """[(máquina, porta, protocolo, estado, serviço, programa e versão)], ainda sem tratar."""
    servicos, saida = _servicos(inv), []
    for maquina, portas in investigacao.maquinas(inv).items():
        for porta, (estado, programa) in portas.items():
            numero, _, protocolo = porta.partition("/")
            servico = servicos.get((maquina, porta), "")
            if programa.rstrip("?") == servico:
                programa = ""  # sem -sV, o resultado repete o nome do serviço
            estado = comparar.ESTADOS.get(estado, estado)
            saida.append((maquina, numero, protocolo, estado, servico, programa))
    return saida


def montar(inv):
    """Conteúdo do arquivo, em bytes: utf-8 com BOM e ";" entre as colunas."""
    saida = io.StringIO()
    escritor = csv.writer(saida, delimiter=";", quoting=csv.QUOTE_ALL)
    escritor.writerow(CABECALHO)
    escritor.writerows([_celula(c) for c in linha] for linha in linhas(inv))
    return saida.getvalue().encode("utf-8-sig")


def salvar(inv, caminho):
    """Grava a planilha, que só o usuário pode ler, e devolve o caminho. Lança OSError."""
    return relatorio_arquivo.gravar(caminho, FORMATO, montar(inv))
