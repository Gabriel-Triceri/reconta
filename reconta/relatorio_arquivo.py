"""Escreve o relatório de reconhecimento em um arquivo .html ou .md.

O resultado de um scan traz textos que o servidor do alvo escolheu. Por isso, tudo passa por _limpo e
pelo escape de cada formato: nada do que veio do alvo vira título, link ou código no relatório.
"""

import datetime
import html
import os
import re
import unicodedata

import comparar
import investigacao as inv_
import segredos
from comum import SEM_CORES
from rede import VERSAO

GRUPOS = {
    inv_.PRIMEIRO: "Corrija primeiro",
    inv_.DEPOIS: "Corrija depois",
    inv_.INFORMACAO: "Só informação",
}
MAX_ANEXO = 80  # linhas de cada resultado no fim do relatório
LIMITES = (
    "Este relatório é só de reconhecimento. Nenhuma falha foi explorada ou confirmada.",
    '"Possível, só pela versão" não prova que o problema existe. Confirme antes de concluir.',
    "A prioridade é uma sugestão. Quem conhece o sistema pode mudar a ordem.",
    "Não achar um problema não quer dizer que ele não exista.",
    "As horas são de quando cada resultado foi explicado no Reconta.",
)
CSS = """
body{font:16px/1.55 system-ui,sans-serif;color:#15202a;max-width:820px;margin:32px auto;padding:0 20px}
h1{margin:0}h2{margin:32px 0 8px;border-bottom:2px solid #14506f;padding-bottom:4px}h3{margin:20px 0 6px}
table{border-collapse:collapse;width:100%;margin:8px 0}
th,td{border-bottom:1px solid #d3dde4;padding:6px 10px 6px 0;text-align:left;vertical-align:top}
td,p,h1,h3{overflow-wrap:anywhere}.suave{color:#53636f}
.achado{background:#e3ecf2;border-radius:8px;padding:10px 14px;margin:10px 0;break-inside:avoid}
.p0{background:#fbe0e0}.p1{background:#fbedc8}.achado h3{margin:0 0 4px}.achado p{margin:4px 0}
pre{background:#f2f6f8;border-radius:6px;padding:8px 10px;white-space:pre-wrap;
  overflow-wrap:anywhere;font-size:13px}
@media print{body{margin:0;max-width:none}*{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
"""


def _limpo(texto):
    """Sem segredos, sem cores do terminal e sem caracteres invisíveis, que poderiam esconder ou inverter o texto."""
    texto = SEM_CORES.sub("", str(texto))
    texto = "".join(c for c in texto if c in "\n\t" or unicodedata.category(c) not in ("Cc", "Cf"))
    return segredos.esconder(texto)[0]


class Html:
    """Peças do relatório em HTML."""

    def __init__(self, titulo):
        self.partes = [
            "<!DOCTYPE html>",
            '<html lang="pt-BR"><head><meta charset="utf-8">',
            '<meta http-equiv="Content-Security-Policy"'  # o navegador não carrega nem roda nada de fora
            " content=\"default-src 'none'; style-src 'unsafe-inline'\">",
            '<meta name="viewport" content="width=device-width">',
            f"<title>{self.texto(titulo)}</title><style>{CSS}</style></head><body>",
            f"<h1>{self.texto(titulo)}</h1>",
        ]

    @staticmethod
    def texto(t):
        """Texto comum, com as quebras de linha."""
        return html.escape(_limpo(t)).replace("\n", "<br>")

    def titulo(self, t, nivel=2):
        """Título de uma parte."""
        self.partes.append(f"<h{nivel}>{self.texto(t)}</h{nivel}>")

    def paragrafo(self, t, suave=False):
        """Um parágrafo. suave deixa o texto mais claro."""
        self.partes.append(f"<p{' class=suave' if suave else ''}>{self.texto(t)}</p>")

    def tabela(self, cabecalho, linhas):
        """Uma tabela. O cabeçalho pode ficar vazio."""
        topo = "".join(f"<th>{self.texto(c)}</th>" for c in cabecalho)
        corpo = "".join("<tr>" + "".join(f"<td>{self.texto(c)}</td>" for c in x) + "</tr>" for x in linhas)
        self.partes.append(f"<table>{f'<tr>{topo}</tr>' if topo else ''}{corpo}</table>")

    def codigo(self, t):
        """Trecho do terminal."""
        self.partes.append(f"<pre>{html.escape(_limpo(t))}</pre>")

    def achado(self, a, numero, referencias):
        """Caixa com a cor da prioridade."""
        self.partes.append(f'<div class="achado p{a.prioridade}"><h3>{self.texto(a.titulo)}</h3>')
        self.paragrafo(a.texto)
        self.paragrafo(f"Por que esta prioridade: {a.motivo}")
        self.paragrafo(f"Certeza: {a.certeza}. Prova: item {numero}, às {a.item.hora:%H:%M}.")
        if a.prova:
            self.codigo("\n".join(a.prova))
        if referencias:
            links = ", ".join(
                f'<a href="{url}">{codigo}</a> ({self.texto(nome)})' for codigo, nome, url in referencias
            )
            self.partes.append(f'<p class="suave">Referências: {links}</p>')
        self.partes.append("</div>")

    def fim(self):
        """O arquivo inteiro."""
        return "\n".join([*self.partes, "</body></html>", ""])


class Markdown:
    """As mesmas peças em Markdown."""

    def __init__(self, titulo):
        self.partes = [f"# {self.linha(titulo)}"]

    @staticmethod
    def linha(t):
        """Texto em uma linha só, sem nada que o Markdown entenda como comando."""
        t = " ".join(_limpo(t).split())
        return re.sub(r"([\\`*_{}\[\]<>|#~])", r"\\\1", t)

    def texto(self, t):
        """Texto comum, com as quebras de linha."""
        return "  \n".join(self.linha(x) for x in str(t).split("\n"))

    def titulo(self, t, nivel=2):
        """Título de uma parte."""
        self.partes.append(f"{'#' * nivel} {self.linha(t)}")

    def paragrafo(self, t, suave=False):
        """Um parágrafo."""
        self.partes.append(self.texto(t))

    def tabela(self, cabecalho, linhas):
        """Uma tabela. O Markdown exige um cabeçalho, mesmo vazio."""
        n = len(linhas[0]) if linhas else len(cabecalho)
        todas = [list(cabecalho) or [""] * n, ["---"] * n]
        prontas = [todas[0], *linhas]
        texto = ["| " + " | ".join(self.linha(c) for c in x) + " |" for x in prontas]
        self.partes.append("\n".join([texto[0], "| " + " | ".join(todas[1]) + " |", *texto[1:]]))

    def codigo(self, t):
        """Trecho do terminal. A cerca é maior que qualquer sequência de crases do texto."""
        t = _limpo(t)
        cerca = "`" * max(3, 1 + max((len(x) for x in re.findall(r"`+", t)), default=0))
        self.partes.append(f"{cerca}\n{t}\n{cerca}")

    def achado(self, a, numero, referencias):
        """Título, motivo e prova."""
        self.titulo(a.titulo, 4)
        self.paragrafo(a.texto)
        self.paragrafo(f"Por que esta prioridade: {a.motivo}")
        self.paragrafo(f"Certeza: {a.certeza}. Prova: item {numero}, às {a.item.hora:%H:%M}.")
        if a.prova:
            self.codigo("\n".join(a.prova))
        if referencias:
            links = ", ".join(f"[{codigo}]({url}) ({self.linha(nome)})" for codigo, nome, url in referencias)
            self.partes.append(f"Referências: {links}")

    def fim(self):
        """O arquivo inteiro."""
        return "\n\n".join(self.partes) + "\n"


FORMATOS = {".html": Html, ".md": Markdown}


def _referencias(codigos):
    """[(código, nome em português, endereço)]."""
    guia = "https://owasp.org/www-project-web-security-testing-guide/"
    return [
        (
            c,
            inv_.REFERENCIAS["nomes"][c],
            f"https://cwe.mitre.org/data/definitions/{c[4:]}.html" if c.startswith("CWE") else guia,
        )
        for c in codigos
    ]


def _plural(n, um, varios):
    return f"{n} {um if n == 1 else varios}"


def montar(inv, formato):
    """Texto do arquivo inteiro. formato é ".html" ou ".md"."""
    d = FORMATOS[formato]("Relatório de reconhecimento")
    agora, achados, maquinas = datetime.datetime.now(), inv_.achados(inv), inv_.maquinas(inv)
    d.paragrafo(f"{inv.nome}. Começou em {inv.inicio:%d/%m/%Y às %H:%M} e foi salvo às {agora:%H:%M}.", True)
    d.tabela([], [("Alvo", inv.alvo or "não informado"), ("Autorização", inv.autorizacao or "não informada")])

    d.titulo("Resumo")
    abertas = sum(estado == "open" for portas in maquinas.values() for estado, _ in portas.values())
    contas = [_plural(sum(a.prioridade == p for a in achados), "ponto", "pontos") for p in GRUPOS]
    d.paragrafo(
        f"{_plural(len(inv.itens), 'resultado analisado', 'resultados analisados')},"
        f" {_plural(len(maquinas), 'máquina', 'máquinas')} com portas vistas e"
        f" {_plural(abertas, 'porta aberta', 'portas abertas')}."
    )
    d.tabela(["Prioridade", "Quantidade"], list(zip(GRUPOS.values(), contas, strict=True)))

    d.titulo("O que merece atenção")
    if not achados:
        d.paragrafo("Nada chamou a atenção nos resultados analisados.")
    for prioridade, nome in GRUPOS.items():
        grupo = [a for a in achados if a.prioridade == prioridade]
        for maquina in dict.fromkeys(a.maquina for a in grupo):
            d.titulo(f"{nome}: {maquina}", 3)
            for a in grupo:
                if a.maquina == maquina:
                    d.achado(a, inv.itens.index(a.item) + 1, _referencias(a.codigos))

    if maquinas:
        d.titulo("Portas de cada máquina")
    for maquina, portas in maquinas.items():
        d.titulo(maquina, 3)
        d.tabela(
            ["Porta", "Situação", "Programa ou serviço"],
            [(p, comparar.ESTADOS.get(e, e), prog or "não identificado") for p, (e, prog) in portas.items()],
        )

    if mapa := inv_.mapa(inv):
        d.titulo("Mapa do que foi testado")
        d.tabela(
            ["Máquina", "Portas abertas", "Com versão", "O que falta ver"],
            [(m, abertas, n, falta or "nada desta lista") for m, abertas, n, falta in mapa],
        )

    d.titulo("Etapas do reconhecimento")
    d.tabela(
        ["Etapa", "Situação", "Próximo comando"],
        [
            (e["nome"], situacao, comando if situacao == "falta" else "")
            for e, situacao, comando in inv_.etapas(inv)
        ],
    )

    d.titulo("Linha do tempo")
    d.tabela(
        ["Item", "Hora", "O que foi feito", "Nota"],
        [(i, f"{x.hora:%d/%m %H:%M}", x.comando, x.nota) for i, x in enumerate(inv.itens, 1)],
    )

    d.titulo("Limites")
    for limite in LIMITES:
        d.paragrafo(limite)

    d.titulo("Resultados completos")
    for i, item in enumerate(inv.itens, 1):
        d.titulo(f"Item {i}: {item.titulo}", 3)
        for extra in item.extras:
            d.paragrafo(extra)
        linhas = item.texto.split("\n")
        d.codigo("\n".join(linhas[:MAX_ANEXO]))
        if len(linhas) > MAX_ANEXO:
            d.paragrafo(f"Mostrei {MAX_ANEXO} de {len(linhas)} linhas.", True)
    d.paragrafo(f"Feito com o Reconta {VERSAO}, a partir de resultados selecionados pela pessoa.", True)
    return d.fim()


def nome_sugerido(inv, formato):
    """Nome de arquivo sem acento nem espaço."""
    simples = unicodedata.normalize("NFKD", inv.nome).encode("ascii", "ignore").decode().lower()
    return f"relatorio-{re.sub(r'[^a-z0-9]+', '-', simples).strip('-')[:60] or 'reconhecimento'}{formato}"


def salvar(inv, caminho, formato):
    """Grava o arquivo, que só o usuário pode ler, e devolve o caminho. Lança OSError."""
    if not caminho.lower().endswith(formato):
        caminho += formato
    texto = montar(inv, formato)
    with open(caminho, "w", encoding="utf-8", opener=lambda c, m: os.open(c, m, 0o600)) as f:
        f.write(texto)
    inv.salvo = True
    return caminho
