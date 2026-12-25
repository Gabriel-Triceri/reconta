"""Junta o que a pessoa explicou durante uma investigação e tira daí as conclusões do relatório.

Tudo fica na memória até a pessoa salvar. Não usa a internet: aproveita só as consultas já feitas.
O texto do relatório é montado em relatorio_arquivo.py.
"""

import dataclasses
import datetime
import re

import curiosidades
import dominio
import falhas
import trilha
from comum import carregar
from nmap import achar_versoes

REFERENCIAS = carregar("referencias.json")
SEM_ALVO = "Alvo não informado"
PRIMEIRO, DEPOIS, INFORMACAO = range(3)
VISTO, POSSIVEL = "Visto no resultado", "Possível, só pela versão"
SEM_SENHA = re.compile(
    r"sem senha|sem pedir senha|sem login|sem controle|exposta|usuário anonymous|\(VNC\)|Heartbleed", re.I
)
MAX_PROVA = 3  # linhas do resultado mostradas em cada achado
MAX_LINHA = 200


@dataclasses.dataclass(eq=False)  # dois itens iguais ainda são dois itens
class Item:
    """Uma explicação guardada. r é a resposta de motor.explicar, ou None na ficha de um domínio."""

    hora: datetime.datetime
    titulo: str
    detalhe: str
    texto: str
    r: dict | None = None
    extras: list = dataclasses.field(default_factory=list)  # a mesma lista do balão, que ainda pode crescer
    dominio: str = ""
    ficha: dict | None = None
    escondeu: bool = False
    nota: str = ""

    @property
    def comando(self):
        """O comando que gerou o resultado, se a pessoa o selecionou."""
        if self.ficha is not None:
            return f"ficha de {self.dominio}, no Reconta"
        comandos = [
            b["titulo"]
            for b in self.r["blocos"]
            if b["tipo"] == "secao" and not b["titulo"].startswith("Resultado de")
        ]
        return "; ".join(comandos) or f"resultado de {self.r['ferramenta']} (comando não selecionado)"


@dataclasses.dataclass
class Achado:
    """Um ponto do relatório, com o motivo da prioridade e a prova."""

    prioridade: int
    titulo: str
    texto: str
    motivo: str
    certeza: str
    maquina: str
    item: Item
    prova: list
    codigos: list  # CWE e WSTG


def maquina_do_alvo(alvo):
    """Só o endereço: https://site.com:8080/a vira site.com."""
    return re.sub(r"^\w+://", "", alvo or "").split("/")[0].split(":")[0] or SEM_ALVO


class Investigacao:
    """Nome, alvo, autorização e os itens, na ordem em que entraram."""

    def __init__(self, nome, alvo="", autorizacao=""):
        self.nome = nome.strip() or f"Investigação de {datetime.date.today():%d/%m/%Y}"
        self.alvo, self.autorizacao = alvo.strip(), autorizacao.strip()
        self.inicio = datetime.datetime.now()
        self.itens = []
        self.salvo = True  # ainda não há nada a perder

    def mudou(self):
        """Marca que há algo que ainda não foi para o arquivo."""
        self.salvo = False

    def _guardar(self, item):
        self.itens.append(item)
        self.mudou()
        return item

    def acrescentar(self, texto, r, extras, escondeu=False):
        """Guarda um resultado e devolve o item. Comando ainda sem resultado, dúvida e repetido não entram.

        Se o mesmo texto já estiver guardado, devolve o item antigo.
        """
        if not (r["resultado"] and r["nivel"]):
            return None
        for item in self.itens:
            if item.texto == texto:
                item.r, item.extras = r, extras
                return item
        portas = maquinas_do_resultado(r)
        if len(portas) == 1:
            titulo = f"Portas de {next(iter(portas))}"
        elif portas:
            titulo = f"Portas de {len(portas)} máquinas"
        else:
            titulo = f"{r['ferramenta']}: {r['dominio'] or r['alvo'] or 'resultado'}"
        agora = datetime.datetime.now()
        return self._guardar(Item(agora, titulo, r["resumo"], texto, r, extras, escondeu=escondeu))

    def acrescentar_ficha(self, nome, ficha):
        """Guarda a ficha de um domínio, ou atualiza a que já existe."""
        for item in self.itens:
            if item.dominio == nome:
                if item.ficha != ficha:
                    item.ficha, item.texto = dict(ficha), dominio.ficha(nome, ficha)
                    self.mudou()
                return item
        texto = dominio.ficha(nome, ficha)
        agora = datetime.datetime.now()
        return self._guardar(
            Item(
                agora, f"Domínio {nome}", "Ficha com fontes públicas", texto, dominio=nome, ficha=dict(ficha)
            )
        )

    def tirar(self, item):
        """Remove um item."""
        self.itens.remove(item)
        self.mudou()

    def anotar(self, item, nota):
        """Troca a nota de um item."""
        if nota.strip() != item.nota:
            item.nota = nota.strip()
            self.mudou()


# ---- Conclusões ----


def _endereco(titulo):
    """O IP em "Resultado de nome (IP)", para a mesma máquina não aparecer com dois nomes."""
    nome, _, ip = titulo.removeprefix("Resultado de ").partition(" (")
    return ip.split(")")[0] or nome.split(" ")[0]


def _por_maquina(r):
    """Gera (máquina, bloco) para cada bloco do resultado."""
    maquina = maquina_do_alvo(r["dominio"] or r["alvo"])
    for b in r["blocos"]:
        if b["tipo"] == "secao":
            if b["titulo"].startswith("Resultado de "):
                maquina = _endereco(b["titulo"])
        else:
            yield maquina, b


def maquinas_do_resultado(r):
    """{máquina: {porta: (estado, programa)}} de um resultado."""
    maquinas = {}
    for maquina, b in _por_maquina(r):
        if b["tipo"] == "porta" and "/" in b["titulo"]:
            porta = b["titulo"].split()[0]
            maquinas.setdefault(maquina, {})[porta] = (b["estado"], b.get("servico") or "")
    return maquinas


def maquinas(inv):
    """As portas de todas as máquinas. O resultado mais novo vale mais, sem perder a versão já descoberta."""
    todas = {}
    for item in inv.itens:
        for maquina, portas in maquinas_do_resultado(item.r).items() if item.r else ():
            juntas = todas.setdefault(maquina, {})
            for porta, (estado, programa) in portas.items():
                antes = juntas.get(porta, ("", ""))
                if antes[0] == estado and achar_versoes(antes[1]) and not achar_versoes(programa):
                    programa = antes[1]
                juntas[porta] = (estado, programa)
    return {m: dict(sorted(p.items(), key=lambda x: int(x[0].split("/")[0]))) for m, p in todas.items()}


def _linhas(texto, *trechos):
    """As primeiras linhas do resultado que têm um dos trechos."""
    achadas = [linha.strip() for linha in texto.split("\n") if any(t and t in linha for t in trechos)]
    return [x[:MAX_LINHA] + ("…" if len(x) > MAX_LINHA else "") for x in achadas[:MAX_PROVA]]


def _dos_alertas(item):
    """Alertas dos scripts do nmap e qualquer outra explicação do alvo que traga como corrigir."""
    for maquina, b in _por_maquina(item.r):
        if b["tipo"] != "alerta" and "Como corrigir:" not in b["texto"]:
            continue
        corpo = b["texto"].split("\n")
        resposta = next((x.removeprefix("Resposta: ") for x in corpo if x.startswith("Resposta: ")), "")
        grave = SEM_SENHA.search(b["titulo"] + " " + corpo[0])
        if b["tipo"] == "script":
            prioridade, motivo = INFORMACAO, "Vale conferir: pode ser normal neste servidor."
        elif grave:
            prioridade, motivo = PRIMEIRO, "Dá acesso ou mostra dados sem controle."
        else:
            prioridade, motivo = DEPOIS, "Enfraquece a proteção do serviço."
        citados = resposta.rstrip("…") if resposta else corpo[0].split(":")[0]
        prova = _linhas(item.texto, *re.split(r"[;,] ", citados))
        if resposta and not prova:
            prova = [resposta]
        texto = "\n".join(x for x in corpo if x and not x.startswith("Resposta: "))
        yield Achado(
            prioridade,
            b["titulo"],
            texto,
            motivo,
            VISTO,
            maquina,
            item,
            prova,
            _codigos(b["titulo"], resposta),
        )


def _codigos(titulo, resposta=""):
    """Referências CWE e WSTG do achado. Vem vazio quando nenhuma serve bem."""
    achados = [
        c
        for regra in REFERENCIAS["regras"]
        if re.search(regra["padrao"], titulo) or (resposta and re.search(regra["padrao"], resposta))
        for c in regra["codigos"]
    ]
    return list(dict.fromkeys(achados))


def _versoes(item):
    """Gera (máquina, versão) para cada programa do resultado."""
    achadas = [
        (maquina, v)
        for maquina, b in _por_maquina(item.r)
        if b["tipo"] == "porta"
        for v in achar_versoes(b.get("servico") or "")
    ]
    com_dono = {(v["nome"], v["versao"]) for _, v in achadas}
    sozinha = maquina_do_alvo(item.r["dominio"] or item.r["alvo"])
    return achadas + [(sozinha, v) for v in item.r["versoes"] if (v["nome"], v["versao"]) not in com_dono]


def _das_versoes(item):
    for maquina, v in _versoes(item):
        nome = f"{v['nome']} {v['versao']}"
        prova = _linhas(item.texto, v["versao"])
        ressalva = (
            "\nA distribuição do sistema pode já ter corrigido sem mudar a versão." if v["distro"] else ""
        )

        def achado(prioridade, titulo, texto, motivo, maquina=maquina, prova=prova):
            return Achado(prioridade, titulo, texto, motivo, POSSIVEL, maquina, item, prova, _codigos(titulo))

        fim = curiosidades.suporte_ja_consultado(v)
        if fim and "não recebe mais correções" in fim:
            yield achado(
                DEPOIS,
                f"{nome} sem suporte",
                f"{fim}\nComo corrigir: atualize para uma versão que ainda recebe correções.",
                "Falhas novas não serão corrigidas nesta versão.",
            )
        lista = falhas.ja_consultadas(v["cpe"], v["versao"])
        if lista is None:
            yield achado(
                INFORMACAO,
                f"{nome}: falhas não consultadas",
                "Ninguém consultou as falhas conhecidas desta versão durante a investigação.",
                "Falta conferir. Não quer dizer que seja seguro.",
            )
        elif lista:
            yield _das_falhas(nome, lista, ressalva, achado)


def _das_falhas(nome, lista, ressalva, achado):
    """Um só achado com as falhas mais urgentes de um programa."""
    reais = [f for f in lista if f["ataques"]]
    graves = [f for f in lista if f["gravidade"] in ("crítica", "alta")]
    linhas = [f"{len(lista)} falhas possíveis no NVD." if len(lista) > 1 else "1 falha possível no NVD."]
    for f in lista[:MAX_PROVA]:
        chance = f", chance de exploração em 30 dias: {f['epss'] * 100:.0f}%" if f["epss"] else ""
        uso = ", já usada em ataques reais" if f["ataques"] else ""
        linhas.append(f"{f['id']}: gravidade {f['gravidade']}{chance}{uso}. {f['resumo'] or ''}".strip())
    correcao = next((f["correcao"] for f in lista if f["correcao"]), None)
    linhas.append(
        f"Como corrigir: {'use a ' + correcao if correcao else 'atualize para a versão mais nova'}."
    )
    if reais:
        motivo = "Há falha desta versão usada em ataques reais."
    else:
        motivo = "Há falhas graves para esta versão." if graves else "As falhas têm gravidade média ou baixa."
    prioridade = PRIMEIRO if reais else DEPOIS if graves else INFORMACAO
    return achado(prioridade, f"{nome} com falhas conhecidas", "\n".join(linhas) + ressalva, motivo)


def _da_ficha(item):
    dns = item.ficha.get("dns")
    if not isinstance(dns, dict) or not dns["existe"]:
        return
    for sigla, (titulo, texto, classe) in dominio.protecao(dns).items():
        if classe == "aviso":
            prova = [f"{sigla.upper()} no DNS: {dns[sigla] or 'nenhum registro'}"]
            motivo = "Facilita o e-mail falso com o nome do domínio."
            yield Achado(DEPOIS, titulo, texto, motivo, VISTO, item.dominio, item, prova, [])


def achados(inv):
    """Tudo o que merece atenção, do mais urgente para o menos. O item mais novo vale mais."""
    unicos = {}
    for item in inv.itens:
        novos = _da_ficha(item) if item.r is None else [*_dos_alertas(item), *_das_versoes(item)]
        for a in novos:
            unicos[a.maquina, a.titulo] = a
    return sorted(unicos.values(), key=lambda a: a.prioridade)


def etapas(inv):
    """[(etapa, situação, comando)]. situação é "feita", "falta" ou "sem domínio"."""
    feitas, comandos, tem_dominio = set(), {}, False
    for item in inv.itens:
        if item.r is None:
            tem_dominio = True
            respondeu = {f for f in dominio.FONTES if isinstance(item.ficha.get(f), dict)}
            feitas |= {i for i, f in enumerate(("registro", "dns", "nomes")) if f in respondeu}
            continue
        tem_dominio = tem_dominio or bool(item.r["dominio"])
        if t := item.r["trilha"]:
            feitas.add(t["atual"])
            comandos |= {i: e["comando"] for i, e in enumerate(t["etapas"]) if e["comando"]}
        if item.r["portas"]:  # quem viu as portas já sabe que a máquina está ligada
            feitas |= {trilha.MAQUINAS, trilha.PORTAS}
    lista = []
    for i, e in enumerate(trilha.ETAPAS):
        de_dominio = i < trilha.MAQUINAS
        situacao = "feita" if i in feitas else "sem domínio" if de_dominio and not tem_dominio else "falta"
        lista.append((e, situacao, comandos.get(i) or f"{e['exemplo']} (exemplo)"))
    return lista


def mapa(inv):
    """[(máquina, portas abertas, programas com versão, o que falta)] do que já foi testado."""
    todas = maquinas(inv)
    ligadas = [
        _endereco(b["titulo"])
        for item in inv.itens
        for b in (item.r["blocos"] if item.r else ())
        if b["tipo"] == "secao" and b["titulo"].startswith("Resultado de ")
    ]
    linhas = []
    for maquina in dict.fromkeys([*todas, *ligadas]):
        portas = todas.get(maquina, {})
        abertas = {p: programa for p, (estado, programa) in portas.items() if estado == "open"}
        com_versao = [p for p, programa in abertas.items() if re.search(r"\d", programa)]
        faltam = [f"versão da {p}" for p in abertas if p not in com_versao]
        if not portas:
            faltam.append("portas")
        elif not _todas_as_portas(inv, maquina):
            faltam.append("as portas menos comuns (nmap -p-)")
        linhas.append((maquina, ", ".join(abertas) or "nenhuma vista", len(com_versao), ", ".join(faltam)))
    return linhas


def _todas_as_portas(inv, maquina):
    """A pessoa selecionou um comando que testa todas as portas desta máquina?"""
    return any(
        re.search(r"\s(?:-p-|-p\s*1-65535)(?:\s|$)", item.comando)
        and maquina in maquinas_do_resultado(item.r)
        for item in inv.itens
        if item.r
    )
