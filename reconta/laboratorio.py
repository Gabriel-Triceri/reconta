"""Missões do laboratório: sorteia a máquina de mentira e confere o que a pessoa descobriu.

Não liga serviço nem roda comando. Os textos ficam em dados/laboratorio.json.
"""

import datetime
import random
import re
from dataclasses import dataclass, field

import investigacao
import motor
import por_servico
from comum import DADOS, carregar
from nmap import achar_versoes

LAB = carregar("laboratorio.json")
FASES = LAB["fases"]
SITE = DADOS / "site_escola"
MAX_COMANDO = 200
CABECALHO = re.compile(r"^[ \t<|_]*(?:Server|X-Powered-By):.{0,200}", re.M | re.I)
CONECTOU = re.compile(r"^\*[ \t]+(?:Connected to|Trying)[ \t]+([\w.-]{1,100})", re.M)
RECUSOU = re.compile(r"curl: \(7\)")
NAO_RESPONDEU = re.compile(r"Host seems down|curl: \(28\)")
UDP_SEM_SUDO = re.compile(r"requires root privileges", re.I)
NOTA_DO_PAINEL = re.compile(r"painel antigo continua ligado")
COMANDO_NA_TELA = re.compile(r"^[^\n$#]{0,100}[$#] +((?:sudo +)?(?:curl|wget|nmap)\b.{1,300})", re.M)
MASSCAN = re.compile(r"\bmasscan\b")
PORTAS_PEDIDAS = re.compile(r"(?:^|\s)-p\s*([\d,-]{1,200})(?=\s|;|$)")
ESCONDIDAS_PELO_NMAP = re.compile(r"^Not shown: (.{1,200})$", re.M)

OUTRO_ALVO = "Este resultado é de outro endereço. O alvo do laboratório é {alvo}."
SEM_MAQUINA = "Não vi de qual máquina é este resultado. Selecione desde a linha do comando."
SO_COMANDO = "Vi só o comando. Rode no terminal e selecione também o resultado."
SEM_RESULTADO = "Não achei um resultado aqui. Selecione desde a linha do comando até o fim da resposta."
PORTA_RECUSOU = (
    "Essa porta não aceitou a conexão. Confira o número, se o endereço começa com http:// e se o comando"
    " rodou no terminal do laboratório."
)
SEM_MASSCAN = "O masscan não funciona dentro do laboratório. Use o nmap."
SEM_REDE_UDP = "O scan de UDP precisa do sudo. Escreva sudo antes do comando."
SEM_RESPOSTA = "A máquina não respondeu. Rode o comando no terminal do laboratório, aberto pelo Reconta."


@dataclass
class Conferencia:
    """O que um resultado cumpriu. Se não cumpriu nada, o aviso diz para onde olhar."""

    cumpridas: list[dict] = field(default_factory=list)  # {"numero", "frase", "importa"}
    aviso: str = ""
    outro_alvo: bool = False


def _arquivo_do_site(nome, **trocas):
    """O conteúdo de um arquivo do site da escola, com o que está entre colchetes trocado."""
    conteudo = (SITE / nome).read_text(encoding="utf-8")
    for chave, valor in trocas.items():
        conteudo = conteudo.replace(f"[{chave}]", valor)
    return conteudo


def _site_da_escola(titulo):
    """As páginas do site da escola, iguais em todas as fases: {caminho: conteúdo}."""
    outras = ("avisos.html", "calendario.html", "contato.html", "estilo.css", "sol.svg")
    return {
        "/": _arquivo_do_site("inicio.html", titulo=titulo),
        **{f"/{nome}": _arquivo_do_site(nome) for nome in outras},
    }


def _pistas(rng, porta_do_painel):
    """As páginas com as pistas, e o que a pessoa vai procurar nelas."""
    pasta, arquivo, contato = (rng.choice(LAB[lista]) for lista in ("pastas", "arquivos", "contatos"))
    paginas = {
        "/robots.txt": f"User-agent: *\nDisallow: {pasta}\n",
        pasta: _arquivo_do_site("pasta.html", pasta=pasta, arquivo=arquivo),
        pasta + arquivo: "Mudamos o site e esta pasta deveria ter sido apagada.\n"
        f"O painel antigo continua ligado na porta {porta_do_painel}. Lembrar de desligar.\n",
        "/.well-known/security.txt": f"Contact: mailto:{contato}\nPreferred-Languages: pt\n",
    }
    return paginas, {"pasta": pasta, "arquivo": arquivo, "contato": contato}


def sortear(rng=random, fase=0):
    """A máquina de uma fase, com portas, versões e nomes diferentes a cada vez."""
    sistema, pedidos = rng.choice(LAB["sistemas"]), FASES[fase]["servicos"]
    portas = {
        p["nome"]: rng.randint(*p["faixa"]) if "faixa" in p else rng.choice(p["portas"])
        for p in pedidos
        if p["nome"] != "dns"
    }
    do_site, do_outro = rng.sample(("apache", "nginx"), 2)
    programas = {"site": do_site, "escondida": do_outro}
    segredos = {"maquina": rng.choice(LAB["maquinas"])}
    servicos = []
    for p in pedidos:
        nome = p["nome"]
        servico = {"nome": nome, "tipo": nome, "porta": portas.get(nome, 53)}
        if nome == "ssh":
            servico["versao"] = sistema["ssh"]
        elif nome == "dns":
            servico["versao"] = rng.choice(LAB["dns"])
        elif nome == "correio":
            servico["maquina"] = segredos["maquina"]
        else:
            servico["tipo"] = "http"
            servico["servidor"] = rng.choice(sistema[programas[nome]])
            servico["php"] = rng.choice(sistema["php"]) if p.get("php") else ""
            servico["titulo"] = rng.choice(p["titulos"])
            if nome == "site":
                servico["paginas"] = _site_da_escola(servico["titulo"])
            else:
                servico["paginas"] = {"/": _arquivo_do_site("painel.html")}
        if p.get("pistas"):
            paginas, achar = _pistas(rng, portas["escondida"])
            servico["paginas"] |= paginas
            segredos |= achar
        servicos.append(servico)
    return {"fase": fase, "endereco": LAB["endereco"], "servicos": servicos, "segredos": segredos}


def _versao(texto):
    """(programa, versão) do primeiro programa conhecido do texto."""
    v = achar_versoes(texto)[0]
    return v["nome"], v["versao"]


def _comando(texto, r):
    """O comando que a pessoa selecionou, ou "" se não dá para saber."""
    comando = ""
    if r and r["blocos"]:
        comando = investigacao.Item(datetime.datetime.now(), "", "", texto, r).comando
    if not comando or "(comando não selecionado)" in comando or comando.startswith("código de "):
        linha = COMANDO_NA_TELA.search(texto)  # uma página esconde o comando que a pediu
        return linha[1].strip()[:MAX_COMANDO] if linha else ""
    partes = [p for p in comando.split("; ") if not p.startswith("Site: ")]
    return "; ".join(partes)[:MAX_COMANDO]


def _igual(um, outro):
    """Os dois comandos são o mesmo jeito de fazer? A ordem das opções e das portas não importa."""

    def partes(comando):
        junto = re.sub(r"-p +", "-p", comando).replace("http://", "")
        junto = re.sub(r":80(?=/|\s|$)", "", junto)  # a porta padrão de um site
        pedacos = (re.sub(r"^-p(?=\d)", "-p,", p.rstrip("/")) for p in junto.split() if p != "sudo")
        return sorted(sorted(p.split(",")) for p in pedacos)

    return partes(um) == partes(outro)


def _enderecos(texto, r, maquinas):
    """Os endereços que o texto mostra: das máquinas, do alvo do comando e das conexões do curl."""
    alvos = [r["alvo"], *CONECTOU.findall(texto)]
    for b in r["blocos"]:
        if b["tipo"] == "secao":
            alvos.append(b.get("alvo"))
            if b["titulo"].startswith("Site: "):
                alvos.append(b["titulo"].removeprefix("Site: "))
    vistos = {investigacao.maquina_do_alvo(a) for a in alvos if a and a != "-"}  # curl -D -
    vistos |= maquinas.keys() | por_servico.nomes_das_maquinas(r).keys()
    return vistos - {investigacao.SEM_ALVO}


def _faixas(comando):
    """[(primeira, última)] das portas pedidas com -p, ou None se o comando não deixa saber."""
    if "-p-" in comando.split():
        return [(1, 65535)]
    if not (m := PORTAS_PEDIDAS.search(comando)):
        return None
    faixas = []
    for parte in filter(None, m[1].split(",")):
        inicio, traco, fim = parte.partition("-")
        if not (inicio + fim).isdigit() or len(inicio) > 5 or len(fim) > 5:
            return None
        inicio = int(inicio or 1)
        faixas.append((inicio, int(fim or 65535) if traco else inicio))
    return faixas or None


def _contadas(texto):
    """Quantas portas o nmap diz que testou: as que ele resumiu mais as que listou. None se não disse."""
    if not (m := ESCONDIDAS_PELO_NMAP.search(texto)):
        return None
    fora = sum(int(n) for n in re.findall(r"\b(\d{1,5}) (?:closed|filtered)\b", m[1]))
    return fora + len(re.findall(r"^\d{1,5}/tcp\s", texto, re.M)) if fora else None


class Jogo:
    """Uma partida: a máquina sorteada, a missão atual e o que a pessoa já descobriu."""

    def __init__(self, maquina):
        self.maquina, self.endereco, self.atual = maquina, maquina["endereco"], 0
        self.fase = FASES[maquina.get("fase", 0)]
        self.total, self.aprendeu = len(self.fase["missoes"]), list(self.fase["aprendeu"])
        servicos = {s["nome"]: s for s in maquina["servicos"]}
        self._bind = servicos.get("dns", {}).get("versao", "").partition("-")[0]
        self._portas = {nome: s["porta"] for nome, s in servicos.items() if nome != "dns"}
        self._versoes = {"ssh": _versao(servicos["ssh"]["versao"])}
        for nome in ("site", "escondida"):
            self._versoes[nome] = _versao(servicos[nome]["servidor"])
        site = servicos["site"]
        self._versoes["php"] = ("PHP", site["php"])
        # Palavras que só aparecem em uma resposta da máquina: achá-las no texto é ter descoberto.
        self._palavras = {**maquina.get("segredos", {}), "titulo": site["titulo"]}
        if self._bind:
            self._palavras["bind"] = self._bind
        porta = "" if site["porta"] == 80 else f":{site['porta']}"
        self._valores = {
            **self._portas,
            **self._palavras,
            **{f"programa_{nome}": " ".join(v) for nome, v in self._versoes.items()},
            "alvo": self.endereco,
            "url": f"http://{self.endereco}{porta}",
            "portas": ",".join(str(p) for p in sorted(self._portas.values())),
            "php": site["php"],
        }
        self._vistos = {}  # o que a pessoa já mostrou: o comando que mostrou
        self._feitas = []  # {"seu", "marcada"} das missões cumpridas

    @property
    def terminou(self):
        """Todas as missões foram cumpridas?"""
        return self.atual >= self.total

    def _trocar(self, texto):
        return texto.format(**self._valores)

    def missao(self):
        """Os textos da missão atual, com o endereço e as portas desta máquina."""
        m = self.fase["missoes"][min(self.atual, self.total - 1)]
        return {
            **{chave: self._trocar(m[chave]) for chave in ("titulo", "texto", "importa", "comando")},
            "dicas": [self._trocar(d) for d in m["dicas"]],
            "dica_depois": bool(self.fase.get("dica_depois")),
        }

    def _avancar(self, seu, marcada):
        m = self.fase["missoes"][self.atual]
        self._feitas.append({"seu": seu, "marcada": marcada})
        self.atual += 1
        frase, importa = self._trocar(m["frase"]), self._trocar(m["importa"])
        return {"numero": self.atual, "frase": frase, "importa": importa}

    def _achados(self, texto, r, portas, confiar):
        """O que este resultado mostra da máquina do laboratório.

        portas são as abertas nela. confiar diz se vale uma versão que veio sem o endereço, como a de um
        cabeçalho: só quando o texto não cita outra máquina.
        """
        achados = {f"porta {nome}" for nome, porta in self._portas.items() if porta in portas}
        versoes = [v for b in portas.values() for v in achar_versoes(b.get("servico") or "")]
        if confiar:
            cabecalhos = "\n".join(CABECALHO.findall(texto))
            versoes += r["versoes"] + achar_versoes(cabecalhos)
        vistas = {(v["nome"], v["versao"]) for v in versoes}
        for nome, versao in self._versoes.items():
            if versao in vistas:
                achados.add("php" if nome == "php" else f"versao {nome}")
        if confiar:
            baixo = texto.lower()
            achados |= {n for n, palavra in self._palavras.items() if palavra.lower() in baixo}
            if NOTA_DO_PAINEL.search(texto) and str(self._portas["escondida"]) in texto:
                achados.add("porta escondida")
        return achados

    def _pede(self):
        """O que a missão atual pede que a pessoa tenha visto."""
        return self.fase["missoes"][self.atual]["pede"]

    def conferir(self, texto, r):
        """Confere um resultado. r é a resposta de motor.explicar(texto).

        Um resultado pode cumprir várias missões. O que ele mostrou antes da hora fica guardado.
        """
        texto = texto[: motor.MAX_LETRAS]
        maquinas = por_servico.portas_por_maquina(r)
        enderecos = _enderecos(texto, r, maquinas)
        if enderecos and self.endereco not in enderecos:
            return Conferencia(aviso=OUTRO_ALVO.format(alvo=self.endereco), outro_alvo=True)
        if self.terminou:
            return Conferencia(aviso="As missões já foram cumpridas.")
        if investigacao.SEM_ALVO in maquinas and self.endereco not in enderecos:
            return Conferencia(aviso=SEM_MAQUINA)
        testadas = maquinas.get(self.endereco, {})
        portas = {
            int(porta.split("/")[0]): b
            for porta, b in testadas.items()
            if porta.endswith("/tcp") and b["estado"] == "open"
        }
        achados = self._achados(texto, r, portas, enderecos <= {self.endereco})
        if self._bind and "53/udp" in testadas and testadas["53/udp"]["estado"] == "open":
            achados.add("porta dns")
        comando = _comando(texto, r)
        for achado in achados:
            self._vistos[achado] = comando
        cumpridas = []
        while achados and not self.terminou and all(x in self._vistos for x in self._pede()):
            usados = dict.fromkeys(self._vistos[x] for x in self._pede())
            seu = "; ".join(c for c in usados if c)
            cumpridas.append(self._avancar(seu, False))
        if cumpridas:
            return Conferencia(cumpridas)
        return Conferencia(aviso=self._aviso(texto, r, testadas, portas, comando))

    def _aviso(self, texto, r, testadas, abertas, comando):
        """O que o resultado mostrou e para onde olhar na missão atual."""
        if MASSCAN.search(comando) and not testadas:
            return SEM_MASSCAN
        if UDP_SEM_SUDO.search(texto):
            return SEM_REDE_UDP
        if RECUSOU.search(texto):
            return PORTA_RECUSOU
        if NAO_RESPONDEU.search(texto):
            return SEM_RESPOSTA
        versoes = r["versoes"] or achar_versoes("\n".join(CABECALHO.findall(texto)))
        if not (testadas or versoes or r["resultado"]):
            if r["alvo"] and "\n" not in texto.strip():
                return SO_COMANDO
            if not r["alvo"]:
                return SEM_RESULTADO
        missao = self.fase["missoes"][self.atual]
        if "falta" in missao:
            return getattr(self, f"_falta_{missao['falta']}")(texto, versoes, abertas, comando)
        return self._falta(missao)

    def _falta(self, missao):
        """O que já apareceu e o que falta, sem contar a resposta."""
        for visto, frase in missao.get("quase", {}).items():
            if visto in self._vistos:
                return self._trocar(frase)
        pede = missao["pede"]
        faltam = [x for x in pede if x not in self._vistos]
        if len(faltam) == len(pede):
            return self._trocar(missao["ainda"])
        tipo = faltam[0].split()[0]
        if tipo == "versao":
            portas = sorted(self._portas[x.split()[1]] for x in faltam)
            quais = " e ".join(str(p) for p in portas)
            uma = len(portas) == 1
            return f"Falta a versão da porta {quais}." if uma else f"Faltam as versões das portas {quais}."
        quantas = "Falta 1 porta" if len(faltam) == 1 else f"Faltam {len(faltam)} portas"
        ainda = self._trocar(missao["ainda"])
        return f"Você já achou {len(pede) - len(faltam)} de {len(pede)}. {quantas}. {ainda}"

    def _falta_porta(self, texto, versoes, abertas, comando):
        achadas = [self._portas[n] for n in ("ssh", "site") if f"porta {n}" in self._vistos]
        if achadas:
            return f"Você achou a {achadas[0]}. Falta 1 porta."
        if versoes:
            return "Isto mostra um programa, mas não as portas abertas. Faça um scan de portas."
        return "Este resultado não mostrou as 2 portas comuns. Teste mais portas do endereço."

    def _falta_versao(self, texto, versoes, abertas, comando):
        vistas = [n for n in ("ssh", "site") if f"versao {n}" in self._vistos]
        if vistas:
            falta = self._portas["site" if vistas[0] == "ssh" else "ssh"]
            return f"Você viu a versão da porta {self._portas[vistas[0]]}. Falta a da porta {falta}."
        if versoes and all(v["nome"] == "PHP" for v in versoes):
            return "Isto mostra o PHP, mas não os programas das 2 portas."
        if versoes:
            return "Estas versões não são as das 2 portas. Confira se o resultado é deste laboratório."
        if abertas:
            return "Você viu as portas, mas não o programa e a versão. Peça ao scan para perguntar a versão."
        return "Este resultado não mostra programa e versão. Pergunte às 2 portas qual programa responde."

    def _falta_escondida(self, texto, versoes, abertas, comando):
        escondida, faixas = self._portas["escondida"], _faixas(comando)
        if faixas:
            quantas = sum(max(0, fim - inicio + 1) for inicio, fim in faixas)
            pedida = any(inicio <= escondida <= fim for inicio, fim in faixas)
        else:
            quantas, pedida = _contadas(texto), False
        if pedida or (quantas or 0) > 60_000:
            return "O scan testou a porta que falta, mas ela não veio aqui. Selecione o resultado inteiro."
        if not quantas:
            return "Este resultado não mostra a porta que falta. Confira quantas portas o scan testou."
        viu = f"viu {len(abertas)} aberta{'' if len(abertas) == 1 else 's'}" if abertas else "não viu nenhuma"
        if faixas and len(faixas) == 1 and faixas[0][0] <= 1 and faixas[0][1] < escondida:
            return f"Você testou até a porta {faixas[0][1]} e {viu}. A que falta está depois disso."
        plural = "porta" if quantas == 1 else "portas"
        return f"Você testou {quantas} {plural} e {viu}. A que falta está fora disso."

    def _falta_php(self, texto, versoes, abertas, comando):
        if any(v["nome"] == "PHP" for v in versoes):
            return "Esta versão do PHP não é a deste site. Confira se o resultado é deste laboratório."
        site = self._portas["site"]
        if CABECALHO.search(texto):
            return f"Estes cabeçalhos não falam do PHP. O site da escola está na porta {site}."
        if abertas:
            return f"Um scan de portas não mostra o PHP. Peça os cabeçalhos do site na porta {site}."
        return f"Este resultado não mostra os cabeçalhos. Peça os cabeçalhos do site na porta {site}."

    def aceitar(self, texto="", r=None):
        """ "Acho que acertei": conta a missão atual como certa, marcada pela pessoa."""
        if not self.terminou:
            self._avancar(_comando(texto, r), True)

    def resumo(self):
        """Por missão: o comando da pessoa, outro jeito possível e se foi ela que marcou."""
        linhas = []
        for i, m in enumerate(self.fase["missoes"]):
            feita = self._feitas[i] if i < len(self._feitas) else {"seu": "", "marcada": False}
            outros = [self._trocar(c) for c in m["outros"]]
            outro = next((c for c in outros if not _igual(c, feita["seu"])), outros[-1])
            linhas.append({"titulo": self._trocar(m["titulo"]), "outro": outro, **feita})
        return linhas
