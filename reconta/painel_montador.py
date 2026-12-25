"""Parte do balão que monta um comando em três passos."""

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk  # noqa: E402

import dominio  # noqa: E402
import montador  # noqa: E402
from comum import FERRAMENTAS  # noqa: E402
from estilo import bola, botao, classes, pilha, rotulo  # noqa: E402

LARG_PARTE = 126


class PainelMontador:
    """Métodos do montador de comandos usados pela classe Balao."""

    def montar_comando(self):
        """Passo 1: o tipo de alvo."""
        self._tela_montador("Montar um comando", 1, "O que você vai analisar?")
        for tipo in montador.ALVOS:
            self._cartao(tipo["nome"], tipo["texto"], lambda t=tipo: self._objetivos(t))

    def _tela_montador(self, topo, passo, titulo):
        """Limpa o balão para um passo do montador."""
        self.limpar()
        self.mostrar_campo(False)
        self.sinal.get_children()[-1].set_text(topo)
        self.por(rotulo(f"Passo {passo} de 3", "suave"))
        self.por(rotulo(titulo, "resumo"))

    def _cartao(self, titulo, texto, acao, nivel=None, colorido=False):
        """Botão grande com título e explicação. colorido mostra o contato com o alvo."""
        dentro = pilha(2)
        linha = Gtk.Box(spacing=8)
        if colorido:
            linha.pack_start(bola(nivel), False, False, 0)
        linha.pack_start(rotulo(titulo, "nome"), True, True, 0)
        linha.pack_end(classes(Gtk.Label(label="▸"), "suave"), False, False, 0)
        dentro.pack_start(linha, False, False, 0)
        dentro.pack_start(rotulo(texto, "suave"), False, False, 0)
        b = classes(Gtk.Button(), "cartao")
        b.add(dentro)
        b.get_accessible().set_name(titulo)
        b.connect("clicked", lambda *_: acao())
        self.por(b)

    def _objetivos(self, tipo):
        """Passo 2: o que a pessoa quer descobrir."""
        self._tela_montador(tipo["nome"], 2, "O que quer descobrir?")
        for i, objetivo in enumerate(tipo["objetivos"], 1):
            opcao, _ = montador.escolher(objetivo)
            self._cartao(
                f"{i}. {objetivo['nome']}",
                objetivo["texto"],
                lambda o=objetivo: self._pedir_alvo(tipo, o),
                montador.nivel(opcao, FERRAMENTAS),
                colorido=True,
            )
        self._botoes(("Voltar", self.montar_comando, "link"))

    def _pedir_alvo(self, tipo, objetivo, texto=None, velocidade=montador.NORMAL):
        """Passo 3: o alvo e a velocidade. Montar só libera com um alvo certo e, se preciso, autorizado."""
        opcao, _ = montador.escolher(objetivo)
        self._tela_montador(tipo["nome"], 3, tipo["pergunta"])
        investigado = self.investigacao.alvo if self.investigacao else ""
        sugestoes = montador.sugerir(tipo["id"], investigado, self.alvo or "")
        grupo = self.por(pilha(3))
        self.por(rotulo(tipo["campo"], "suave"), grupo)
        inicial = (sugestoes[0] if sugestoes else "") if texto is None else texto
        campo = Gtk.Entry(text=inicial, placeholder_text=tipo["exemplo"], width_chars=8, max_length=300)
        campo.get_accessible().set_name(tipo["campo"])
        self.por(campo, grupo)
        dica = self.por(rotulo("", "suave"), grupo)
        for outra in [s for s in sugestoes if s != inicial.strip()][:2]:
            self._botoes((f"Usar {outra}", lambda o=outra: campo.set_text(o), "link"))
        permissao = Gtk.CheckButton()
        permissao.add(rotulo("Tenho autorização por escrito"))
        aviso = "Testar o alvo de outra pessoa sem autorização pode ser crime."
        area = self.caixa("Este alvo pode ser da internet", aviso, "aviso")
        self.por(permissao, area)
        escolhida = [velocidade]
        if montador.tem_velocidade(opcao):
            self._velocidades(escolhida)
        if montador.nivel(opcao, FERRAMENTAS) == "ativo":
            self.por(rotulo("Só em alvo seu ou com autorização por escrito.", "suave"))
        estado = {}

        def conferir(*_):
            try:
                estado["alvo"], erro = montador.ler_alvo(tipo["id"], campo.get_text()), ""
            except montador.AlvoErrado as e:
                estado["alvo"], erro = None, str(e)
            alvo = estado["alvo"]
            publico = bool(alvo and alvo["publico"] and montador.nivel(opcao, FERRAMENTAS) == "ativo")
            if publico and alvo["alvo"] != estado.get("autorizado"):  # cada alvo pede a sua confirmação
                estado["autorizado"] = alvo["alvo"]
                permissao.set_active(False)
            area.set_visible(publico)
            if erro:
                dica.set_text(erro if campo.get_text().strip() else "")
            else:
                minha = tipo["id"] == "rede" and alvo["alvo"] in montador.sugerir("rede")
                dica.set_text("É a rede desta VM." if minha else "")
            dica.set_visible(bool(dica.get_text()))
            montar.set_sensitive(bool(alvo) and (not publico or permissao.get_active()))
            self.mudou()

        def pronto():
            if montar.get_sensitive():
                self._mostrar_comando(tipo, objetivo, campo.get_text(), estado["alvo"], escolhida[0])

        linha = self._botoes(("Montar", pronto, "forte"), ("Voltar", lambda: self._objetivos(tipo), "link"))
        montar = linha.get_children()[0]
        campo.connect("changed", conferir)
        campo.connect("activate", lambda *_: pronto())
        permissao.connect("toggled", conferir)
        conferir()
        campo.grab_focus()

    def _velocidades(self, escolhida):
        """Três botões; o marcado explica o que muda."""
        grupo = self.por(pilha(4))
        self.por(rotulo("Velocidade", "suave"), grupo)
        linha = Gtk.Box(spacing=6, homogeneous=True)
        texto = rotulo("", "suave")
        botoes = []

        def marcar(i):
            escolhida[0] = i
            for j, b in enumerate(botoes):
                contexto = b.get_style_context()
                (contexto.add_class if i == j else contexto.remove_class)("marcado")
            texto.set_text(montador.VELOCIDADES[i]["texto"])
            self.mudou()

        for i, v in enumerate(montador.VELOCIDADES):
            b = botao(v["nome"], lambda _, i=i: marcar(i))
            botoes.append(b)
            linha.pack_start(b, True, True, 0)
        self.por(linha, grupo)
        self.por(texto, grupo)
        marcar(escolhida[0])

    def _mostrar_comando(self, tipo, objetivo, escrito, alvo, velocidade):
        """Comando pronto, explicado pelo mesmo motor que explica o que a pessoa seleciona."""
        opcao, falta = montador.escolher(objetivo)
        cmd = montador.montar(opcao, alvo, velocidade)

        def pronto(_, r, __):
            partes = [] if isinstance(r, str) else [b for b in r["blocos"] if b["tipo"] == "parte"]
            avisos = [] if isinstance(r, str) else [b for b in r["blocos"] if b["tipo"] == "aviso"]
            self.limpar(montador.nivel(opcao, FERRAMENTAS))
            self.por(rotulo(objetivo["nome"], "resumo"))
            if falta:
                self._falta_programa(opcao, falta)
            titulo = (
                f"Usar o {opcao['programa']}" if falta and opcao is not falta else "Copie e cole no terminal"
            )
            self.comando(self.caixa(titulo), cmd)
            for b in avisos:
                self.caixa(b["titulo"], b["texto"], "aviso")
            lista = self.por(pilha(0))
            for b in partes:
                self._parte(b["titulo"], b["texto"], lista)
            if objetivo.get("abrir"):
                texto = "Abra aqui o arquivo que o comando criou. Ele é lido só no seu computador."
                caixa = self.caixa("Depois de rodar", texto, "ok")
                self._botoes(("Abrir página salva", self.abrir_arquivo, "forte"), onde=caixa)
            else:
                texto = "Selecione o resultado e clique no ícone. Eu explico e sugiro o próximo."
                self.caixa("Depois de rodar", texto, "ok")
            if tipo["id"] == "dominio" and (nome := dominio.investigavel(alvo["alvo"])):
                self.oferecer_dominio(nome)
            self._botoes(
                ("Mudar algo", lambda: self._pedir_alvo(tipo, objetivo, escrito, velocidade)),
                ("Começar de novo", self.montar_comando, "link"),
            )

        self.limpar()
        self.por(rotulo("Montando…", "suave"))
        self._em_segundo_plano(cmd, pronto)

    def _falta_programa(self, opcao, falta):
        """Diz o que falta, o que muda com a outra ferramenta e como instalar."""
        titulo = f"O {falta['programa']} não está instalado"
        if opcao is falta:
            texto = "Instale para usar este comando."
        else:
            texto = f"O {opcao['programa']} faz algo parecido e já está no seu Kali. {opcao['diferenca']}"
        caixa = self.caixa(titulo, texto, "aviso")
        self.comando(caixa, montador.instalar(falta, FERRAMENTAS))

    def _parte(self, nome, texto, onde):
        """Linha com um pedaço do comando e o que ele faz."""
        self.por(Gtk.Separator(), onde)
        linha = Gtk.Box(spacing=8, margin_top=6, margin_bottom=6)
        pedaco = rotulo(nome, "mono")
        pedaco.set_size_request(LARG_PARTE, -1)
        pedaco.set_hexpand(False)
        linha.pack_start(pedaco, False, False, 0)
        linha.pack_start(rotulo(texto), True, True, 0)
        self.por(linha, onde)
