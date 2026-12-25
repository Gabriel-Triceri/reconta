"""Parte do balão com as configurações, aberta pela engrenagem."""

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk  # noqa: E402

import atalho  # noqa: E402
import ia  # noqa: E402
import inicio  # noqa: E402
from config import gravar_cfg, ler_cfg  # noqa: E402
from estilo import aplicar_tema, botao, rotulo, tema  # noqa: E402


class PainelConfig:
    """Métodos de configuração usados pela classe Balao."""

    def configuracoes(self):
        """Tela com a chave da IA e as opções do programa."""
        self.limpar()
        self.mostrar_campo(False)
        self.por(rotulo("Configurações", "resumo"))
        self.escolher_ia()
        self._opcao(
            "Balão escuro",
            tema() == "escuro",
            lambda ligar: (gravar_cfg(tema="escuro" if ligar else "claro"), aplicar_tema()),
        )
        self._opcao(
            "Curiosidades automáticas",
            ler_cfg().get("curiosidades", True),
            lambda ligar: gravar_cfg(curiosidades=ligar),
            "Pesquisa na internet o suporte da versão e o registro do domínio.",
        )
        self._opcao(
            "Acompanhar a seleção",
            ler_cfg().get("acompanhar"),
            lambda ligar: gravar_cfg(acompanhar=ligar),
            "Com o balão aberto, selecionar outro texto já troca a explicação. Fechado, não leio nada.",
        )
        self._opcao(
            "Avisar de versão nova",
            ler_cfg().get("avisar_versao", True),
            lambda ligar: gravar_cfg(avisar_versao=ligar),
            "Confere no GitHub uma vez por dia. Não envia nada seu.",
        )
        self._opcao(
            f"Atalho {atalho.NOME}",
            atalho.ligado(),
            lambda ligar: atalho.ligar() if ligar else atalho.desligar(),
            "Explica o texto selecionado sem usar o mouse.",
        )
        self._opcao("Iniciar junto com o Kali", inicio.ligado(), inicio.mudar)

    def _opcao(self, titulo, ligada, mudar, detalhe=""):
        """Linha com uma chave de liga e desliga. Se a mudança falhar, volta e conta o motivo."""
        linha = Gtk.Box(spacing=8)
        linha.pack_start(rotulo(titulo, "nome"), True, True, 0)
        interruptor = Gtk.Switch(active=bool(ligada), valign=Gtk.Align.CENTER)
        interruptor.get_accessible().set_name(titulo)
        linha.pack_end(interruptor, False, False, 0)
        self.por(Gtk.Separator())
        self.por(linha)
        aviso = self.por(rotulo(detalhe, "suave"))
        aviso.set_visible(bool(detalhe))
        voltando = []

        def trocou(chave, _):
            if voltando:
                return
            try:
                mudar(chave.get_active())
            except (atalho.FalhaAtalho, OSError) as e:
                voltando.append(1)
                chave.set_active(not chave.get_active())
                voltando.clear()
                aviso.set_text(str(e))
                aviso.show()
                self.mudou()

        interruptor.connect("notify::active", trocou)

    def escolher_ia(self, depois=None, texto=""):
        """Qual IA usar e a chave dela. Chama depois() quando ela estiver pronta."""
        c, atual = self.caixa("Inteligência artificial", classe="ia"), ia.escolhido()
        dados = ia.PROVEDORES[atual]

        def refazer(novo_texto=""):
            """Mostra a caixa de novo, no mesmo lugar, com o resultado."""
            lugar = self.saida.get_children().index(c)
            self.saida.remove(c)
            self.saida.reorder_child(self.escolher_ia(depois, novo_texto), lugar)

        nomes = Gtk.Grid(column_spacing=6, row_spacing=6, column_homogeneous=True)
        for i, (nome, outro) in enumerate(ia.PROVEDORES.items()):
            b = botao(outro["nome"], lambda _, n=nome: (ia.escolher(n), refazer()))
            b.set_hexpand(True)
            if nome == atual:
                b.get_style_context().add_class("marcado")
            nomes.attach(b, i % 2, i // 2, 1, 1)
        self.por(nomes, c)
        self.por(rotulo(dados["sobre"]), c)
        if "chave" in dados:
            self._chave(c, dados, refazer, depois)
        if depois and ia.pronta():
            self.por(botao("Usar esta", lambda *_: (self.saida.remove(c), depois()), "forte"), c)
        if texto:
            self.por(rotulo(texto, "suave"), c)
        if depois:
            self.rolar_fim()
        return c

    def _chave(self, c, dados, refazer, depois):
        """Campo para colar a chave, e os botões para salvar e apagar."""
        salva = ia.ler_chave()
        if salva:
            self.por(rotulo(f"Chave salva, terminada em {salva[-4:]}."), c)
        self.por(botao(f"Criar chave no site do {dados['nome']}", lambda b: self._abrir_pagina(b, dados)), c)
        campo = Gtk.Entry(
            visibility=False,
            placeholder_text="Cole aqui a sua chave",
            input_purpose=Gtk.InputPurpose.PASSWORD,
            width_chars=8,
        )
        campo.get_accessible().set_name("Chave da IA")
        aviso = rotulo("Fica só neste computador. Não divida a sua chave com ninguém.", "suave")

        def salvar(*_):
            try:
                ia.gravar_chave(campo.get_text())
            except ia.FalhaIA as e:
                return aviso.set_text(str(e)) or self.mudou()
            except OSError:
                return aviso.set_text("Não consegui salvar a chave neste computador.") or self.mudou()
            if depois:
                self.saida.remove(c)
                return depois()
            return refazer('Chave salva. Quando eu não souber algo, vai aparecer "Perguntar à IA".')

        def apagar(*_):
            ia.apagar_chave()
            refazer("Chave apagada deste computador.")

        campo.connect("activate", salvar)
        linha = Gtk.Box(spacing=8)
        linha.pack_start(botao("Trocar chave" if salva else "Salvar chave", salvar, "forte"), False, False, 0)
        if salva:
            linha.pack_start(botao("Apagar chave", apagar), False, False, 0)
        for w in (campo, linha, aviso):
            self.por(w, c)

    def _abrir_pagina(self, b, dados):
        try:
            Gtk.show_uri_on_window(self, dados["pagina"], Gdk.CURRENT_TIME)
        except GLib.Error:  # sem navegador configurado
            b.set_label(dados["pagina"].removeprefix("https://"))
