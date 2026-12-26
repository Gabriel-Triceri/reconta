"""Parte do balão com o placar da primeira tela e as abas em que ele se transforma."""

from typing import Callable, NamedTuple

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk  # noqa: E402

from estilo import botao, classes, pilha  # noqa: E402

RESUMO = "Resumo"
POR_FILEIRA = 5  # com mais quadros, eles não cabem lado a lado: viram fileiras de 3


class Secao(NamedTuple):
    """Um assunto da resposta: vira um quadro no placar e uma aba."""

    nome: str
    numero: str  # o que o quadro mostra em destaque
    preencher: Callable  # recebe a caixa vazia da aba e põe o conteúdo
    cor: str = ""  # classe de estilo do quadro: aviso, ok ou nenhuma


class PainelSecoes:
    """Métodos do placar e das abas usados pela classe Balao.

    O balão cria antes as caixas self.saida (primeira tela), self.barra (abas) e self.detalhe (aba aberta).
    """

    def limpar_secoes(self):
        """Apaga as abas e volta para a primeira tela."""
        self.abas, self.paginas = {}, {}
        for lugar in (self.barra, self.detalhe):
            for w in lugar.get_children():
                lugar.remove(w)
        self.abrir_secao(None)

    def preparar_abas(self, secoes):
        """Cria uma aba para cada assunto. Elas começam escondidas."""
        self._aba(RESUMO, None)
        for s in secoes:
            self._aba(s.nome, s)

    def placar(self, secoes):
        """Mostra um quadro para cada assunto e prepara as abas."""
        if not secoes:
            return
        self.preparar_abas(secoes)
        largura = POR_FILEIRA if len(secoes) <= POR_FILEIRA else 3
        quadros = Gtk.Grid(row_spacing=6, column_spacing=6, column_homogeneous=True)
        for i, s in enumerate(secoes):
            quadro = classes(Gtk.Button(hexpand=True), "quadro", *([s.cor] if s.cor else []))
            legenda = s.nome if s.nome.isupper() else s.nome.lower()  # IP é sigla
            if s.numero == "1":
                legenda = legenda.removesuffix("s")  # "1 porta"
            dentro = pilha(0)
            dentro.pack_start(classes(Gtk.Label(label=s.numero), "numero"), False, False, 0)
            dentro.pack_start(classes(Gtk.Label(label=legenda), "legenda"), False, False, 0)
            quadro.add(dentro)
            quadro.get_accessible().set_name(f"{s.nome}: {s.numero}")
            quadro.connect("clicked", lambda _, s=s: self.abrir_secao(s))
            quadros.attach(quadro, i % largura, i // largura, 1, 1)
        self.por(quadros)

    def _aba(self, nome, secao):
        """Acrescenta uma aba. Só a de atenção repete o número, para continuar chamando a atenção."""
        aba = botao(nome, lambda *_: self.abrir_secao(secao), "aba")
        if secao and secao.cor == "aviso":
            aba.set_label(f"{nome} {secao.numero}")
        self.barra.pack_start(aba, True, True, 0)
        aba.show_all()
        self.abas[nome] = aba

    def abrir_secao(self, secao):
        """Abre a aba de um assunto, ou a primeira tela se secao for None."""
        nome = secao.nome if secao else RESUMO
        if secao and nome not in self.paginas:  # o conteúdo só é criado na primeira vez
            self.paginas[nome] = self.por(pilha(10), self.detalhe)
            secao.preencher(self.paginas[nome])
        for outro, pagina in self.paginas.items():
            pagina.set_visible(outro == nome)
        for outro, aba in self.abas.items():
            contexto = aba.get_style_context()
            (contexto.add_class if outro == nome else contexto.remove_class)("atual")
        self.saida.set_visible(not secao)
        self.detalhe.set_visible(bool(secao))
        self.barra.set_visible(bool(secao))
        if secao:
            self.abas[nome].grab_focus()
        self.rolagem.get_vadjustment().set_value(0)
        self.mudou()
