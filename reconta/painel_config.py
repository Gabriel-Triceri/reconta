"""Parte do balão com as configurações, aberta pela engrenagem."""

import datetime

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk  # noqa: E402

import atalho  # noqa: E402
import famosas  # noqa: E402
import ia  # noqa: E402
import inicio  # noqa: E402
from comum import carregar  # noqa: E402
from config import gravar_cfg, ler_cfg  # noqa: E402
from estilo import aplicar_tema, botao, classes, pilha, rotulo, tema  # noqa: E402
from rede import VERSAO  # noqa: E402

PROJETO = "https://github.com/Gabriel-Triceri/reconta"


class PainelConfig:
    """Métodos de configuração usados pela classe Balao."""

    def configuracoes(self):
        """Lista curta: cada linha mostra como está agora e abre a tela do assunto."""
        self._tela("Configurações")
        cfg = ler_cfg()
        internet = [cfg.get("curiosidades", True), cfg.get("avisar_versao", True)]
        ligados = sum(map(bool, internet))
        for nome, agora, abrir in (
            ("Inteligência artificial", ia.PROVEDORES[ia.escolhido()]["nome"], self._sobre_ia),
            ("Aparência", "Escuro" if tema() == "escuro" else "Claro", self._aparencia),
            ("Internet", f"{ligados} de {len(internet)} ligados", self._internet),
            ("Como abrir", atalho.NOME if atalho.ligado() else "Pelo ícone", self._como_abrir),
            ("Sobre o Reconta", f"Versão {VERSAO}", self._sobre),
        ):
            self._assunto(nome, agora, abrir)

    def _assunto(self, nome, agora, abrir):
        """Linha que abre uma tela, com a situação atual à direita."""
        linha = Gtk.Box(spacing=8)
        linha.pack_start(rotulo(nome, "nome"), True, True, 0)
        linha.pack_end(classes(Gtk.Label(label="▸"), "suave"), False, False, 0)
        linha.pack_end(classes(Gtk.Label(label=agora), "suave"), False, False, 0)
        b = classes(Gtk.Button(), "abre")
        b.add(linha)
        b.get_accessible().set_name(f"{nome}: {agora}")
        b.connect("clicked", lambda *_: abrir())
        grupo = self.por(pilha(0))
        self.por(Gtk.Separator(), grupo)
        self.por(b, grupo)

    def _tela_de(self, nome):
        """Começa a tela de um assunto, com a volta no topo."""
        self._tela(nome)
        voltar = botao("◂ Configurações", lambda *_: self.configuracoes(), "link")
        voltar.set_halign(Gtk.Align.START)
        self.por(voltar)
        self.saida.reorder_child(voltar, 0)

    def _sobre_ia(self):
        self._tela_de("Inteligência artificial")
        self.escolher_ia()

    def _aparencia(self):
        self._tela_de("Aparência")
        self._opcao(
            "Balão escuro",
            tema() == "escuro",
            lambda ligar: (gravar_cfg(tema="escuro" if ligar else "claro"), aplicar_tema()),
            "Cansa menos a vista em um ambiente escuro.",
        )

    def _internet(self):
        self._tela_de("Internet")
        self._opcao(
            "Curiosidades automáticas",
            ler_cfg().get("curiosidades", True),
            lambda ligar: gravar_cfg(curiosidades=ligar),
            "Pesquisa o suporte da versão e o registro do domínio.",
        )
        self._opcao(
            "Versão e lista de falhas",
            ler_cfg().get("avisar_versao", True),
            lambda ligar: gravar_cfg(avisar_versao=ligar),
            "Confere no GitHub uma vez por dia se há novidades. Não envia nada seu.",
        )
        dia = datetime.date.fromisoformat(famosas.lista()["data"])
        self.por(rotulo(f"Lista de falhas graves de {dia:%d/%m/%Y}.", "suave"))
        self.por(rotulo("As outras consultas só acontecem quando você clica.", "suave"))

    def _como_abrir(self):
        self._tela_de("Como abrir")
        self._opcao(
            f"Atalho {atalho.NOME}",
            atalho.ligado(),
            lambda ligar: atalho.ligar() if ligar else atalho.desligar(),
            "Explica o texto selecionado sem usar o mouse.",
        )
        self._opcao(
            "Acompanhar a seleção",
            ler_cfg().get("acompanhar"),
            lambda ligar: gravar_cfg(acompanhar=ligar),
            "Com o balão aberto, selecionar outro texto já troca a explicação. Fechado, não leio nada.",
        )
        self._opcao("Iniciar junto com o Kali", inicio.ligado(), inicio.mudar)

    def _sobre(self):
        self._tela_de("Sobre o Reconta")
        self.por(rotulo(f"Versão {VERSAO}", "nome"))
        self.por(rotulo(carregar("versao.json")["novidades"]))
        self.por(Gtk.Separator())
        self.por(rotulo("Uso gratuito. Não pode ser vendido nem usado para fins comerciais.", "suave"))
        self.por(rotulo("Licença PolyForm Strict 1.0.0, de Gabriel Tricerri.", "suave"))
        self.por(botao("Abrir a página do projeto", lambda b: self._abrir_pagina(b, PROJETO)))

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

    def escolher_ia(self, depois=None, texto="", trocar=False):
        """Qual IA usar e a chave dela. Chama depois() quando ela estiver pronta.

        Com a chave já salva, o campo para colar só aparece se a pessoa quiser trocar.
        """
        c, atual = self.caixa("Qual IA usar", classe="ia"), ia.escolhido()
        dados = ia.PROVEDORES[atual]

        def refazer(novo_texto="", trocar=False):
            """Mostra a caixa de novo, no mesmo lugar, com o resultado."""
            lugar = self.saida.get_children().index(c)
            self.saida.remove(c)
            self.saida.reorder_child(self.escolher_ia(depois, novo_texto, trocar), lugar)

        nomes = Gtk.Grid(column_spacing=6, row_spacing=6, column_homogeneous=True)
        for i, (nome, outro) in enumerate(ia.PROVEDORES.items()):
            b = botao(outro["nome"], lambda _, n=nome: (ia.escolher(n), refazer()))
            b.set_hexpand(True)
            if nome == atual:
                b.get_style_context().add_class("marcado")
            nomes.attach(b, i % 2, i // 2, 1, 1)
        self.por(nomes, c)
        self.por(rotulo(dados["sobre"]), c)
        if "chave" in dados and ia.ler_chave() and not trocar:
            self._chave_salva(c, refazer)
        elif "chave" in dados:
            self._chave(c, dados, refazer, depois)
        if depois and ia.pronta():
            self.por(botao("Usar esta", lambda *_: (self.saida.remove(c), depois()), "forte"), c)
        if texto:
            self.por(rotulo(texto, "suave"), c)
        if depois:
            self.rolar_fim()
        return c

    def _chave_salva(self, c, refazer):
        """Só o fim da chave, com a opção de trocar ou apagar."""

        def apagar():
            ia.apagar_chave()
            refazer("Chave apagada deste computador.")

        self.por(rotulo(f"Chave salva, terminada em {ia.ler_chave()[-4:]}.", "suave"), c)
        self._botoes(("Trocar chave", lambda: refazer(trocar=True)), ("Apagar", apagar), onde=c)

    def _chave(self, c, dados, refazer, depois):
        """Campo para colar a chave."""
        self.por(
            botao(
                f"Criar chave no site do {dados['nome']}", lambda b: self._abrir_pagina(b, dados["pagina"])
            ),
            c,
        )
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

        campo.connect("activate", salvar)
        self.por(campo, c)
        cancelar = [("Cancelar", refazer, "link")] if ia.ler_chave() else []
        self._botoes(("Salvar chave", salvar, "forte"), *cancelar, onde=c)
        self.por(aviso, c)

    def _abrir_pagina(self, b, endereco):
        """Abre no navegador ou, sem um configurado, mostra o endereço no botão."""
        try:
            Gtk.show_uri_on_window(self, endereco, Gdk.CURRENT_TIME)
        except GLib.Error:
            b.set_label(endereco.removeprefix("https://"))
