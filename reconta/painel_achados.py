"""Parte do balão que lista os achados da investigação, com a gravidade e a certeza de cada um."""

import datetime
import math

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, Gtk  # noqa: E402

import certeza  # noqa: E402
import chamado  # noqa: E402
import estilo  # noqa: E402
import investigacao  # noqa: E402
from chamado import onde_fica  # noqa: E402
from estilo import botao, classes, pilha, rotulo  # noqa: E402
from janela_mapa import bolinha_passo  # noqa: E402
from relatorio_arquivo import SEVERIDADES  # noqa: E402

CORES = {certeza.CONFIRMADO: "#2f9e62", certeza.PROVAVEL: "#c98a00", certeza.PISTA: "#8a9aa6"}
NAO_TESTA = "O Reconta não testa a falha."


def _bolinhas(nivel):
    """Três bolinhas, cheias conforme a certeza. O nome ao lado diz o mesmo para o leitor de tela."""
    peca = Gtk.DrawingArea(width_request=32, height_request=10, valign=Gtk.Align.CENTER)

    def desenhar(_, c):
        cor = Gdk.RGBA()
        for i in range(3):
            cheia = i < nivel
            cor.parse(CORES[nivel] if cheia else estilo.TEMAS[estilo.tema()]["borda"])
            Gdk.cairo_set_source_rgba(c, cor)
            c.new_path()
            c.arc(5 + i * 11, 5, 4, 0, math.tau)
            c.set_line_width(1.5)
            (c.fill if cheia else c.stroke)()
        return False

    peca.connect("draw", desenhar)
    return peca


def etiquetas(a):
    """A gravidade à esquerda e a certeza à direita."""
    linha = Gtk.Box(spacing=8)
    gravidade = classes(Gtk.Label(label=SEVERIDADES[a.nivel][0]), "gravidade", f"gravidade{a.nivel}")
    linha.pack_start(gravidade, False, False, 0)
    linha.pack_end(Gtk.Label(label="Não se aplica" if fora(a) else a.certeza.nome), False, False, 0)
    if a.certeza.nivel != certeza.A_CONSULTAR and not fora(a):
        linha.pack_end(_bolinhas(a.certeza.nivel), False, False, 0)
    return linha


def fora(a):
    """A pessoa marcou que este achado não se aplica?"""
    return a.decisao == certeza.DESCARTOU


class PainelAchados:
    """Métodos dos achados usados pela classe Balao."""

    def ver_achados(self):
        """A lista, do mais grave para o menos. O que a pessoa descartou vem no fim."""
        achados = sorted(investigacao.todos(self.investigacao), key=fora)
        n = sum(not fora(a) for a in achados)
        self._tela(f"{n} achado{'' if n == 1 else 's'}")
        self._voltar_para("◂ Investigação", self.ver_investigacao)
        if not achados:
            self.por(rotulo("Nada chamou a atenção até agora. Isso não prova que está seguro."))
        self._aos_poucos(achados, self._linha_do_achado, self.por(pilha(0)))
        if achados:
            self.por(rotulo("Clique em um achado para ver por que ele tem esta certeza.", "suave"))

    def _voltar_para(self, texto, acao):
        b = self.por(botao(texto, lambda *_: acao(), "link"))
        b.set_halign(Gtk.Align.START)
        b.get_accessible().set_name(f"Voltar para {texto.removeprefix('◂ ')}")

    def _linha_do_achado(self, a, onde):
        b, dentro = classes(Gtk.Button(), "abre"), pilha(3)
        for peca in (etiquetas(a), rotulo(a.titulo, "nome"), rotulo(onde_fica(a), "suave")):
            self.por(peca, dentro)
        b.add(dentro)
        estado = "Não se aplica" if fora(a) else a.certeza.nome
        b.get_accessible().set_name(f"{a.titulo}, {onde_fica(a)}: {SEVERIDADES[a.nivel][0]}, {estado}")
        b.connect("clicked", lambda *_: self._ver_achado(a.maquina, a.titulo))
        self.por(Gtk.Separator(), onde)
        self.por(b, onde)

    def _ver_achado(self, maquina, titulo):
        """O que já se sabe de um achado, o que falta e como confirmar."""
        lista = investigacao.todos(self.investigacao)
        a = next((x for x in lista if (x.maquina, x.titulo) == (maquina, titulo)), None)
        if not a:  # mudou enquanto a tela estava aberta, como depois de consultar as falhas
            return self.ver_achados()
        self._tela(a.titulo)
        self._voltar_para("◂ Achados", self.ver_achados)
        self.por(rotulo(onde_fica(a), "suave"))
        self.por(etiquetas(a))
        caixa = self.por(classes(pilha(6), "caixa"))
        self.por(rotulo("O que já se sabe", "nome"), caixa)
        for sim, frase in a.certeza.sabe:
            linha = Gtk.Box(spacing=8)
            linha.pack_start(bolinha_passo(sim), False, False, 0)
            linha.pack_start(rotulo(frase), True, True, 0)
            self.por(linha, caixa)
        if a.prova:
            self.abre("Ver a prova", lambda d: self.por(rotulo("\n".join(a.prova), "mono"), d))
        self.abre("O que é e como corrigir", lambda d: self._explicar_achado(a, d))
        if a.certeza.confirmar and not fora(a):
            caixa = self.por(classes(pilha(6), "caixa", "aviso"))
            self.por(rotulo("Para confirmar", "nome"), caixa)
            self.por(rotulo(a.certeza.confirmar), caixa)
            if a.certeza.comando:
                self.comando(caixa, a.certeza.comando)
            self.por(rotulo(NAO_TESTA, "suave"), caixa)
        self._botao_chamado(a)
        self._decidir(a)

    def _explicar_achado(self, a, onde):
        for texto in (a.descricao, a.risco, a.recomendacao):
            self.por(rotulo(texto), onde)

    def _botao_chamado(self, a):
        """Copia o achado para quem vai corrigir. O descartado e o não consultado ficam de fora."""
        if fora(a) or a.certeza.nivel == certeza.A_CONSULTAR:
            return
        b = self.por(botao("Copiar chamado", lambda b: self.copiar(b, chamado.montar(a))))
        b.set_halign(Gtk.Align.START)

    def _decidir(self, a):
        """Os botões com que a pessoa confirma, descarta ou desfaz."""

        def marcar(decisao):
            self.investigacao.decidir(a, decisao)
            self._ver_achado(a.maquina, a.titulo)

        if a.certeza.nivel == certeza.A_CONSULTAR:
            self.por(rotulo("Em Salvar relatório, use Consultar agora.", "suave"))
            self._botoes(("Salvar relatório", self.escolher_formato))
            return
        if a.decisao:
            self.por(rotulo("Marcado por você. O relatório conta isso.", "suave"))
            if m := a.motivo:
                for nome, valor in (("Motivo", m.texto), ("Quem decidiu", m.quem), ("Vale até", m.prazo)):
                    if valor:
                        self.por(rotulo(f"{nome}: {valor}"))
            self._botoes(("Desfazer", lambda: marcar("")))
            return
        botoes = [("Não se aplica", lambda: self._pedir_motivo(a, linha))]
        if a.certeza.nivel in (certeza.PISTA, certeza.PROVAVEL):
            botoes.insert(0, ("Já confirmei", lambda: marcar(certeza.MARCOU)))
        linha = self._botoes(*botoes)

    def _pedir_motivo(self, a, botoes):
        """Formulário curto no lugar dos botões, antes de marcar que não se aplica."""
        self.saida.remove(botoes)
        area, campos = self.por(pilha(8)), []
        for nome, exemplo, valor, maximo in (
            ("Por quê? (opcional)", "O Debian já corrigiu neste pacote", "", 200),
            ("Quem decidiu (opcional)", "Seu nome", self.investigacao.responsavel, 80),
            ("Vale até (opcional)", "DD/MM/AAAA", "", 10),
        ):
            grupo = self.por(pilha(3), area)
            self.por(rotulo(nome, "suave"), grupo)
            campo = Gtk.Entry(placeholder_text=exemplo, width_chars=8, max_length=maximo)
            campo.set_text(valor[:maximo])
            campo.get_accessible().set_name(nome)
            campo.connect("activate", lambda *_: marcar())
            campos.append(self.por(campo, grupo))
        aviso = self.por(rotulo(""), area)
        aviso.hide()

        def marcar():
            texto, quem, prazo = (c.get_text().strip() for c in campos)
            ate = certeza.ler_data(prazo)
            if prazo and (not ate or ate < datetime.date.today()):
                aviso.set_text("Use uma data de hoje em diante, como DD/MM/AAAA.")
                aviso.show()
                return
            self.investigacao.decidir(a, certeza.DESCARTOU, certeza.Motivo(texto, quem, ate))
            self._ver_achado(a.maquina, a.titulo)

        cancelar = ("Cancelar", lambda: self._ver_achado(a.maquina, a.titulo))
        self._botoes(("Marcar", marcar, "forte"), cancelar, onde=area)
        campos[0].grab_focus()
