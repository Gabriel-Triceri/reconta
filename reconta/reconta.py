#!/usr/bin/python3
"""Ícone flutuante que explica comandos e resultados de ferramentas de reconhecimento.

Só lê o texto selecionado quando você clica. Não executa o comando selecionado nem vigia a tela.
"""

import math
import os
import subprocess
import sys
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, Gio, GLib, Gtk  # noqa: E402

import atalho  # noqa: E402
import ia  # noqa: E402
from balao import LARG, Balao  # noqa: E402
from config import gravar_cfg, ler_cfg  # noqa: E402
from estilo import CORES, aplicar_tema, tema  # noqa: E402

AUTOSTART = (
    Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "autostart" / "reconta.desktop"
)
TAM = 64


class Icone(Gtk.Window):
    """Janela pequena com o ícone, que fica por cima das outras e pode ser arrastada."""

    def __init__(self, sair=Gtk.main_quit):
        super().__init__(
            title="Reconta", decorated=False, skip_taskbar_hint=True, skip_pager_hint=True, resizable=False
        )
        self.sair = sair
        self.set_type_hint(Gdk.WindowTypeHint.UTILITY)
        self.set_keep_above(True)
        self.set_accept_focus(False)
        self.stick()
        self.set_app_paintable(True)
        visual = self.get_screen().get_rgba_visual()
        if visual:
            self.set_visual(visual)
        self.nivel, self.inicio = None, None
        self.set_size_request(TAM, TAM)
        self.add_events(
            Gdk.EventMask.BUTTON_PRESS_MASK
            | Gdk.EventMask.BUTTON_RELEASE_MASK
            | Gdk.EventMask.POINTER_MOTION_MASK
        )
        self.connect("draw", self.desenhar)
        self.connect("button-press-event", self.apertou)
        self.connect("motion-notify-event", self.moveu)
        self.connect("button-release-event", self.soltou)
        self.connect("configure-event", self.mudou_lugar)
        self.connect("destroy", lambda *_: self.sair())
        self.gravacao = 0
        area, cfg = self.area(), ler_cfg()
        x, y = cfg.get("x"), cfg.get("y")
        if not (
            isinstance(x, int)
            and isinstance(y, int)
            and area.x <= x <= area.x + area.width - TAM
            and area.y <= y <= area.y + area.height - TAM
        ):
            x, y = area.x + area.width - TAM - 24, area.y + area.height - TAM - 24
        self.lugar = (x, y)
        self.move(x, y)
        self.popup = Balao(self)

    def area(self):
        """Área útil da tela, sem os painéis."""
        d = Gdk.Display.get_default()
        return (d.get_primary_monitor() or d.get_monitor(0)).get_workarea()

    def mudar(self, nivel):
        """Troca a cor do ícone para a do nível de contato."""
        self.nivel = nivel
        self.queue_draw()

    def desenhar(self, _, c):
        """Desenha a lupa. A cor da seta mostra o nível de contato."""
        import cairo

        c.set_operator(cairo.OPERATOR_SOURCE)
        transparente = (
            self.get_screen().is_composited() and self.get_visual() == self.get_screen().get_rgba_visual()
        )
        c.set_source_rgba(0.09, 0.13, 0.17, 0 if transparente else 1)
        c.paint()
        c.set_operator(cairo.OPERATOR_OVER)

        def cor(h):
            c.set_source_rgb(*(int(h[i : i + 2], 16) / 255 for i in (1, 3, 5)))

        c.scale(TAM / 84, TAM / 84)  # mesmo desenho de icone.svg, numa grade de 84
        for cx, cy, a in ((59, 25, -90), (59, 59, 0), (25, 59, 90), (25, 25, 180)):
            c.arc(cx, cy, 17, math.radians(a), math.radians(a + 90))
        c.close_path()
        cor("#0f1a24")
        c.fill_preserve()
        cor("#7d93a3")
        c.set_line_width(2)
        c.stroke()
        c.set_line_cap(cairo.LINE_CAP_ROUND)
        c.set_line_join(cairo.LINE_JOIN_ROUND)
        cor("#eef4f8")
        c.set_line_width(5)
        c.arc(38, 38, 17, 0, math.tau)
        c.stroke()
        c.set_line_width(6.5)
        c.move_to(51, 51)
        c.line_to(63, 63)
        c.stroke()
        cor(CORES[self.nivel] if self.nivel else "#6db7ee")
        c.set_line_width(5.6)
        c.move_to(33.5, 30)
        c.line_to(41.5, 38)
        c.line_to(33.5, 46)
        c.stroke()
        return False

    def apertou(self, _, e):
        """Botão direito abre o menu. O esquerdo pode virar clique ou arrasto."""
        if e.type != Gdk.EventType.BUTTON_PRESS:
            return True
        if e.button == 3:
            self.menu(e)
        elif e.button == 1:
            self.inicio = (e.x_root, e.y_root)
        return True

    def moveu(self, _, e):
        """Começa a arrastar quando o mouse anda alguns pixels."""
        if self.inicio and math.dist(self.inicio, (e.x_root, e.y_root)) > 6:
            self.inicio = None
            self.begin_move_drag(1, int(e.x_root), int(e.y_root), e.time)
        return True

    def soltou(self, _, e):
        """Se não arrastou, foi um clique."""
        if e.button == 1 and self.inicio:
            self.inicio = None
            self.clicou()
        return True

    def mudou_lugar(self, _, e):
        """Leva o balão junto e grava a posição quando o ícone para."""
        if (e.x, e.y) != self.lugar:
            self.lugar = (e.x, e.y)
            self.popup.mudou()
            self.encostar_balao()
        if self.gravacao:
            GLib.source_remove(self.gravacao)

        def grava():
            self.gravacao = 0
            x, y = self.get_position()
            gravar_cfg(x=x, y=y)
            return False

        self.gravacao = GLib.timeout_add(700, grava)
        return False

    def clicou(self):
        """Abre ou fecha o balão."""
        if self.popup.get_visible():
            return self.popup.hide()
        self.explicar_selecao()

    def explicar_selecao(self):
        """Usado pelo clique e pelo atalho de teclado."""

        def chegou(_, texto):
            if texto and texto.strip():
                self.popup.explicar_texto(texto)
            elif not self.popup.get_visible():
                self.popup.boas_vindas()
            self.abrir()

        Gtk.Clipboard.get(Gdk.SELECTION_PRIMARY).request_text(chegou)

    def em_cima(self):
        """O balão fica acima do ícone, a não ser que haja mais espaço embaixo."""
        a, y = self.area(), self.lugar[1]
        return y - a.y >= a.y + a.height - (y + TAM)

    def altura_livre(self):
        """Altura disponível para o balão."""
        a, y = self.area(), self.lugar[1]
        return max(200, (y - a.y if self.em_cima() else a.y + a.height - (y + TAM)) - 14)

    def encostar_balao(self):
        """Encosta o balão no ícone, sem sair da tela."""
        a, (x, y), alt = self.area(), self.lugar, self.popup.get_allocated_height()
        px = max(a.x + 4, min(x + TAM - LARG, a.x + a.width - LARG - 4))
        self.popup.move(px, max(a.y + 2, y - alt - 6) if self.em_cima() else y + TAM + 6)

    def abrir(self):
        """Mostra o balão."""
        self.popup.mudou()
        self.popup.present()
        self.encostar_balao()

    def menu(self, e):
        """Menu do botão direito."""
        m = Gtk.Menu()
        ini = Gtk.CheckMenuItem(label="Iniciar junto com o Kali", active=AUTOSTART.exists())
        ini.connect("toggled", lambda w: self.autostart(w.get_active()))
        tecla = Gtk.CheckMenuItem(label=f"Atalho {atalho.NOME}", active=atalho.ligado())
        tecla.connect("toggled", lambda w: self.mudar_atalho(w.get_active()))
        escuro = Gtk.CheckMenuItem(label="Balão escuro", active=tema() == "escuro")
        escuro.connect(
            "toggled", lambda w: (gravar_cfg(tema="escuro" if w.get_active() else "claro"), aplicar_tema())
        )
        curioso = Gtk.CheckMenuItem(
            label="Curiosidades automáticas (internet)", active=ler_cfg().get("curiosidades", True)
        )
        curioso.connect("toggled", lambda w: gravar_cfg(curiosidades=w.get_active()))
        limpar = Gtk.MenuItem(label="Limpar texto e explicação")
        limpar.connect("activate", lambda *_: (self.popup.escrever(""), self.popup.boas_vindas()))
        chave = Gtk.MenuItem(label="Chave da IA (Groq)")
        chave.connect("activate", lambda *_: (self.popup.limpar(), self.popup.pedir_chave(), self.abrir()))
        lista = Gtk.MenuItem(label="Ver o que não ajudou", sensitive=ia.ARQ_FEEDBACK.exists())
        lista.connect(
            "activate",
            lambda *_: subprocess.Popen(["xdg-open", str(ia.ARQ_FEEDBACK)], stderr=subprocess.DEVNULL),
        )
        esconder = Gtk.MenuItem(label="Esconder por 10 minutos")
        esconder.connect(
            "activate",
            lambda *_: (
                self.popup.hide(),
                self.hide(),
                GLib.timeout_add_seconds(600, lambda: self.show_all() and False),
            ),
        )
        sair = Gtk.MenuItem(label="Sair")
        sair.connect("activate", lambda *_: self.sair())
        for i in (ini, tecla, escuro, curioso, limpar, chave, lista, esconder, Gtk.SeparatorMenuItem(), sair):
            m.append(i)
        m.show_all()
        m.attach_to_widget(self)
        m.popup_at_pointer(e)
        self.menu_aberto = m

    def mudar_atalho(self, ligar):
        """Liga ou desliga o atalho de teclado e conta o que aconteceu."""
        try:
            atalho.ligar() if ligar else atalho.desligar()
            titulo, texto, classe = (
                ("Atalho ligado", f"Selecione um texto e aperte {atalho.NOME}.", "ok")
                if ligar
                else ("Atalho desligado", "", None)
            )
        except atalho.FalhaAtalho as e:
            titulo, texto, classe = "Não liguei o atalho", str(e), "aviso"
        self.popup.limpar()
        self.popup.caixa(titulo, texto, classe)
        self.abrir()

    def autostart(self, ligar):
        """Liga ou desliga o início junto com o sistema."""
        try:
            if ligar:
                AUTOSTART.parent.mkdir(parents=True, exist_ok=True)
                AUTOSTART.write_text(
                    "[Desktop Entry]\nType=Application\nName=Reconta\n"
                    f'Exec=/usr/bin/python3 "{Path(__file__).resolve()}"\n'
                )
            else:
                AUTOSTART.unlink(missing_ok=True)
        except OSError as e:
            print("Não consegui mudar o início automático:", e, file=sys.stderr)


def main():
    """Abre o Reconta, ou avisa o que já está aberto."""
    if os.geteuid() == 0:
        print("Dica: rode como usuário comum. O Reconta não precisa de administrador.", file=sys.stderr)
    aplicar_tema()
    import signal

    signal.signal(signal.SIGINT, signal.SIG_DFL)
    icone = []

    def chamado(app, linha):
        """Roda na primeira abertura e a cada nova chamada, como a do atalho: nunca há dois ícones."""
        if not icone:
            icone.append(Icone(app.quit))
            app.hold()
        icone[0].show_all()
        if "--explicar" in linha.get_arguments():
            icone[0].explicar_selecao()
        return 0

    app = Gtk.Application(application_id="br.reconta.App", flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
    try:
        app.register()
    except GLib.Error:  # sem D-Bus: abre assim mesmo, mas o atalho não funciona
        app = Gtk.Application(
            flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE | Gio.ApplicationFlags.NON_UNIQUE
        )
    app.connect("command-line", chamado)
    app.run(sys.argv)


if __name__ == "__main__":
    main()
