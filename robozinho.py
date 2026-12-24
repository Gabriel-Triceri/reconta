#!/usr/bin/python3
"""Robozinho flutuante que explica comandos e resultados de ferramentas de reconhecimento.

Só lê o texto selecionado quando você clica. Não executa o comando selecionado nem vigia a tela.
"""
import json
import math
import os
import subprocess
import sys
import threading
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

import atalho  # noqa: E402
import falhas  # noqa: E402
import ia  # noqa: E402
import manual  # noqa: E402
from motor import BASE, explicar  # noqa: E402

PASTA_CFG = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
CFG = PASTA_CFG / "robozinho" / "config.json"
AUTOSTART = PASTA_CFG / "autostart" / "robozinho.desktop"
CORES = {None: "#8fa6b8", "passivo": "#35b56a", "leve": "#f0b429", "ativo": "#e5484d"}
NOMES = {"passivo": "Passivo", "leve": "Contato leve", "ativo": "Ativo"}
TAM = 84

CSS = b"""
.pop { background: #17222c; color: #eef3f6; border: 1px solid #3a4c5a; }
.pop label { color: #eef3f6; font-size: 14px; }
.pop .topo { font-size: 17px; font-weight: bold; }
.pop .fraco { color: #a9bac7; font-size: 13px; }
.pop textview, .pop textview text { background: #0d151c; color: #eef3f6; font-family: monospace; font-size: 13px; caret-color: #eef3f6; }
.pop .campo { border: 1px solid #4a5f6f; }
.pop button { background: #263643; background-image: none; color: #eef3f6; border: 1px solid #4a5f6f; box-shadow: none; text-shadow: none; padding: 6px 12px; }
.pop button:hover { background: #33475a; }
.pop button:focus { outline: 2px solid #7cc4ff; }
.pop button.forte { background: #7cc4ff; color: #0d151c; border-color: #7cc4ff; font-weight: bold; }
.pop button.forte label { color: #0d151c; }
.pop button.plano { background: transparent; border-color: transparent; padding: 2px 8px; }
.pop button:disabled label { color: #a9bac7; }
.pop scrolledwindow, .pop viewport { background: transparent; border: none; }
.pop .bloco { background: #1f2d39; padding: 10px 12px; }
.pop .bloco .nome { font-weight: bold; }
.pop .erro { background: #4a1f26; }
.pop .aviso { background: #453612; }
.pop .ok { background: #1a4030; }
.pop entry { background: #0d151c; color: #eef3f6; border: 1px solid #4a5f6f; }
.pop expander title { color: #eef3f6; font-weight: bold; font-size: 14px; }
.pop .resumo { background: #24506e; padding: 10px 12px; }
.pop .resumo label { font-size: 16px; font-weight: bold; }
.pop .ia { background: #2b2747; }
.pop .mono { font-family: monospace; }
.pop .secao { font-weight: bold; font-size: 15px; padding-top: 8px; }
"""


def ler_cfg():
    try:
        return json.loads(CFG.read_text())
    except (OSError, ValueError):
        return {}


def gravar_cfg(**novo):
    try:
        CFG.parent.mkdir(parents=True, exist_ok=True)
        CFG.write_text(json.dumps(ler_cfg() | novo))
    except OSError:
        pass


def rotulo(texto, *classes):
    l = Gtk.Label(label=texto, xalign=0, wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR, max_width_chars=10, hexpand=True)
    for c in classes:
        l.get_style_context().add_class(c)
    return l


def botao(texto, acao, *classes):
    b = Gtk.Button(label=texto)
    b.connect("clicked", acao)
    for c in classes:
        b.get_style_context().add_class(c)
    return b


class Popup(Gtk.Window):
    def __init__(self, robo):
        super().__init__(title="Robozinho", decorated=False, skip_taskbar_hint=True)
        self.robo, self.vez = robo, 0
        self.set_type_hint(Gdk.WindowTypeHint.DIALOG)
        self.set_keep_above(True)
        self.set_default_size(460, 600)
        self.get_style_context().add_class("pop")
        self.connect("delete-event", lambda *_: self.hide() or True)
        self.connect("key-press-event", self.tecla)

        caixa = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=14)
        self.add(caixa)
        topo = Gtk.Box(spacing=8)
        arrasta = Gtk.EventBox()
        arrasta.add(rotulo("O que você quer entender?", "topo"))
        arrasta.connect("button-press-event", lambda _, e: self.begin_move_drag(e.button, int(e.x_root), int(e.y_root), e.time))
        topo.pack_start(arrasta, True, True, 0)
        topo.pack_end(botao("Fechar", lambda *_: self.hide(), "plano"), False, False, 0)
        caixa.pack_start(topo, False, False, 0)

        self.campo = Gtk.TextView(wrap_mode=Gtk.WrapMode.CHAR, left_margin=8, right_margin=8, top_margin=6, bottom_margin=6, accepts_tab=False)
        rol = Gtk.ScrolledWindow(min_content_height=84, max_content_height=84)
        rol.get_style_context().add_class("campo")
        rol.add(self.campo)
        caixa.pack_start(rol, False, False, 0)

        linha = Gtk.Box(spacing=8)
        linha.pack_start(botao("Explicar", lambda *_: self.analisar(), "forte"), False, False, 0)
        linha.pack_start(botao("Usar texto selecionado", lambda *_: self.usar(Gdk.SELECTION_PRIMARY)), False, False, 0)
        linha.pack_start(botao("Colar copiado", lambda *_: self.usar(Gdk.SELECTION_CLIPBOARD)), False, False, 0)
        caixa.pack_start(linha, False, False, 0)

        self.rolagem = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, vexpand=True)
        self.saida = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.rolagem.add(self.saida)
        caixa.pack_start(self.rolagem, True, True, 0)
        caixa.pack_start(rotulo("O texto fica neste computador. Só a consulta de falhas e a IA usam a internet, quando você pede.", "fraco"), False, False, 0)
        caixa.show_all()
        self.boas_vindas()

    def tecla(self, _, e):
        if e.keyval == Gdk.KEY_Escape:
            self.hide()
            return True
        if e.keyval in (Gdk.KEY_Return, Gdk.KEY_KP_Enter) and e.state & Gdk.ModifierType.CONTROL_MASK:
            self.analisar()
            return True
        return False

    def limpar(self):
        self.vez += 1                                       # respostas antigas da internet passam a ser ignoradas
        for f in self.saida.get_children():
            self.saida.remove(f)
        self.rolagem.get_vadjustment().set_value(0)

    def por(self, w):
        self.saida.pack_start(w, False, False, 0)
        w.show_all()
        return w

    def cartao(self, titulo, texto="", classe=None, mono=False):
        c = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        c.get_style_context().add_class("bloco")
        if classe:
            c.get_style_context().add_class(classe)
        c.pack_start(rotulo(titulo, "nome", *(["mono"] if mono else [])), False, False, 0)
        if texto:
            c.pack_start(rotulo(texto), False, False, 0)
        return self.por(c)

    def boas_vindas(self):
        self.limpar()
        self.robo.mudar(None)
        self.cartao("Como usar", "1. Selecione um comando ou resultado no terminal.\n2. Clique no robozinho.\n\nEu entendo nmap, whois, dig, subfinder, theHarvester e whatweb.\n\n"
                    "Você também pode ligar um atalho de teclado, com o botão direito em mim, ou escrever aqui, por exemplo: \"o que é filtered\". Ctrl+Enter explica, Esc fecha.")

    def escrever(self, texto):
        self.campo.get_buffer().set_text(texto)

    def usar(self, origem):
        def chegou(_, texto):
            if texto and texto.strip():
                self.escrever(texto.strip()[:20000])
                self.analisar()
            else:
                self.limpar()
                self.cartao("Não achei texto", "Selecione o texto no terminal e clique de novo. Se não funcionar, copie com Ctrl+Shift+C e use \"Colar copiado\".", "aviso")
        Gtk.Clipboard.get(origem).request_text(chegou)

    def analisar(self):
        b = self.campo.get_buffer()
        texto = b.get_text(b.get_start_iter(), b.get_end_iter(), False)
        if not texto.strip():
            return self.boas_vindas()
        self.limpar()
        vez = self.vez
        espera = self.por(rotulo("Analisando…", "fraco"))     # a primeira leitura do manual pode levar alguns segundos

        def trabalho():
            try:
                r = explicar(texto)
            except Exception as e:                          # nunca deixar o pop-up preso em "Analisando"
                r = f"{type(e).__name__}: {e}"
            GLib.idle_add(pronto, r)

        def pronto(r):
            if vez == self.vez:
                self.saida.remove(espera)
                if isinstance(r, str):
                    self.cartao("Algo deu errado aqui", f"Este é um defeito do robozinho. Detalhe: {r}", "erro")
                elif not r["blocos"] and not r["versoes"]:
                    self.boas_vindas()
                else:
                    self.mostrar(texto, r)
            return False
        threading.Thread(target=trabalho, daemon=True).start()

    def mostrar(self, texto, r):
        self.robo.mudar(r["nivel"])
        if r["nivel"]:
            faixa = Gtk.Box(spacing=8)
            faixa.pack_start(self.bola(r["nivel"]), False, False, 0)
            faixa.pack_start(rotulo(BASE["niveis"][r["nivel"]]), True, True, 0)
            self.por(faixa)
        if r["resumo"]:
            c = Gtk.Box()
            for classe in ("bloco", "resumo"):
                c.get_style_context().add_class(classe)
            c.pack_start(rotulo(r["resumo"]), True, True, 0)
            self.por(c)
        self.agora(r["proximos"])
        for v in r["versoes"]:
            self.convite(v)
        if (r["proximos"] or r["versoes"]) and r["blocos"]:
            self.por(rotulo("Explicação", "secao"))
        for x in r["blocos"]:
            if x["tipo"] == "secao":
                self.por(rotulo(x["titulo"], "secao"))
                continue
            classe = x["tipo"] if x["tipo"] in ("erro", "aviso", "ok") else None
            c = self.cartao(x["titulo"], x["texto"], classe, mono=x["tipo"] in ("parte", "porta"))
            if x.get("comando"):
                self.comando(c, x["comando"])
        if r["desconhecidas"]:
            n = len(r["desconhecidas"])
            self.cartao(f"{n} linha{'s' if n > 1 else ''} que ainda não conheço", "\n".join(l[:90] for l in r["desconhecidas"][:5]) + ("\n…" if n > 5 else ""))
        if r["defesa"]:
            c = Gtk.Box()
            c.get_style_context().add_class("bloco")
            e = Gtk.Expander(label=r["defesa"]["titulo"], hexpand=True)
            e.add(rotulo(r["defesa"]["texto"]))
            e.get_child().set_margin_top(6)
            c.pack_start(e, True, True, 0)
            self.por(c)
        self.rodape(texto, r)

    def agora(self, proximos):
        if not proximos:
            return
        c = self.cartao("O que fazer agora")
        for titulo, cmd, nivel in proximos:
            linha = Gtk.Box(spacing=8, margin_top=6)
            linha.pack_start(self.bola(nivel), False, False, 0)
            linha.pack_start(rotulo(f"{titulo} ({NOMES[nivel].lower()})"), True, True, 0)
            c.pack_start(linha, False, False, 0)
            self.comando(c, cmd)
        c.show_all()

    def bola(self, nivel):
        b = Gtk.DrawingArea(width_request=16, height_request=16, valign=Gtk.Align.START, margin_top=2)
        cor = Gdk.RGBA()
        cor.parse(CORES[nivel])
        b.connect("draw", lambda _, c: (Gdk.cairo_set_source_rgba(c, cor), c.arc(8, 8, 7, 0, math.tau), c.fill()) and False)
        return b

    def comando(self, c, texto):
        linha = Gtk.Box(spacing=8)
        linha.pack_start(rotulo(texto, "mono"), True, True, 0)
        b = botao("Copiar", lambda w: self.copiar(w, texto))
        b.set_valign(Gtk.Align.START)
        linha.pack_end(b, False, False, 0)
        c.pack_start(linha, False, False, 0)
        c.show_all()

    # ---- IA e "não ajudou"
    def rodape(self, texto, r):
        linha = Gtk.Box(spacing=8)
        if r["lacuna"]:
            linha.pack_start(botao("Perguntar à IA", lambda b: (b.set_sensitive(False), self.preparar_ia(texto, r))), False, False, 0)

        def guardar(b):
            try:
                ia.nao_ajudou(texto, r["ferramenta"])
                b.set_label("Anotado neste computador")
            except OSError:
                b.set_label("Não consegui anotar")
            b.set_sensitive(False)
        linha.pack_start(botao("Isso não ajudou", guardar), False, False, 0)
        self.por(linha)

    def pedir_chave(self, depois=None):
        c = self.cartao("Cadastrar chave gratuita do Groq", "1. Crie a chave em console.groq.com/keys, com a sua conta.\n2. Cole abaixo.\nEla fica só neste computador. Não divida a sua chave com ninguém.", "ia")
        campo = Gtk.Entry(visibility=False, placeholder_text="gsk_…", input_purpose=Gtk.InputPurpose.PASSWORD)
        aviso = rotulo("", "fraco")

        def salvar(*_):
            try:
                ia.gravar_chave(campo.get_text())
            except ia.FalhaIA as e:
                return aviso.set_text(str(e))
            except OSError:
                return aviso.set_text("Não consegui salvar a chave neste computador.")
            campo.set_text("")
            self.saida.remove(c)
            depois() if depois else self.cartao("Chave salva", "Quando eu não souber algo, vai aparecer o botão \"Perguntar à IA\".", "ok")
        campo.connect("activate", salvar)
        linha = Gtk.Box(spacing=8)
        linha.pack_start(botao("Salvar chave", salvar, "forte"), False, False, 0)
        if ia.ler_chave():
            linha.pack_start(botao("Apagar a chave salva", lambda b: (ia.apagar_chave(), b.set_label("Apagada"), b.set_sensitive(False))), False, False, 0)
        for w in (campo, linha, aviso):
            c.pack_start(w, False, False, 0)
        c.show_all()
        self.rolar_fim()

    def rolar_fim(self):
        def f():
            a = self.rolagem.get_vadjustment()
            a.set_value(a.get_upper())
            return False
        GLib.timeout_add(120, f)

    def preparar_ia(self, texto, r):
        if not ia.ler_chave():
            return self.pedir_chave(lambda: self.preparar_ia(texto, r))
        escondido, mapa = ia.esconder(texto[:ia.MAX_TEXTO])
        ajuda = ""
        if r["ferramenta"]:
            ajuda = "\n".join(filter(None, (manual.procurar(r["ferramenta"], b["titulo"].split()[0]) for b in r["blocos"] if b.get("manual"))))
        c = self.cartao("É isto que vai para a IA", "Troquei IPs, domínios e e-mails por nomes falsos. Confira e apague o que não quiser enviar.", "ia")
        campo = Gtk.TextView(wrap_mode=Gtk.WrapMode.CHAR, left_margin=8, right_margin=8, top_margin=6, bottom_margin=6, accepts_tab=False)
        campo.get_buffer().set_text(escondido)
        rol = Gtk.ScrolledWindow(min_content_height=110, max_content_height=110)
        rol.get_style_context().add_class("campo")
        rol.add(campo)
        c.pack_start(rol, False, False, 0)
        aviso = rotulo("", "fraco")

        def enviar(b):
            buf = campo.get_buffer()
            final = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False).strip()
            if not final:
                return aviso.set_text("Não há texto para enviar.")
            b.set_sensitive(False)
            b.set_label("Perguntando…")
            vez = self.vez

            def trabalho():
                try:
                    res = (True, ia.revelar(ia.perguntar(ia.montar(final, ajuda), ia.ler_chave() or ""), mapa))
                except ia.FalhaIA as e:
                    res = (False, str(e))
                except Exception as e:
                    res = (False, f"Erro inesperado: {type(e).__name__}")
                GLib.idle_add(pronto, *res)

            def pronto(certo, resposta):
                if vez == self.vez:
                    if certo:
                        self.saida.remove(c)
                        self.cartao("Resposta da IA", resposta, "ia").pack_start(rotulo("Feita por IA: pode ter erro. Confira no manual antes de usar.", "fraco"), False, False, 0)
                        self.saida.show_all()
                    else:
                        aviso.set_text(resposta)
                        b.set_sensitive(True)
                        b.set_label("Tentar de novo")
                    self.rolar_fim()
                return False
            threading.Thread(target=trabalho, daemon=True).start()
        linha = Gtk.Box(spacing=8)
        linha.pack_start(botao("Enviar ao Groq", enviar, "forte"), False, False, 0)
        linha.pack_start(botao("Cancelar", lambda *_: self.saida.remove(c)), False, False, 0)
        c.pack_start(linha, False, False, 0)
        c.pack_start(aviso, False, False, 0)
        c.show_all()
        self.rolar_fim()

    def copiar(self, b, texto):
        Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(texto, -1)
        b.set_label("Copiado")

    # ---- falhas conhecidas
    def convite(self, v):
        nome = f"{v['nome']} {v['versao']}"
        c = self.cartao(nome, "Encontrei esta versão no texto.")
        c.pack_start(rotulo(f"A consulta envia ao NVD só \"{nome}\" e depois busca a chance de exploração no EPSS.", "fraco"), False, False, 0)
        b = botao("Esta versão tem falha conhecida?", lambda w: self.consultar(w, c, v), "forte")
        c.pack_start(b, False, False, 0)
        c.show_all()

    def consultar(self, b, cartao, v):
        b.set_sensitive(False)
        b.set_label("Consultando…")
        vez = self.vez

        def trabalho():
            try:
                res, erro = falhas.consultar(v["cpe"], v["versao"]), None
            except falhas.FalhaConsulta as e:
                res, erro = None, str(e)
            except Exception as e:                          # nunca deixar o botão travado
                res, erro = None, f"Erro inesperado na consulta: {type(e).__name__}"
            GLib.idle_add(pronto, res, erro)

        def pronto(res, erro):
            if vez == self.vez:
                if erro:
                    b.set_sensitive(True)
                    b.set_label("Tentar de novo")
                    aviso = getattr(cartao, "aviso", None) or rotulo("")
                    if not aviso.get_parent():
                        cartao.aviso = aviso
                        cartao.pack_start(aviso, False, False, 0)
                    aviso.set_text(erro)
                    aviso.show()
                else:
                    cartao.remove(b)
                    self.mostrar_falhas(cartao, v, res)
            return False
        threading.Thread(target=trabalho, daemon=True).start()

    def mostrar_falhas(self, cartao, v, lista):
        def junta(w):
            cartao.pack_start(w, False, False, 0)
            w.show_all()
        if not lista:
            junta(rotulo("Nenhuma falha encontrada nesta base. Isso não significa que é seguro."))
        else:
            reais, outras = [f for f in lista if f["ataques"]], [f for f in lista if not f["ataques"]]
            junta(rotulo("Possivelmente afetado", "nome"))
            t = "A versão sozinha não prova a falha. Ela pode depender da configuração ou já ter sido corrigida."
            if v["distro"]:
                t += " Aqui isso é ainda mais provável: o programa veio de uma distribuição, que costuma corrigir falhas sem mudar o número principal da versão."
            junta(rotulo(t))
            junta(self.grupo(f"Usadas em ataques reais ({len(reais)})", reais, True) if reais else rotulo("Nenhuma consta como usada em ataques reais."))
            if outras:
                junta(self.grupo(f"Outras falhas conhecidas ({len(outras)})", outras, False))
        junta(rotulo(falhas.AVISO_NVD, "fraco"))

    def grupo(self, titulo, lista, aberto):
        """Grupo que abre e fecha. As falhas só são desenhadas quando ele abre."""
        g = Gtk.Expander(label=titulo, margin_top=6)
        area = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin_top=8)
        ver = botao("", lambda *_: mais(10))
        ver.set_no_show_all(True)
        corpo = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        corpo.pack_start(area, False, False, 0)
        corpo.pack_start(ver, False, False, 0)
        g.add(corpo)
        mostradas = [0]

        def mais(n):
            for f in lista[mostradas[0]:mostradas[0] + n]:
                area.pack_start(self.falha(f), False, False, 0)
                mostradas[0] += 1
            area.show_all()
            resta = len(lista) - mostradas[0]
            ver.set_label(f"Ver mais ({resta})")
            ver.set_visible(resta > 0)
        g.connect("notify::expanded", lambda *_: g.get_expanded() and not mostradas[0] and mais(3))
        g.set_expanded(aberto)
        return g

    def falha(self, f):
        c = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        nota = f" ({f['nota']})" if f["nota"] is not None else ""
        c.pack_start(rotulo(f"{f['id']}, gravidade {f['gravidade']}{nota}", "nome"), False, False, 0)
        orig = f["original"][:420] + ("…" if len(f["original"]) > 420 else "")
        c.pack_start(rotulo(f["resumo"] or "Ainda sem explicação em português. Texto original: " + orig), False, False, 0)
        if f["condicao"]:
            c.pack_start(rotulo(f["condicao"]), False, False, 0)
        fatos = [f"Exploit público: {'sim' if f['exploit'] else 'não consta'}"]
        if f["epss"] is not None:
            p = f["epss"] * 100
            fatos.append("Chance de exploração em 30 dias (EPSS): " + ("menos de 1%" if p < 1 else "mais de 99%" if p > 99 else f"{p:.0f}%"))
        fatos.append("Correção: " + (f["correcao"] or "veja a descrição no NVD"))
        if f["contestada"]:
            fatos.append("Esta falha é contestada: nem todos concordam que é um problema.")
        c.pack_start(rotulo("\n".join(fatos)), False, False, 0)
        return c


class Robo(Gtk.Window):
    def __init__(self, sair=Gtk.main_quit):
        super().__init__(title="Robozinho", decorated=False, skip_taskbar_hint=True, skip_pager_hint=True, resizable=False)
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
        self.add_events(Gdk.EventMask.BUTTON_PRESS_MASK | Gdk.EventMask.BUTTON_RELEASE_MASK | Gdk.EventMask.POINTER_MOTION_MASK)
        self.connect("draw", self.desenhar)
        self.connect("button-press-event", self.apertou)
        self.connect("motion-notify-event", self.moveu)
        self.connect("button-release-event", self.soltou)
        self.connect("configure-event", self.mudou_lugar)
        self.connect("destroy", lambda *_: self.sair())
        self.gravacao = 0
        self.popup = Popup(self)
        area, cfg = self.area(), ler_cfg()
        x, y = cfg.get("x"), cfg.get("y")
        if not (isinstance(x, int) and isinstance(y, int) and area.x <= x <= area.x + area.width - TAM and area.y <= y <= area.y + area.height - TAM):
            x, y = area.x + area.width - TAM - 24, area.y + area.height - TAM - 24
        self.move(x, y)

    def area(self):
        d = Gdk.Display.get_default()
        return (d.get_primary_monitor() or d.get_monitor(0)).get_workarea()

    def mudar(self, nivel):
        self.nivel = nivel
        self.queue_draw()

    def desenhar(self, _, c):
        import cairo
        c.set_operator(cairo.OPERATOR_SOURCE)
        transparente = self.get_screen().is_composited() and self.get_visual() == self.get_screen().get_rgba_visual()
        c.set_source_rgba(0.09, 0.13, 0.17, 0 if transparente else 1)
        c.paint()
        c.set_operator(cairo.OPERATOR_OVER)

        def cor(h, a=1):
            c.set_source_rgba(*(int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)), a)

        def caixa(x, y, w, h, r):
            c.new_sub_path()
            for cx, cy, a in ((x + w - r, y + r, -90), (x + w - r, y + h - r, 0), (x + r, y + h - r, 90), (x + r, y + r, 180)):
                c.arc(cx, cy, r, math.radians(a), math.radians(a + 90))
            c.close_path()
        luz = CORES[self.nivel]
        cor("#17222c"); c.set_line_width(4); c.move_to(42, 22); c.line_to(42, 13); c.stroke()
        c.arc(42, 10, 7, 0, math.tau); cor("#17222c"); c.fill()
        c.arc(42, 10, 5, 0, math.tau); cor(luz); c.fill()
        for x in (4, 71):                                   # orelhas
            caixa(x, 38, 9, 20, 4); cor("#5f7c91"); c.fill_preserve(); cor("#17222c"); c.set_line_width(2); c.stroke()
        caixa(10, 21, 64, 54, 16); cor("#dfe8ee"); c.fill_preserve(); cor("#17222c"); c.set_line_width(3); c.stroke()
        c.save(); caixa(12, 23, 60, 50, 14); c.clip(); cor("#b9c9d4"); c.rectangle(10, 65, 64, 12); c.fill(); c.restore()
        caixa(18, 31, 48, 30, 10); cor("#17222c"); c.fill()
        for x in (32, 52):
            c.arc(x, 43, 5, 0, math.tau); cor(luz if self.nivel else "#7cc4ff"); c.fill()
        c.set_line_width(2.5); c.set_line_cap(cairo.LINE_CAP_ROUND); cor("#eef3f6")
        c.arc(42, 48, 7, math.radians(35), math.radians(145)); c.stroke()
        return False

    def apertou(self, _, e):
        if e.type != Gdk.EventType.BUTTON_PRESS:
            return True
        if e.button == 3:
            self.menu(e)
        elif e.button == 1:
            self.inicio = (e.x_root, e.y_root)
        return True

    def moveu(self, _, e):
        if self.inicio and math.dist(self.inicio, (e.x_root, e.y_root)) > 6:
            self.inicio = None
            self.begin_move_drag(1, int(e.x_root), int(e.y_root), e.time)
        return True

    def soltou(self, _, e):
        if e.button == 1 and self.inicio:
            self.inicio = None
            self.clicou()
        return True

    def mudou_lugar(self, *_):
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
        if self.popup.get_visible():
            return self.popup.hide()
        self.explicar_selecao()

    def explicar_selecao(self):
        """Usado pelo clique e pelo atalho de teclado."""
        def chegou(_, texto):
            if texto and texto.strip():
                self.popup.escrever(texto.strip()[:20000])
                self.popup.analisar()
            self.abrir()
        Gtk.Clipboard.get(Gdk.SELECTION_PRIMARY).request_text(chegou)

    def abrir(self):
        area, (x, y) = self.area(), self.get_position()
        larg, alt = 460, min(600, area.height - 20)
        self.popup.resize(larg, alt)
        px = x - larg - 10 if x - larg - 10 >= area.x else x + TAM + 10
        px = max(area.x, min(px, area.x + area.width - larg))
        py = max(area.y + 10, min(y + TAM - alt, area.y + area.height - alt - 10))
        self.popup.move(px, py)
        self.popup.present()

    def menu(self, e):
        m = Gtk.Menu()
        ini = Gtk.CheckMenuItem(label="Iniciar junto com o Kali", active=AUTOSTART.exists())
        ini.connect("toggled", lambda w: self.autostart(w.get_active()))
        tecla = Gtk.CheckMenuItem(label=f"Atalho {atalho.NOME}", active=atalho.ligado())
        tecla.connect("toggled", lambda w: self.mudar_atalho(w.get_active()))
        limpar = Gtk.MenuItem(label="Limpar texto e explicação")
        limpar.connect("activate", lambda *_: (self.popup.escrever(""), self.popup.boas_vindas()))
        chave = Gtk.MenuItem(label="Chave da IA (Groq)")
        chave.connect("activate", lambda *_: (self.popup.limpar(), self.popup.pedir_chave(), self.abrir()))
        lista = Gtk.MenuItem(label="Ver o que não ajudou", sensitive=ia.ARQ_FEEDBACK.exists())
        lista.connect("activate", lambda *_: subprocess.Popen(["xdg-open", str(ia.ARQ_FEEDBACK)], stderr=subprocess.DEVNULL))
        esconder = Gtk.MenuItem(label="Esconder por 10 minutos")
        esconder.connect("activate", lambda *_: (self.popup.hide(), self.hide(), GLib.timeout_add_seconds(600, lambda: self.show_all() and False)))
        sair = Gtk.MenuItem(label="Sair")
        sair.connect("activate", lambda *_: self.sair())
        for i in (ini, tecla, limpar, chave, lista, esconder, Gtk.SeparatorMenuItem(), sair):
            m.append(i)
        m.show_all()
        m.attach_to_widget(self)
        m.popup_at_pointer(e)
        self.menu_aberto = m

    def mudar_atalho(self, ligar):
        try:
            atalho.ligar() if ligar else atalho.desligar()
            titulo, texto, classe = ("Atalho ligado", f"Selecione um texto e aperte {atalho.NOME}.", "ok") if ligar else ("Atalho desligado", "", None)
        except atalho.FalhaAtalho as e:
            titulo, texto, classe = "Não liguei o atalho", str(e), "aviso"
        self.popup.limpar()
        self.popup.cartao(titulo, texto, classe)
        self.abrir()

    def autostart(self, ligar):
        try:
            if ligar:
                AUTOSTART.parent.mkdir(parents=True, exist_ok=True)
                AUTOSTART.write_text("[Desktop Entry]\nType=Application\nName=Robozinho\n"
                                     f'Exec=/usr/bin/python3 "{Path(__file__).resolve()}"\n')
            else:
                AUTOSTART.unlink(missing_ok=True)
        except OSError as e:
            print("Não consegui mudar o início automático:", e, file=sys.stderr)


def main():
    if os.geteuid() == 0:
        print("Dica: rode como usuário comum. O robozinho não precisa de administrador.", file=sys.stderr)
    estilo = Gtk.CssProvider()
    estilo.load_from_data(CSS)
    Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), estilo, Gtk.STYLE_PROVIDER_PRIORITY_USER)
    import signal
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    robo = []

    def chamado(app, linha):
        """Roda na primeira abertura e a cada nova chamada, como a do atalho: nunca há dois robôs."""
        if not robo:
            robo.append(Robo(app.quit))
            app.hold()
        robo[0].show_all()
        if "--explicar" in linha.get_arguments():
            robo[0].explicar_selecao()
        return 0
    app = Gtk.Application(application_id="br.robozinho.Recon", flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
    try:
        app.register()
    except GLib.Error:                                      # sem D-Bus: abre assim mesmo, mas o atalho não funciona
        app = Gtk.Application(flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE | Gio.ApplicationFlags.NON_UNIQUE)
    app.connect("command-line", chamado)
    app.run(sys.argv)


if __name__ == "__main__":
    main()
