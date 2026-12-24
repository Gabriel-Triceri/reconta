"""O balão de resposta do robozinho: pequeno por padrão, cresce só quando a pessoa pede."""
import json
import math
import os
import threading
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango  # noqa: E402

import atalho  # noqa: E402
import falhas  # noqa: E402
import ia  # noqa: E402
import manual  # noqa: E402
from motor import explicar  # noqa: E402

CFG = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "robozinho" / "config.json"
CORES = {None: "#8fa6b8", "passivo": "#2fa862", "leve": "#e5a50a", "ativo": "#d93a40"}
NOMES = {None: "Pronto para ajudar", "passivo": "Passivo", "leve": "Contato leve", "ativo": "Ativo"}
AVISOS = {"ativo": "Só em alvo seu ou com autorização por escrito."}
LARG, MARGEM = 348, 15

TEMAS = {
    "claro": dict(fundo="#f7fafb", tinta="#15202a", suave="#53636f", caixa="#e3ecf2", linha="#d3dde4", borda="#b4c3cd", erro="#fbe0e0", aviso="#fbedc8",
                  ok="#d7efe0", ia="#e6e2f7", botao="#14506f", letra="#ffffff", campo="#ffffff"),
    "escuro": dict(fundo="#1d2a35", tinta="#eef3f6", suave="#a9bac7", caixa="#2a3b49", linha="#3a4c5a", borda="#6d8799", erro="#5a242b", aviso="#51400f",
                   ok="#1d4a36", ia="#332e57", botao="#7cc4ff", letra="#0d151c", campo="#0f1820"),
}
CSS = """
window.pop { background: transparent; }
.pop .balao { background: @fundo; border: 1px solid @borda; border-radius: 12px; }
.pop label { color: @tinta; font-size: 14px; }
.pop .suave, .pop .link label { color: @suave; font-size: 13px; }
.pop .nivel { font-weight: bold; }
.pop .resumo { font-size: 19px; font-weight: bold; }
.pop .nome { font-weight: bold; }
.pop .mono { font-family: monospace; font-size: 13px; }
.pop .caixa { background: @caixa; border-radius: 8px; padding: 10px 12px; }
.pop .erro { background: @erro; } .pop .aviso { background: @aviso; } .pop .ok { background: @ok; } .pop .ia { background: @ia; }
.pop separator { background: @linha; min-height: 1px; }
.pop button { background: @caixa; background-image: none; border: 1px solid transparent; border-radius: 7px; box-shadow: none; text-shadow: none; padding: 5px 13px; min-height: 22px; }
.pop button:hover { border-color: @botao; }
.pop button:focus { outline: 2px solid @botao; outline-offset: -2px; }
.pop button.forte { background: @botao; }
.pop button.forte label { color: @letra; font-weight: bold; }
.pop button.link, .pop button.abre { background: transparent; padding: 2px 4px; }
.pop button.abre { padding: 7px 2px; }
.pop button.link:hover label { color: @tinta; }
.pop button:disabled label { color: @suave; }
.pop textview, .pop textview text, .pop entry { background: @campo; color: @tinta; caret-color: @tinta; }
.pop textview { font-family: monospace; font-size: 13px; }
.pop .campo, .pop entry { border: 1px solid @borda; border-radius: 6px; box-shadow: none; }
.pop scrolledwindow, .pop viewport { background: transparent; }
"""
_estilo = Gtk.CssProvider()


def ler_cfg():
    try:
        d = json.loads(CFG.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def gravar_cfg(**novo):
    try:
        CFG.parent.mkdir(parents=True, exist_ok=True)
        CFG.write_text(json.dumps(ler_cfg() | novo))
    except OSError:
        pass


def tema():
    return ler_cfg().get("tema") if ler_cfg().get("tema") in TEMAS else "claro"


def aplicar_tema(nome=None):
    cores = "".join(f"@define-color {k} {v};\n" for k, v in TEMAS[nome or tema()].items())
    _estilo.load_from_data((cores + CSS).encode())
    Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), _estilo, Gtk.STYLE_PROVIDER_PRIORITY_USER)


def classes(w, *nomes):
    for n in nomes:
        w.get_style_context().add_class(n)
    return w


def rotulo(texto, *nomes):
    return classes(Gtk.Label(label=texto, xalign=0, wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR, max_width_chars=8, hexpand=True), *nomes)


def botao(texto, acao, *nomes):
    b = classes(Gtk.Button(label=texto, valign=Gtk.Align.CENTER), *nomes)
    b.connect("clicked", acao)
    return b


def pilha(espaco=8, **k):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=espaco, **k)


def bola(nivel, tam=12):
    b = Gtk.DrawingArea(width_request=tam, height_request=tam, valign=Gtk.Align.CENTER)
    cor = Gdk.RGBA()
    cor.parse(CORES[nivel])
    b.connect("draw", lambda _, c: (Gdk.cairo_set_source_rgba(c, cor), c.arc(tam / 2, tam / 2, tam / 2, 0, math.tau), c.fill()) and False)
    return b


class Balao(Gtk.Window):
    def __init__(self, robo):
        super().__init__(title="Robozinho", decorated=False, skip_taskbar_hint=True, resizable=False)
        self.robo, self.vez, self.texto = robo, 0, ""
        self.set_type_hint(Gdk.WindowTypeHint.DIALOG)
        self.set_keep_above(True)
        self.set_app_paintable(True)
        visual = self.get_screen().get_rgba_visual()
        if visual:
            self.set_visual(visual)
        classes(self, "pop")
        self.connect("delete-event", lambda *_: self.hide() or True)
        self.connect("key-press-event", self.tecla)
        self.connect("size-allocate", lambda *_: self.robo.encostar_balao())

        fora = classes(pilha(10), "balao")
        self.add(fora)
        self.topo = Gtk.Box(spacing=8, margin_start=MARGEM, margin_end=MARGEM - 4, margin_top=10)
        fora.pack_start(self.topo, False, False, 0)
        self.sinal = Gtk.Box(spacing=8)
        self.topo.pack_start(self.sinal, True, True, 0)
        self.topo.pack_end(botao("Fechar", lambda *_: self.hide(), "link"), False, False, 0)
        self.topo.pack_end(botao("Escrever", lambda *_: self.mostrar_campo(not self.escrita.get_visible()), "link"), False, False, 0)

        self.rolagem = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, margin_bottom=12)
        self.corpo = pilha(10, margin_start=MARGEM, margin_end=MARGEM)
        self.rolagem.add(self.corpo)
        fora.pack_start(self.rolagem, True, True, 0)

        self.escrita = pilha(8)
        self.campo = Gtk.TextView(wrap_mode=Gtk.WrapMode.CHAR, left_margin=8, right_margin=8, top_margin=6, bottom_margin=6, accepts_tab=False)
        rol = classes(Gtk.ScrolledWindow(), "campo")
        rol.set_size_request(-1, 76)
        rol.add(self.campo)
        self.escrita.pack_start(rol, False, False, 0)
        linha = Gtk.Box(spacing=8)
        linha.pack_start(botao("Explicar", lambda *_: self.analisar(), "forte"), False, False, 0)
        linha.pack_start(botao("Colar copiado", lambda *_: self.colar()), False, False, 0)
        self.escrita.pack_start(linha, False, False, 0)
        self.corpo.pack_start(self.escrita, False, False, 0)
        self.saida = pilha(10)
        self.corpo.pack_start(self.saida, False, False, 0)
        fora.show_all()
        self.boas_vindas()

    # ---- tamanho
    def mudou(self):
        """Recalcula a altura: a do conteúdo, até o espaço livre na tela."""
        def f():
            _, alt = self.corpo.get_preferred_height_for_width(LARG - 2)
            alvo = max(40, min(alt, self.robo.altura_livre() - 74))
            if self.rolagem.get_size_request() != (LARG - 2, alvo):
                self.rolagem.set_size_request(LARG - 2, alvo)
            return False
        GLib.idle_add(f)

    # ---- entrada
    def tecla(self, _, e):
        if e.keyval == Gdk.KEY_Escape:
            self.hide()
            return True
        if e.keyval in (Gdk.KEY_Return, Gdk.KEY_KP_Enter) and e.state & Gdk.ModifierType.CONTROL_MASK and self.escrita.get_visible():
            self.analisar()
            return True
        return False

    def mostrar_campo(self, sim):
        self.escrita.set_visible(sim)
        if sim:
            self.rolagem.get_vadjustment().set_value(0)
            self.campo.grab_focus()
        self.mudou()

    def escrever(self, texto):
        self.campo.get_buffer().set_text(texto)

    def colar(self):
        def chegou(_, texto):
            if texto and texto.strip():
                self.explicar_texto(texto)
            else:
                self.limpar()
                self.caixa("Não há texto copiado", "Copie no terminal com Ctrl+Shift+C e tente de novo.", "aviso")
        Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).request_text(chegou)

    def explicar_texto(self, texto):
        """Vindo da seleção ou da cópia: a caixa de texto fica escondida."""
        self.escrever(texto.strip()[:20000])
        self.analisar()
        self.mostrar_campo(False)

    # ---- peças
    def limpar(self, nivel=None):
        self.vez += 1                                       # respostas atrasadas passam a ser ignoradas
        for f in self.saida.get_children():
            self.saida.remove(f)
        for f in self.sinal.get_children():
            self.sinal.remove(f)
        self.sinal.pack_start(bola(nivel), False, False, 0)
        self.sinal.pack_start(rotulo(NOMES[nivel], "nivel"), True, True, 0)
        self.sinal.show_all()
        self.robo.mudar(nivel)
        self.rolagem.get_vadjustment().set_value(0)
        self.mudou()

    def por(self, w, onde=None):
        (onde or self.saida).pack_start(w, False, False, 0)
        w.show_all()
        self.mudou()
        return w

    def caixa(self, titulo, texto="", classe=None, onde=None, mono=False):
        c = classes(pilha(3), "caixa", *([classe] if classe else []))
        c.pack_start(rotulo(titulo, "nome", *(["mono"] if mono else [])), False, False, 0)
        if texto:
            c.pack_start(rotulo(texto), False, False, 0)
        return self.por(c, onde)

    def comando(self, c, texto):
        linha = Gtk.Box(spacing=8)
        linha.pack_start(rotulo(texto, "mono"), True, True, 0)
        linha.pack_end(botao("Copiar", lambda b: (Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(texto, -1), b.set_label("Copiado")), "forte"), False, False, 0)
        self.por(linha, c)

    def abre(self, titulo, preencher, detalhe="", onde=None, aberto=False, colunas=None):
        """Linha que abre ao clicar. O conteúdo só é criado na primeira vez."""
        grupo, dentro = pilha(0), pilha(8, margin_bottom=6)
        dentro.set_no_show_all(True)
        b = classes(Gtk.Button(), "abre")
        l = Gtk.Box(spacing=8)
        if colunas:
            for texto, larg in colunas:
                r = rotulo(texto, *(["mono", "nome"] if larg == 48 else []))
                if larg:
                    r.set_size_request(larg, -1)
                    r.set_hexpand(False)
                l.pack_start(r, not larg, not larg, 0)
        else:
            l.pack_start(rotulo(titulo, "nome"), True, True, 0)
            if detalhe:
                d = classes(Gtk.Label(label=detalhe, ellipsize=Pango.EllipsizeMode.END, max_width_chars=20), "suave")
                l.pack_start(d, False, False, 0)
        seta = classes(Gtk.Label(label="▸"), "suave")
        l.pack_end(seta, False, False, 0)
        b.add(l)
        b.get_accessible().set_name(titulo)
        feito = []

        def alternar(*_):
            abrir = not dentro.get_visible()
            if abrir and not feito:
                feito.append(1)
                preencher(dentro)
            dentro.set_visible(abrir)
            seta.set_text("▾" if abrir else "▸")
            self.mudou()
        b.connect("clicked", alternar)
        grupo.pack_start(Gtk.Separator(), False, False, 0)
        grupo.pack_start(b, False, False, 0)
        grupo.pack_start(dentro, False, False, 0)
        self.por(grupo, onde)
        if aberto:
            alternar()
        return b

    def boas_vindas(self):
        self.limpar()
        dica = f"Selecione um texto no terminal e aperte {atalho.NOME}." if atalho.ligado() else "Selecione um texto no terminal e clique em mim."
        self.por(rotulo(dica))
        self.por(rotulo("Ou escreva acima um comando ou uma dúvida, como \"o que é filtered\". Eu entendo nmap, whois, dig, subfinder, theHarvester e whatweb.", "suave"))
        self.mostrar_campo(True)

    # ---- resposta
    def analisar(self):
        b = self.campo.get_buffer()
        texto = b.get_text(b.get_start_iter(), b.get_end_iter(), False)
        if not texto.strip():
            return self.boas_vindas()
        self.limpar()
        vez = self.vez
        self.por(rotulo("Analisando…", "suave"))            # a primeira leitura do manual pode levar alguns segundos

        def trabalho():
            try:
                r = explicar(texto)
            except Exception as e:                          # nunca deixar o balão preso em "Analisando"
                r = f"{type(e).__name__}: {e}"
            GLib.idle_add(pronto, r)

        def pronto(r):
            if vez == self.vez:
                if isinstance(r, str):
                    self.limpar()
                    self.caixa("Algo deu errado aqui", f"Este é um defeito do robozinho. Detalhe: {r}", "erro")
                elif not r["blocos"] and not r["versoes"]:
                    self.boas_vindas()
                else:
                    self.mostrar(texto, r)
            return False
        threading.Thread(target=trabalho, daemon=True).start()

    def mostrar(self, texto, r):
        self.limpar(r["nivel"])
        def tipo(*t):
            return [b for b in r["blocos"] if b["tipo"] in t]
        ok = tipo("ok")
        resumo = r["resumo"] or (ok[0]["titulo"] if ok else "") or ("" if r["nivel"] is None else "Conferi este comando")
        if resumo:
            self.por(rotulo(resumo.rstrip("."), "resumo"))
        if r["nivel"] in AVISOS:
            self.por(rotulo(AVISOS[r["nivel"]], "suave"))
        for b in tipo("erro", "aviso", "vazio"):
            self.caixa(b["titulo"], b["texto"], b["tipo"] if b["tipo"] != "vazio" else None)
        if r["corrigido"]:
            self.comando(self.caixa("Comando corrigido", r["corrigido"]["mudancas"], "ok"), r["corrigido"]["comando"])
        for b in r["blocos"]:                               # sugestões de comando: dúvidas e instalação
            if b.get("comando"):
                self.comando(self.caixa(b["titulo"], b["texto"]), b["comando"])
        if r["proximos"]:
            self.passo(r["proximos"][0])
        g = self.por(pilha(0))                              # linhas que abrem, coladas umas nas outras
        outras = r["proximos"][1:]
        if outras:
            self.abre("Outras sugestões", lambda d: [self.passo(p, d) for p in outras], str(len(outras)), g)

        portas = [b for b in tipo("porta") if "/" in b["titulo"]]
        partes = tipo("parte")
        textos = tipo("mensagem") + [b for b in tipo("info") if not b.get("comando")] + [b for b in tipo("porta") if "/" not in b["titulo"]]
        so_textos = not portas and (not partes or r["nivel"] is None)
        if portas:
            self.abre("Entender cada porta", lambda d: (self.lista_portas(r["blocos"], d), [self.caixa(b["titulo"], b["texto"], onde=d) for b in textos]), str(len(portas)), g)
        if partes:
            self.abre("Entender cada parte", lambda d: [self.caixa(b["titulo"], b["texto"], onde=d, mono=True) for b in partes], str(len(partes)), g,
                      aberto=r["nivel"] is None)
        if textos and not portas:
            if so_textos and len(textos) <= 3:
                for b in textos:                            # o título não repete o resumo
                    if b["titulo"] == resumo.rstrip("."):
                        self.por(rotulo(b["texto"]))
                    else:
                        self.caixa(b["titulo"], b["texto"])
                self.saida.reorder_child(g, -1)
            else:
                self.abre("Mais detalhes", lambda d: [self.caixa(b["titulo"], b["texto"], onde=d) for b in textos], str(len(textos)), g)
        for v in r["versoes"]:
            self.abre("Falhas conhecidas", lambda d, v=v: self.convite(v, d), f"{v['nome']} {v['versao']}", g)
        if r["desconhecidas"]:
            n = len(r["desconhecidas"])
            self.abre("Linhas que ainda não conheço", lambda d: self.por(rotulo("\n".join(l[:90] for l in r["desconhecidas"][:8]) + ("\n…" if n > 8 else ""), "mono"), d), str(n), g)
        if r["defesa"]:
            self.abre("Como se defender", lambda d: self.por(rotulo(r["defesa"]["texto"]), d), onde=g)
        self.rodape(texto, r)

    def passo(self, p, onde=None):
        titulo, cmd, nivel = p
        c = classes(pilha(4), "caixa")
        linha = Gtk.Box(spacing=8)
        linha.pack_start(bola(nivel), False, False, 0)
        linha.pack_start(rotulo(titulo, "nome"), True, True, 0)
        c.pack_start(linha, False, False, 0)
        self.comando(c, cmd)
        self.por(c, onde)

    def lista_portas(self, blocos, onde):
        varios = sum(b["tipo"] == "secao" and b["titulo"].startswith("Resultado de") for b in blocos) > 1
        for b in blocos:
            if varios and b["tipo"] == "secao":
                self.por(rotulo(b["titulo"], "nome"), onde)
            elif b["tipo"] == "porta" and "/" in b["titulo"]:
                num = b["titulo"].split()[0]
                num = num[:-4] if num.endswith("/tcp") else num
                self.abre(b["titulo"], lambda d, b=b: self.por(rotulo(b["texto"]), d), onde=onde, colunas=[(num, 48), (b["estado"], 78), (b.get("servico") or "", 0)])

    # ---- IA e "não ajudou"
    def rodape(self, texto, r):
        linha = Gtk.Box(spacing=10)

        def guardar(b):
            try:
                ia.nao_ajudou(texto, r["ferramenta"])
                b.set_label("Anotado neste computador")
            except OSError:
                b.set_label("Não consegui anotar")
            b.set_sensitive(False)
        if r["lacuna"]:
            linha.pack_start(botao("Perguntar à IA", lambda b: (b.set_sensitive(False), self.preparar_ia(texto, r))), False, False, 0)
        linha.pack_start(botao("Isso não ajudou", guardar, "link"), False, False, 0)
        self.por(linha)

    def pedir_chave(self, depois=None):
        c = self.caixa("Cadastrar chave gratuita do Groq", "1. Crie a chave em console.groq.com/keys, com a sua conta.\n2. Cole abaixo.\nEla fica só neste computador. Não divida a sua chave com ninguém.", "ia")
        campo = Gtk.Entry(visibility=False, placeholder_text="gsk_…", input_purpose=Gtk.InputPurpose.PASSWORD, width_chars=8)
        aviso = rotulo("", "suave")

        def salvar(*_):
            try:
                ia.gravar_chave(campo.get_text())
            except ia.FalhaIA as e:
                return aviso.set_text(str(e)) or self.mudou()
            except OSError:
                return aviso.set_text("Não consegui salvar a chave neste computador.") or self.mudou()
            campo.set_text("")
            self.saida.remove(c)
            depois() if depois else self.caixa("Chave salva", "Quando eu não souber algo, vai aparecer o botão \"Perguntar à IA\".", "ok")
        campo.connect("activate", salvar)
        linha = Gtk.Box(spacing=8)
        linha.pack_start(botao("Salvar chave", salvar, "forte"), False, False, 0)
        if ia.ler_chave():
            linha.pack_start(botao("Apagar a salva", lambda b: (ia.apagar_chave(), b.set_label("Apagada"), b.set_sensitive(False))), False, False, 0)
        for w in (campo, linha, aviso):
            self.por(w, c)
        self.rolar_fim()

    def rolar_fim(self):
        def f():
            a = self.rolagem.get_vadjustment()
            a.set_value(a.get_upper())
            return False
        GLib.timeout_add(150, f)

    def preparar_ia(self, texto, r):
        if not ia.ler_chave():
            return self.pedir_chave(lambda: self.preparar_ia(texto, r))
        escondido, mapa = ia.esconder(texto[:ia.MAX_TEXTO])
        ajuda = ""
        if r["ferramenta"]:
            ajuda = "\n".join(filter(None, (manual.procurar(r["ferramenta"], b["titulo"].split()[0]) for b in r["blocos"] if b.get("manual"))))
        c = self.caixa("É isto que vai para a IA", "Troquei IPs, domínios e e-mails por nomes falsos. Confira e apague o que não quiser enviar.", "ia")
        campo = Gtk.TextView(wrap_mode=Gtk.WrapMode.CHAR, left_margin=8, right_margin=8, top_margin=6, bottom_margin=6, accepts_tab=False)
        campo.get_buffer().set_text(escondido)
        rol = classes(Gtk.ScrolledWindow(), "campo")
        rol.set_size_request(-1, 110)
        rol.add(campo)
        self.por(rol, c)
        aviso = rotulo("", "suave")

        def enviar(b):
            buf = campo.get_buffer()
            final = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False).strip()
            if not final:
                return aviso.set_text("Não há texto para enviar.") or self.mudou()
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
                        self.por(rotulo("Feita por IA: pode ter erro. Confira no manual antes de usar.", "suave"), self.caixa("Resposta da IA", resposta, "ia"))
                    else:
                        aviso.set_text(resposta)
                        b.set_sensitive(True)
                        b.set_label("Tentar de novo")
                        self.mudou()
                    self.rolar_fim()
                return False
            threading.Thread(target=trabalho, daemon=True).start()
        linha = Gtk.Box(spacing=8)
        linha.pack_start(botao("Enviar ao Groq", enviar, "forte"), False, False, 0)
        linha.pack_start(botao("Cancelar", lambda *_: (self.saida.remove(c), self.mudou())), False, False, 0)
        self.por(linha, c)
        self.por(aviso, c)
        self.rolar_fim()

    # ---- falhas conhecidas
    def convite(self, v, onde):
        area = self.por(pilha(8), onde)
        self.por(rotulo(f"A consulta envia ao NVD só \"{v['nome']} {v['versao']}\" e depois busca a chance de exploração no EPSS.", "suave"), area)
        self.por(botao("Consultar na internet", lambda b: self.consultar(b, area, v), "forte"), area)

    def consultar(self, b, area, v):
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
                for w in area.get_children()[2:]:
                    area.remove(w)
                if erro:
                    b.set_sensitive(True)
                    b.set_label("Tentar de novo")
                    self.por(rotulo(erro), area)
                else:
                    for w in area.get_children():
                        area.remove(w)
                    self.mostrar_falhas(area, v, res)
            return False
        threading.Thread(target=trabalho, daemon=True).start()

    def mostrar_falhas(self, area, v, lista):
        if not lista:
            self.por(rotulo("Nenhuma falha encontrada nesta base. Isso não significa que é seguro."), area)
        else:
            t = "Possivelmente afetado. A versão sozinha não prova a falha: ela pode depender da configuração ou já ter sido corrigida."
            if v["distro"]:
                t += " Aqui isso é ainda mais provável: o programa veio de uma distribuição, que costuma corrigir falhas sem mudar o número principal da versão."
            self.por(rotulo(t), area)
            reais, outras = [f for f in lista if f["ataques"]], [f for f in lista if not f["ataques"]]
            if reais:
                self.abre("Usadas em ataques reais", lambda d: self.lista_falhas(reais, d), str(len(reais)), area, True)
            else:
                self.por(rotulo("Nenhuma consta como usada em ataques reais."), area)
            if outras:
                self.abre("Outras falhas", lambda d: self.lista_falhas(outras, d), str(len(outras)), area)
        self.por(rotulo(falhas.AVISO_NVD, "suave"), area)

    def lista_falhas(self, lista, onde):
        area = self.por(pilha(0), onde)
        ver = botao("", lambda *_: mais(10))
        mostradas = [0]

        def mais(n):
            for f in lista[mostradas[0]:mostradas[0] + n]:
                nota = f" {f['nota']}" if f["nota"] is not None else ""
                self.abre(f["id"], lambda d, f=f: self.falha(f, d), f"{f['gravidade']}{nota}", area)
                mostradas[0] += 1
            resta = len(lista) - mostradas[0]
            ver.set_label(f"Ver mais ({resta})")
            ver.set_visible(resta > 0)
            self.mudou()
        self.por(ver, onde)
        mais(5)

    def falha(self, f, onde):
        orig = f["original"][:420] + ("…" if len(f["original"]) > 420 else "")
        self.por(rotulo(f["resumo"] or "Ainda sem explicação em português. Texto original: " + orig), onde)
        fatos = [f["condicao"]] if f["condicao"] else []
        fatos.append(f"Exploit público: {'sim' if f['exploit'] else 'não consta'}")
        if f["epss"] is not None:
            p = f["epss"] * 100
            fatos.append("Chance de exploração em 30 dias (EPSS): " + ("menos de 1%" if p < 1 else "mais de 99%" if p > 99 else f"{p:.0f}%"))
        fatos.append("Correção: " + (f["correcao"] or "veja a descrição no NVD"))
        if f["contestada"]:
            fatos.append("Esta falha é contestada: nem todos concordam que é um problema.")
        self.por(rotulo("\n".join(fatos)), onde)
