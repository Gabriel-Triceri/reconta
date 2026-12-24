"""O balão de resposta do Reconta: pequeno por padrão, cresce só quando a pessoa pede."""

import threading

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango  # noqa: E402

import atalho  # noqa: E402
import comparar  # noqa: E402
import curiosidades  # noqa: E402
import ia  # noqa: E402
import relatorio  # noqa: E402
from comum import FERRAMENTAS  # noqa: E402
from config import ler_cfg  # noqa: E402
from estilo import bola, botao, classes, pilha, rotulo  # noqa: E402
from motor import MAX_LETRAS, explicar  # noqa: E402
from painel_config import PainelConfig  # noqa: E402
from painel_falhas import PainelFalhas  # noqa: E402
from painel_ia import PainelIA  # noqa: E402
from painel_trilha import PainelTrilha  # noqa: E402

NOMES = {None: "Pronto para ajudar", "passivo": "Passivo", "leve": "Contato leve", "ativo": "Ativo"}
AVISOS = {"ativo": "Só em alvo seu ou com autorização por escrito."}
LARG, MARGEM = 348, 15


class Balao(PainelConfig, PainelIA, PainelFalhas, PainelTrilha, Gtk.Window):
    """Janela de resposta, presa ao ícone flutuante."""

    def __init__(self, icone):
        super().__init__(title="Reconta", decorated=False, skip_taskbar_hint=True, resizable=False)
        self.icone, self.vez = icone, 0
        self.memoria, self.extras = comparar.Memoria(), []
        self.set_type_hint(Gdk.WindowTypeHint.DIALOG)
        self.set_keep_above(True)
        self.set_app_paintable(True)
        visual = self.get_screen().get_rgba_visual()
        if visual:
            self.set_visual(visual)
        classes(self, "pop")
        self.connect("delete-event", lambda *_: self.hide() or True)
        self.connect("key-press-event", self.tecla)
        self.connect("size-allocate", lambda *_: self.icone.encostar_balao())

        fora = classes(pilha(10), "balao")
        self.add(fora)
        self.topo = Gtk.Box(spacing=8, margin_start=MARGEM, margin_end=MARGEM - 4, margin_top=10)
        fora.pack_start(self.topo, False, False, 0)
        self.sinal = Gtk.Box(spacing=8)
        self.topo.pack_start(self.sinal, True, True, 0)
        self.topo.pack_end(botao("Fechar", lambda *_: self.hide(), "link"), False, False, 0)
        engrenagem = botao("⚙", lambda *_: self.configuracoes(), "link", "icone")
        engrenagem.set_tooltip_text("Configurações")
        engrenagem.get_accessible().set_name("Configurações")
        self.topo.pack_end(engrenagem, False, False, 0)
        self.topo.pack_end(
            botao("Escrever", lambda *_: self.mostrar_campo(not self.escrita.get_visible()), "link"),
            False,
            False,
            0,
        )

        self.rolagem = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, margin_bottom=12)
        self.corpo = pilha(10, margin_start=MARGEM, margin_end=MARGEM)
        self.rolagem.add(self.corpo)
        fora.pack_start(self.rolagem, True, True, 0)

        self.escrita = pilha(8)
        self.campo = Gtk.TextView(
            wrap_mode=Gtk.WrapMode.CHAR,
            left_margin=8,
            right_margin=8,
            top_margin=6,
            bottom_margin=6,
            accepts_tab=False,
        )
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

    def mudou(self):
        """Recalcula a altura: a do conteúdo, até o espaço livre na tela."""

        def f():
            _, alt = self.corpo.get_preferred_height_for_width(LARG - 2)
            alvo = max(40, min(alt, self.icone.altura_livre() - 74))
            if self.rolagem.get_size_request() != (LARG - 2, alvo):
                self.rolagem.set_size_request(LARG - 2, alvo)
            return False

        GLib.idle_add(f)

    def tecla(self, _, e):
        """Esc fecha. Ctrl+Enter explica."""
        if e.keyval == Gdk.KEY_Escape:
            self.hide()
            return True
        if (
            e.keyval in (Gdk.KEY_Return, Gdk.KEY_KP_Enter)
            and e.state & Gdk.ModifierType.CONTROL_MASK
            and self.escrita.get_visible()
        ):
            self.analisar()
            return True
        return False

    def mostrar_campo(self, sim):
        """Mostra ou esconde a caixa de texto."""
        self.escrita.set_visible(sim)
        if sim:
            self.rolagem.get_vadjustment().set_value(0)
            self.campo.grab_focus()
        self.mudou()

    def escrever(self, texto):
        """Põe um texto na caixa, sem analisar."""
        self.campo.get_buffer().set_text(texto)

    def colar(self):
        """Explica o que a pessoa copiou."""

        def chegou(_, texto):
            if texto and texto.strip():
                self.explicar_texto(texto)
            else:
                self.limpar()
                self.caixa(
                    "Não há texto copiado", "Copie no terminal com Ctrl+Shift+C e tente de novo.", "aviso"
                )

        Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).request_text(chegou)

    def explicar_texto(self, texto):
        """Vindo da seleção ou da cópia: a caixa de texto fica escondida."""
        self.escrever(texto.strip()[: MAX_LETRAS + 1])  # um a mais, para o motor saber que cortou
        self.analisar()
        self.mostrar_campo(False)

    def limpar(self, nivel=None):
        """Apaga a resposta atual e mostra o nível de contato no topo."""
        self.vez += 1  # respostas atrasadas passam a ser ignoradas
        for f in self.saida.get_children():
            self.saida.remove(f)
        for f in self.sinal.get_children():
            self.sinal.remove(f)
        self.sinal.pack_start(bola(nivel), False, False, 0)
        self.sinal.pack_start(rotulo(NOMES[nivel], "nivel"), True, True, 0)
        self.sinal.show_all()
        self.icone.mudar(nivel)
        self.rolagem.get_vadjustment().set_value(0)
        self.mudou()

    def por(self, w, onde=None):
        """Acrescenta uma peça à resposta e ajusta a altura."""
        (onde or self.saida).pack_start(w, False, False, 0)
        w.show_all()
        self.mudou()
        return w

    def caixa(self, titulo, texto="", classe=None, onde=None, mono=False):
        """Caixa colorida com título e texto. Devolve a caixa, para receber mais peças."""
        c = classes(pilha(3), "caixa", *([classe] if classe else []))
        c.pack_start(rotulo(titulo, "nome", *(["mono"] if mono else [])), False, False, 0)
        if texto:
            c.pack_start(rotulo(texto), False, False, 0)
        return self.por(c, onde)

    @staticmethod
    def copiar(b, texto):
        """Copia o texto e confirma no próprio botão."""
        Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(texto, -1)
        b.set_label("Copiado")

    def comando(self, c, texto):
        """Acrescenta um comando com o botão Copiar."""
        linha = Gtk.Box(spacing=8)
        linha.pack_start(rotulo(texto, "mono"), True, True, 0)
        linha.pack_end(botao("Copiar", lambda b: self.copiar(b, texto), "forte"), False, False, 0)
        self.por(linha, c)

    def abre(self, titulo, preencher, detalhe="", onde=None, aberto=False, colunas=None):
        """Linha que abre ao clicar. O conteúdo só é criado na primeira vez."""
        grupo, dentro = pilha(0), pilha(8, margin_bottom=6)
        dentro.set_no_show_all(True)
        b = classes(Gtk.Button(), "abre")
        conteudo = Gtk.Box(spacing=8)
        if colunas:
            for texto, larg in colunas:
                r = rotulo(texto, *(["mono", "nome"] if larg == 48 else []))
                if larg:
                    r.set_size_request(larg, -1)
                    r.set_hexpand(False)
                conteudo.pack_start(r, not larg, not larg, 0)
        else:
            conteudo.pack_start(rotulo(titulo, "nome"), True, True, 0)
            if detalhe:
                d = classes(
                    Gtk.Label(label=detalhe, ellipsize=Pango.EllipsizeMode.END, max_width_chars=20), "suave"
                )
                conteudo.pack_start(d, False, False, 0)
        seta = classes(Gtk.Label(label="▸"), "suave")
        conteudo.pack_end(seta, False, False, 0)
        b.add(conteudo)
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
        """Tela inicial, com a caixa de texto aberta."""
        self.limpar()
        dica = (
            f"Selecione um texto no terminal e aperte {atalho.NOME}."
            if atalho.ligado()
            else "Selecione um texto no terminal e clique em mim."
        )
        self.por(rotulo(dica))
        self.por(
            rotulo(
                'Ou escreva acima um comando ou uma dúvida, como "o que é filtered". Eu entendo nmap, dig,'
                f" whois, whatweb e mais {len(FERRAMENTAS) - 4} ferramentas de reconhecimento.",
                "suave",
            )
        )
        self.por(botao("Ver a trilha do reconhecimento", lambda *_: self.trilha_inteira()))
        self.mostrar_campo(True)

    def analisar(self):
        """Analisa o texto da caixa em segundo plano, para a tela não travar."""
        b = self.campo.get_buffer()
        texto = b.get_text(b.get_start_iter(), b.get_end_iter(), False)
        if not texto.strip():
            return self.boas_vindas()
        self.limpar()
        vez = self.vez
        self.por(rotulo("Analisando…", "suave"))  # a primeira leitura do manual pode levar alguns segundos

        def trabalho():
            try:
                r = explicar(texto)
            except Exception as e:  # nunca deixar o balão preso em "Analisando"
                r = f"{type(e).__name__}: {e}"
            GLib.idle_add(pronto, r)

        def pronto(r):
            if vez == self.vez:
                if isinstance(r, str):
                    self.limpar()
                    self.caixa("Algo deu errado aqui", f"Este é um defeito do Reconta. Detalhe: {r}", "erro")
                elif not r["blocos"] and not r["versoes"]:
                    self.boas_vindas()
                else:
                    self.mostrar(texto, r)
            return False

        threading.Thread(target=trabalho, daemon=True).start()

    def mostrar(self, texto, r):
        """Monta a resposta: o principal primeiro, e o resto em linhas que abrem."""
        self.limpar(r["nivel"])

        def tipo(*t):
            return [b for b in r["blocos"] if b["tipo"] in t]

        ok = tipo("ok")
        resumo = (
            r["resumo"]
            or (ok[0]["titulo"] if ok else "")
            or ("" if r["nivel"] is None else "Conferi este comando")
        )
        if resumo:
            self.por(rotulo(resumo.rstrip("."), "resumo"))
        if r["nivel"] in AVISOS:
            self.por(rotulo(AVISOS[r["nivel"]], "suave"))
        self.extras = []  # frases que não estão em r, mas entram no resumo para copiar
        mudanca = self.memoria.registrar(texto, r["alvo"]) if r["portas"] else None
        if mudanca:
            self.extras += [f"Mudança: {frase}" for frase in mudanca["texto"].split("\n")]
            self.caixa(mudanca["titulo"], mudanca["texto"], "ok")
        for b in tipo("erro", "aviso", "vazio"):
            self.caixa(b["titulo"], b["texto"], b["tipo"] if b["tipo"] != "vazio" else None)
        if r["corrigido"]:
            self.comando(
                self.caixa("Comando corrigido", r["corrigido"]["mudancas"], "ok"), r["corrigido"]["comando"]
            )
        if r["leve"]:
            self.comando(self.caixa("Versão mais leve", r["leve"]["mudancas"], "ok"), r["leve"]["comando"])
        for b in r["blocos"]:  # sugestões de comando: dúvidas e instalação
            if b.get("comando"):
                self.comando(self.caixa(b["titulo"], b["texto"]), b["comando"])
        if r["proximos"]:
            self.passo(r["proximos"][0])
        g = self.por(pilha(0))  # linhas que abrem, coladas umas nas outras
        alertas = tipo("alerta")
        if alertas:
            self.abre(
                "Merece atenção", lambda d: self.lista_alertas(alertas, d), str(len(alertas)), g, aberto=True
            )
        outras = r["proximos"][1:]
        if outras:
            self.abre("Outras sugestões", lambda d: [self.passo(p, d) for p in outras], str(len(outras)), g)

        if r["trilha"]:
            self.linha_trilha(r["trilha"], g)

        portas = [b for b in tipo("porta") if "/" in b["titulo"]]
        partes = tipo("parte")
        textos = (
            tipo("mensagem")
            + [b for b in tipo("info") if not b.get("comando")]
            + [b for b in tipo("porta") if "/" not in b["titulo"]]
        )
        so_textos = not portas and (not partes or r["nivel"] is None)
        if portas:
            self.abre(
                "Entender cada porta",
                lambda d: (
                    self.lista_portas(r["blocos"], d),
                    [self.caixa(b["titulo"], b["texto"], onde=d) for b in textos],
                ),
                str(len(portas)),
                g,
            )
        if partes:
            self.abre(
                "Entender cada parte",
                lambda d: [self.caixa(b["titulo"], b["texto"], onde=d, mono=True) for b in partes],
                str(len(partes)),
                g,
                aberto=r["nivel"] is None,
            )
        if textos and not portas:
            if so_textos and len(textos) <= 3:
                for b in textos:  # o título não repete o resumo
                    if b["titulo"] == resumo.rstrip("."):
                        self.por(rotulo(b["texto"]))
                    else:
                        self.caixa(b["titulo"], b["texto"])
                self.saida.reorder_child(g, -1)
            else:
                self.abre(
                    "Mais detalhes",
                    lambda d: [self.caixa(b["titulo"], b["texto"], onde=d) for b in textos],
                    str(len(textos)),
                    g,
                )
        scripts = tipo("script")
        if scripts:
            self.abre(
                "O que os scripts acharam",
                lambda d: [self.caixa(b["titulo"], b["texto"], onde=d) for b in scripts],
                str(len(scripts)),
                g,
            )
        for v in r["versoes"]:
            self.abre("Falhas conhecidas", lambda d, v=v: self.convite(v, d), f"{v['nome']} {v['versao']}", g)
        if r["desconhecidas"]:
            n = len(r["desconhecidas"])
            self.abre(
                "Linhas que ainda não conheço",
                lambda d: self.por(
                    rotulo(
                        "\n".join(conteudo[:90] for conteudo in r["desconhecidas"][:8])
                        + ("\n…" if n > 8 else ""),
                        "mono",
                    ),
                    d,
                ),
                str(n),
                g,
            )
        if r["defesa"]:
            self.abre("Como se defender", lambda d: self.por(rotulo(r["defesa"]["texto"]), d), onde=g)
        if ler_cfg().get("curiosidades", True) and (r["versoes"] or r["dominio"]):
            self.mostrar_curiosidades(r["versoes"], r["dominio"])
        self.rodape(texto, r)

    def mostrar_curiosidades(self, versoes, dominio):
        """Pesquisa em segundo plano e mostra cada curiosidade assim que ela chega."""
        vez, area = self.vez, self.por(pilha(8))

        def chegou(texto, fonte):
            if vez == self.vez:
                self.extras.append(texto)
                self.por(rotulo(f"Fonte: {fonte}.", "suave"), self.caixa("Curiosidade", texto, "ia", area))
            return False

        def trabalho():
            for curiosidade in curiosidades.pesquisar(versoes, dominio):
                GLib.idle_add(chegou, *curiosidade)

        threading.Thread(target=trabalho, daemon=True).start()

    def passo(self, p, onde=None):
        """Mostra uma sugestão (título, comando, nível)."""
        titulo, cmd, nivel = p
        c = classes(pilha(4), "caixa")
        linha = Gtk.Box(spacing=8)
        linha.pack_start(bola(nivel), False, False, 0)
        linha.pack_start(rotulo(titulo, "nome"), True, True, 0)
        c.pack_start(linha, False, False, 0)
        self.comando(c, cmd)
        self.por(c, onde)

    def lista_alertas(self, alertas, onde):
        """Uma linha que abre para cada resultado de script que merece atenção."""
        lista = classes(self.por(pilha(0), onde), "caixa", "aviso")
        for b in alertas:
            self.abre(b["titulo"], lambda d, b=b: self.por(rotulo(b["texto"]), d), onde=lista)

    def lista_portas(self, blocos, onde):
        """Uma linha que abre para cada porta, separadas por máquina."""
        varios = sum(b["tipo"] == "secao" and b["titulo"].startswith("Resultado de") for b in blocos) > 1
        for b in blocos:
            if varios and b["tipo"] == "secao":
                self.por(rotulo(b["titulo"], "nome"), onde)
            elif b["tipo"] == "porta" and "/" in b["titulo"]:
                num = b["titulo"].split()[0]
                num = num[:-4] if num.endswith("/tcp") else num
                self.abre(
                    b["titulo"],
                    lambda d, b=b: self.por(rotulo(b["texto"]), d),
                    onde=onde,
                    colunas=[(num, 48), (b["estado"], 78), (b.get("servico") or "", 0)],
                )

    def rodape(self, texto, r):
        """Botões de IA e de "Isso não ajudou"."""
        linha = Gtk.Box(spacing=10)

        def guardar(b):
            try:
                ia.nao_ajudou(texto, r["ferramenta"])
                b.set_label("Anotado neste computador")
            except OSError:
                b.set_label("Não consegui anotar")
            b.set_sensitive(False)

        if r["lacuna"]:
            linha.pack_start(
                botao("Perguntar à IA", lambda b: (b.set_sensitive(False), self.preparar_ia(texto, r))),
                False,
                False,
                0,
            )
        if r["resultado"] and r["nivel"]:
            linha.pack_start(
                botao("Copiar resumo", lambda b: self.copiar(b, relatorio.montar(texto, r, self.extras))),
                False,
                False,
                0,
            )
        linha.pack_start(botao("Isso não ajudou", guardar, "link"), False, False, 0)
        self.por(linha)

    def rolar_fim(self):
        """Desce até o fim da resposta."""

        def f():
            a = self.rolagem.get_vadjustment()
            a.set_value(a.get_upper())
            return False

        GLib.timeout_add(150, f)
