"""Parte do balão que cadastra a chave e pergunta à IA."""

import threading

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

import ia  # noqa: E402
import manual  # noqa: E402
from estilo import botao, classes, rotulo  # noqa: E402


class PainelIA:
    """Métodos de IA usados pela classe Balao."""

    def pedir_chave(self, depois=None):
        """Formulário da chave do Groq. Chama depois() quando ela é salva."""
        c = self.caixa(
            "Cadastrar chave gratuita do Groq",
            "1. Crie a chave em console.groq.com/keys, com a sua conta.\n2. Cole abaixo.\nEla fica só neste"
            " computador. Não divida a sua chave com ninguém.",
            "ia",
        )
        campo = Gtk.Entry(
            visibility=False, placeholder_text="gsk_…", input_purpose=Gtk.InputPurpose.PASSWORD, width_chars=8
        )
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
            (
                depois()
                if depois
                else self.caixa(
                    "Chave salva", 'Quando eu não souber algo, vai aparecer o botão "Perguntar à IA".', "ok"
                )
            )

        campo.connect("activate", salvar)
        linha = Gtk.Box(spacing=8)
        linha.pack_start(botao("Salvar chave", salvar, "forte"), False, False, 0)
        if ia.ler_chave():
            linha.pack_start(
                botao(
                    "Apagar a salva",
                    lambda b: (ia.apagar_chave(), b.set_label("Apagada"), b.set_sensitive(False)),
                ),
                False,
                False,
                0,
            )
        for w in (campo, linha, aviso):
            self.por(w, c)
        self.rolar_fim()

    def preparar_ia(self, texto, r):
        """Mostra o texto já com os dados trocados e só envia se a pessoa confirmar."""
        if not ia.ler_chave():
            return self.pedir_chave(lambda: self.preparar_ia(texto, r))
        escondido, mapa = ia.esconder(texto[: ia.MAX_TEXTO])
        ajuda = ""
        if r["ferramenta"]:
            ajuda = "\n".join(
                filter(
                    None,
                    (
                        manual.procurar(r["ferramenta"], b["titulo"].split()[0])
                        for b in r["blocos"]
                        if b.get("manual")
                    ),
                )
            )
        c = self.caixa(
            "É isto que vai para a IA",
            "Troquei IPs, domínios e e-mails por nomes falsos. Confira e apague o que não quiser enviar.",
            "ia",
        )
        campo = Gtk.TextView(
            wrap_mode=Gtk.WrapMode.CHAR,
            left_margin=8,
            right_margin=8,
            top_margin=6,
            bottom_margin=6,
            accepts_tab=False,
        )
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
                    res = (
                        True,
                        ia.revelar(ia.perguntar(ia.montar(final, ajuda), ia.ler_chave() or ""), mapa),
                    )
                except ia.FalhaIA as e:
                    res = (False, str(e))
                except Exception as e:
                    res = (False, f"Erro inesperado: {type(e).__name__}")
                GLib.idle_add(pronto, *res)

            def pronto(certo, resposta):
                if vez == self.vez:
                    if certo:
                        self.saida.remove(c)
                        self.por(
                            rotulo("Feita por IA: pode ter erro. Confira no manual antes de usar.", "suave"),
                            self.caixa("Resposta da IA", resposta, "ia"),
                        )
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
