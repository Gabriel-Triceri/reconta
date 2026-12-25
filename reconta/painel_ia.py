"""Parte do balão que pergunta à IA."""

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

    def preparar_ia(self, texto, r):
        """Mostra o texto já com os dados trocados e só envia se a pessoa confirmar."""
        if not ia.pronta():
            return self.escolher_ia(lambda: self.preparar_ia(texto, r))
        dados = ia.PROVEDORES[ia.escolhido()]
        local = "chave" not in dados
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
            "É isto que a IA vai ler",
            "Troquei IPs, domínios e e-mails por nomes falsos. Nomes curtos, como DC01, podem ficar."
            " Confira e apague o que não quiser enviar.",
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
                        ia.revelar(ia.perguntar(ia.montar(final, ajuda)), mapa),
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
                        self._resposta(resposta, ajuda, dados["nome"])
                    else:
                        aviso.set_text(resposta)
                        b.set_sensitive(True)
                        b.set_label("Tentar de novo")
                        self.mudou()
                    self.rolar_fim()
                return False

            threading.Thread(target=trabalho, daemon=True).start()

        linha = Gtk.Box(spacing=8)
        linha.pack_start(
            botao("Perguntar" if local else f"Enviar ao {dados['nome']}", enviar, "forte"), False, False, 0
        )
        linha.pack_start(botao("Cancelar", lambda *_: (self.saida.remove(c), self.mudou())), False, False, 0)
        self.por(linha, c)
        self.por(aviso, c)
        self.rolar_fim()

    def _resposta(self, resposta, ajuda, nome):
        """Mostra a resposta e diz se o trecho do manual que a IA citou existe mesmo."""
        texto, citacao, existe = ia.conferir_citacao(resposta, ajuda)
        c = self.caixa("Resposta da IA", texto, "ia")
        if existe:
            self.por(rotulo(f"Conferi: este trecho está no manual do seu Kali: {citacao}"), c)
        elif citacao:
            self.por(rotulo("Atenção: a IA citou um trecho que não achei no manual. Desconfie."), c)
        self.por(rotulo(f"Feita por IA ({nome}): pode ter erro. Confira antes de usar.", "suave"), c)
