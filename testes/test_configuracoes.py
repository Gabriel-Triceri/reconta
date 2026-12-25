"""Configurações (0.21): a lista curta e as telas de cada assunto, com a interface de verdade."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import base  # noqa: F401  (prepara o caminho do código)
import config
import ia

try:
    from gi.repository import Gdk, Gtk

    from balao import Balao

    TEM_TELA = Gdk.Display.get_default() is not None
except (ImportError, ValueError):  # Python sem GTK
    TEM_TELA = False


def pecas(onde, tipo):
    """Todas as peças de um tipo, em qualquer profundidade."""
    achadas = [onde] if isinstance(onde, tipo) else []
    if isinstance(onde, Gtk.Container):
        for filha in onde.get_children():
            achadas += pecas(filha, tipo)
    return achadas


@unittest.skipUnless(TEM_TELA, "sem interface gráfica")
class Configuracoes(unittest.TestCase):
    """Usa preferências e chaves em uma pasta temporária."""

    def setUp(self):
        pasta = tempfile.TemporaryDirectory()
        self.addCleanup(pasta.cleanup)
        for alvo, trocas in (
            (config, {"CFG": Path(pasta.name) / "config.json"}),
            (ia, {"PASTA_CFG": Path(pasta.name)}),
        ):
            troca = mock.patch.multiple(alvo, **trocas)
            troca.start()
            self.addCleanup(troca.stop)
        self.balao = Balao(mock.Mock(**{"altura_livre.return_value": 800}))
        self.addCleanup(self.balao.destroy)
        self.balao.configuracoes()

    def botoes(self):
        """{nome: botão} da tela atual."""
        return {b.get_accessible().get_name(): b for b in pecas(self.balao.saida, Gtk.Button)}

    def clicar(self, comeco):
        """Clica no botão que começa com este texto."""
        next(b for nome, b in self.botoes().items() if nome.startswith(comeco)).clicked()

    def textos(self):
        """Tudo o que está escrito na tela."""
        return " ".join(t.get_text() for t in pecas(self.balao.saida, Gtk.Label))

    def test_cada_linha_abre_e_volta(self):
        linhas = list(self.botoes())
        self.assertEqual(len(linhas), 5)
        self.assertEqual(linhas[0], "Inteligência artificial: Groq")
        for nome in linhas:
            assunto = nome.split(":")[0]
            self.clicar(assunto)
            self.assertIn(assunto, self.textos())
            self.clicar("◂")
            self.assertEqual(list(self.botoes()), linhas)

    def test_mudar_aparece_na_lista(self):
        self.clicar("Internet")
        pecas(self.balao.saida, Gtk.Switch)[0].set_active(False)
        self.assertFalse(config.ler_cfg()["curiosidades"])
        self.clicar("◂")
        self.assertIn("Internet: 1 de 2 ligados", self.botoes())

    def test_chave_salva_esconde_o_campo(self):
        self.clicar("Inteligência")
        campo = pecas(self.balao.saida, Gtk.Entry)[0]
        campo.set_text("gsk_" + "a1B2" * 10)
        self.clicar("Salvar chave")
        self.assertEqual(pecas(self.balao.saida, Gtk.Entry), [])
        self.assertIn("terminada em a1B2", self.textos())
        self.clicar("Trocar chave")
        self.assertEqual(len(pecas(self.balao.saida, Gtk.Entry)), 1)
        self.clicar("Cancelar")
        self.clicar("Apagar")
        self.assertIsNone(ia.ler_chave())

    def test_trocar_de_ia(self):
        self.clicar("Inteligência")
        self.clicar("Ollama")
        self.assertEqual(pecas(self.balao.saida, Gtk.Entry), [])
        self.clicar("◂")
        self.assertIn("Inteligência artificial: Ollama", self.botoes())


if __name__ == "__main__":
    unittest.main()
