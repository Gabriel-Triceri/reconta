"""Testes do clique no ícone: quando ele explica um texto e quando ele fecha o balão."""

import unittest
from unittest import mock

import base  # noqa: F401  (prepara o caminho do código)

try:
    import reconta
except (ImportError, ValueError):  # Python sem GTK
    reconta = None


@unittest.skipIf(reconta is None, "sem GTK neste Python")
class Clique(unittest.TestCase):
    """Um clique basta para explicar um texto novo, mesmo com o balão aberto."""

    def setUp(self):
        self.icone = mock.Mock(explicado="")
        self.icone.explicar = lambda texto: reconta.Icone.explicar(self.icone, texto)
        self.icone.popup.get_visible.return_value = False

    def clicar(self, texto, aberto):
        """Clica com um texto selecionado. Devolve o que aconteceu com o balão."""
        self.icone.popup.reset_mock()
        self.icone.popup.get_visible.return_value = aberto
        with mock.patch("reconta.Gtk.Clipboard.get") as area:
            area.return_value.request_text = lambda chegou: chegou(None, texto)
            reconta.Icone.clicou(self.icone)
        if self.icone.popup.hide.called:
            return "fechou"
        return "explicou" if self.icone.popup.explicar_texto.called else "boas-vindas"

    def test_texto_novo_com_o_balao_aberto(self):
        self.assertEqual(self.clicar("nmap 10.0.0.1", aberto=False), "explicou")
        self.assertEqual(self.clicar("dig a.test", aberto=True), "explicou")
        self.icone.popup.explicar_texto.assert_called_once_with("dig a.test")

    def test_mesmo_texto_fecha_e_depois_abre(self):
        self.clicar("nmap 10.0.0.1", aberto=False)
        self.assertEqual(self.clicar("nmap 10.0.0.1\n", aberto=True), "fechou")
        self.assertEqual(self.clicar("nmap 10.0.0.1", aberto=False), "explicou")

    def test_sem_selecao(self):
        for vazio in (None, "", "  \n"):
            self.assertEqual(self.clicar(vazio, aberto=False), "boas-vindas")
            self.assertEqual(self.clicar(vazio, aberto=True), "fechou")


if __name__ == "__main__":
    unittest.main()
