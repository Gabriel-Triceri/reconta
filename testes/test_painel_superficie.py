"""Telas da ficha de domínio (0.30), com a interface de verdade e a internet simulada."""

import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import base  # noqa: F401  (prepara o caminho do código)
import config
import curiosidades
import dominio
import ip_publico
import superficie
from motor import explicar
from test_superficie import NOME, Internet

try:
    from gi.repository import Gdk, Gtk

    from balao import Balao

    TEM_TELA = Gdk.Display.get_default() is not None
except (ImportError, ValueError):  # Python sem GTK
    TEM_TELA = False


def pecas(onde, tipo):
    """Todas as peças visíveis de um tipo, em qualquer profundidade."""
    if not onde.get_visible():
        return []
    achadas = [onde] if isinstance(onde, tipo) else []
    if isinstance(onde, Gtk.Container):
        for filha in onde.get_children():
            achadas += pecas(filha, tipo)
    return achadas


@unittest.skipUnless(TEM_TELA, "sem interface gráfica")
class TelasDaFicha(unittest.TestCase):
    """Do resultado do subfinder até o comando do primeiro scan."""

    def setUp(self):
        pasta = tempfile.TemporaryDirectory()
        self.addCleanup(pasta.cleanup)
        arquivo = Path(pasta.name) / "config.json"
        arquivo.write_text('{"curiosidades": false}')
        self.internet = Internet()
        trocas = [mock.patch.object(config, "CFG", arquivo)]
        for modulo in (dominio, curiosidades, ip_publico, superficie):
            trocas.append(mock.patch.dict(modulo._memoria, clear=True))
            trocas.append(mock.patch.object(modulo, "baixar", lambda *a, **k: self.internet(*a, **k)))
        for troca in (*trocas, mock.patch.dict(superficie._vistos, clear=True)):
            troca.start()
            self.addCleanup(troca.stop)
        self.balao = Balao(mock.Mock(**{"altura_livre.return_value": 800}))
        self.addCleanup(self.balao.destroy)

    def textos(self):
        """Tudo o que está escrito na tela."""
        return "\n".join(r.get_text() for r in pecas(self.balao.get_child(), Gtk.Label))

    def clicar(self, nome):
        """Clica no botão com esse texto."""
        next(b for b in pecas(self.balao.get_child(), Gtk.Button) if b.get_label() == nome).clicked()

    def investigar(self):
        """Clica em Investigar e espera todas as respostas."""
        self.clicar("Investigar")
        fim = time.monotonic() + 10
        while not superficie.completo(self.balao.resposta) and time.monotonic() < fim:
            Gtk.main_iteration_do(False)
        self.assertTrue(superficie.completo(self.balao.resposta))

    def explicar(self, *nomes):
        """Mostra o resultado do subfinder com esses nomes."""
        texto = "\n".join([f"$ subfinder -d {NOME}", *(f"{n}.{NOME}" for n in nomes)])
        self.balao.mostrar(texto, explicar(texto))

    def test_do_subfinder_ao_scan(self):
        self.explicar("dev", "vpn")
        self.assertIn(f"2 nomes para a ficha de {NOME}", self.textos())
        self.assertFalse(self.internet.pedidos, "nada sai antes do clique")
        self.investigar()
        self.assertIn("3 de 4 conferidos", self.textos())
        self.clicar("Nomes")
        self.assertIn("8 nomes, sem repetir", self.textos())
        self.assertIn(f"portal.{NOME}", self.textos())
        self.clicar("Sem endereço 2")
        self.assertIn(f"vpn.{NOME}", self.textos())
        self.assertNotIn(f"portal.{NOME}", self.textos())
        self.clicar("Serviços")
        self.assertIn("Um apelido sem destino", self.textos())
        self.clicar("Resumo")
        self.clicar("Ver antes de escanear")
        self.assertIn("nmap -sV 200.10.20", self.textos())
        self.assertIn("A autorização do cliente não basta", self.textos())
        pedidos = len(self.internet.pedidos)
        self.clicar("Voltar para a ficha")
        self.assertIn("3 de 4 conferidos", self.textos())
        self.assertEqual(len(self.internet.pedidos), pedidos, "voltar não consulta de novo")

    def test_sem_ferramenta_sugere_o_subfinder(self):
        self.balao.mostrar(NOME, explicar(NOME))
        self.investigar()
        self.clicar("Nomes")
        self.assertIn(f"subfinder -d {NOME}", self.textos())

    def test_sem_dono_conhecido_nao_mostra_comando(self):
        self.internet = Internet(fora=["ripe.net"])
        self.balao.mostrar(NOME, explicar(NOME))
        self.investigar()
        self.clicar("Ver antes de escanear")
        self.assertIn("Nenhum IP pronto para o scan", self.textos())
        self.assertNotIn("nmap", self.textos())

    def test_tentar_de_novo(self):
        self.internet = Internet(fora=["dns.google"])
        self.balao.mostrar(NOME, explicar(NOME))
        self.investigar()
        self.assertIn("Não consegui buscar", self.textos())
        self.internet = Internet()
        self.clicar("Tentar de novo")
        fim = time.monotonic() + 10
        while not superficie.completo(self.balao.resposta) and time.monotonic() < fim:
            Gtk.main_iteration_do(False)
        self.assertEqual(superficie.falhas(self.balao.resposta), [])

    def test_no_laboratorio_nao_junta(self):
        self.balao.laboratorio = mock.Mock()
        with mock.patch.object(Balao, "voltar_ao_laboratorio"):
            self.explicar("dev")
        self.balao.laboratorio = None
        self.assertEqual(superficie.anotados(NOME), 0)


if __name__ == "__main__":
    unittest.main()
