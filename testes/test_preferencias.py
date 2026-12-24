"""Testes da chave da IA e do início automático, em uma pasta temporária."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import base  # noqa: F401  (prepara o caminho do código)
import inicio


class Inicio(unittest.TestCase):
    """Abrir junto com o sistema."""

    def test_liga_e_desliga(self):
        with tempfile.TemporaryDirectory() as pasta:
            with mock.patch("inicio.ARQUIVO", Path(pasta) / "autostart" / "reconta.desktop"):
                self.assertFalse(inicio.ligado())
                inicio.mudar(True)
                self.assertTrue(inicio.ligado())
                self.assertIn(f'Exec=/usr/bin/python3 "{inicio.PROGRAMA}"', inicio.ARQUIVO.read_text())
                inicio.mudar(False)
                inicio.mudar(False)  # desligar de novo não é erro
                self.assertFalse(inicio.ligado())
