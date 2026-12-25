"""Testes do placar: quais assuntos viram quadros e abas em cada resposta."""

import unittest
from unittest import mock

from base import META, ver

try:
    from balao import Balao
    from comparar import Memoria
except (ImportError, ValueError):  # Python sem GTK, como nos testes automáticos
    Balao = None


def secoes(texto, mudanca=None):
    """Lista de (nome, número) dos quadros mostrados para um texto."""
    r, tipos = ver(texto)[0], {}
    for b in r["blocos"]:
        tipos.setdefault(b["tipo"], []).append(b)
    falso = mock.Mock()  # nada é desenhado: só a decisão interessa
    textos = Balao.textos_soltos(falso, r, tipos, "")
    return [(s.nome, s.numero) for s in Balao.montar_secoes(falso, r, tipos, mudanca, textos)]


@unittest.skipIf(Balao is None, "sem GTK neste Python")
class Placar(unittest.TestCase):
    """O placar só mostra quadros que têm conteúdo."""

    def test_resultado_do_nmap(self):
        self.assertEqual(secoes(META), [("Portas", "4"), ("Falhas", "ver"), ("Trilha", "6/6")])

    def test_atencao_conta_os_alertas(self):
        texto = META.replace("22/tcp", "| ftp-anon: Anonymous FTP login allowed (FTP code 230)\n22/tcp", 1)
        self.assertIn(("Atenção", "1"), secoes(texto))

    def test_comando_mostra_partes(self):
        self.assertEqual(secoes("nmap -sV 192.168.56.101")[0], ("Partes", "3"))

    def test_chaves_tem_quadro_proprio(self):
        texto = "$ theHarvester -d a.com -b hunter,crtsh\n[!] Missing API key for Hunter. \nwww.a.com"
        self.assertIn(("Chaves", "1"), secoes(texto))

    def test_ip_publico_tem_quadro_proprio(self):
        self.assertIn(("IP", "1"), secoes("$ host a.test\na.test has address 1.1.1.1"))
        self.assertNotIn("IP", [nome for nome, _ in secoes(META)])

    def test_duvida_nao_tem_placar(self):
        self.assertEqual(secoes("o que é filtered"), [])

    def test_mudou_aparece_so_na_comparacao(self):
        memoria = Memoria()
        self.assertIsNone(memoria.registrar(META))
        mudanca = memoria.registrar(
            META.replace("20:11", "20:15").replace("21/tcp   open", "21/tcp   closed")
        )
        self.assertEqual(mudanca["total"], 1)
        self.assertIn(("Mudou", "1"), secoes(META, mudanca))


if __name__ == "__main__":
    unittest.main()
