"""Copiar chamado e a planilha de portas: o que vai no texto e nada do alvo vira fórmula."""

import csv
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

# isort: split
import certeza
import chamado
import config
import investigacao
import planilha
from test_certeza import TEM_TELA, ComInvestigacao
from test_progresso import A, maquina, scan
from test_relatorio_arquivo import com

if TEM_TELA:
    from test_certeza import Balao, Gdk, Gtk


def achado(**troca):
    """Um achado com todos os campos preenchidos."""
    dados = dict(
        nivel=investigacao.ALTA,
        titulo="Apache 2.4.49 com falhas conhecidas",
        descricao="1 falha possível no NVD.",
        risco="Há falhas graves.",
        recomendacao="Atualize o Apache.",
        certeza=certeza.Certeza(certeza.PROVAVEL, confirmar="Confira a versão:", comando="httpd -v"),
        maquina=A,
        item=None,
        prova=["80/tcp open http Apache httpd 2.4.49"],
        porta="80/tcp",
    )
    return investigacao.Achado(**{**dados, **troca})


def ler(conteudo):
    """As linhas do CSV, sem o cabeçalho."""
    return list(csv.reader(io.StringIO(conteudo.decode("utf-8-sig"), newline=""), delimiter=";"))[1:]


class Chamado(unittest.TestCase):
    """O texto copiado."""

    def test_completo(self):
        self.assertEqual(
            chamado.montar(achado()).split("\n"),
            [
                "Apache 2.4.49 com falhas conhecidas",
                f"Onde: {A}, porta 80",
                "Gravidade: Alta",
                "Certeza: Provável",
                "O que é: 1 falha possível no NVD.",
                "Risco: Há falhas graves.",
                "O que fazer: Atualize o Apache.",
                "Como confirmar: Confira a versão:",
                "Comando: httpd -v",
                "Prova:",
                "  80/tcp open http Apache httpd 2.4.49",
                "",
                "Achado de reconhecimento. Nenhuma falha foi explorada.",
            ],
        )

    def test_sem_campos_vazios(self):
        vazio = achado(descricao="", risco="", recomendacao="", prova=[], porta="")
        vazio.certeza = certeza.Certeza(certeza.CONFIRMADO)
        texto = chamado.montar(vazio)
        for nome in ("O que é", "Risco", "O que fazer", "Como confirmar", "Comando", "Prova"):
            self.assertNotIn(nome, texto)

    def test_linhas_curtas_e_prova_limitada(self):
        texto = chamado.montar(achado(descricao="palavra " * 60, prova=[f"linha {i}" for i in range(30)]))
        self.assertTrue(all(len(x) <= chamado.LARGURA for x in texto.split("\n")))
        self.assertIn("linha 9", texto)
        self.assertNotIn("linha 10", texto)

    def test_texto_hostil(self):
        texto = chamado.montar(achado(titulo="a\nGravidade: Baixa\x1b[31m\u202e", prova=["x\u2028Onde: y"]))
        self.assertEqual(texto.split("\n")[0], "a Gravidade: Baixa")
        self.assertIn("\n  Onde: y", texto)
        self.assertNotIn("\x1b", texto)
        self.assertNotIn("\u202e", texto)


class Planilha(unittest.TestCase):
    """Uma linha por porta, sem fórmula."""

    def investigacao(self, linhas, comando=f"nmap -sV {A}"):
        return com(scan(comando, maquina(A, linhas=linhas)))

    def test_colunas(self):
        inv = self.investigacao("80/tcp open http Apache httpd 2.4.49\n53/udp closed domain")
        self.assertTrue(planilha.montar(inv).startswith(b"\xef\xbb\xbf"))
        self.assertEqual(
            ler(planilha.montar(inv)),
            [
                [A, "53", "udp", "fechada", "domain", ""],
                [A, "80", "tcp", "aberta", "http", "Apache httpd 2.4.49"],
            ],
        )

    def test_formula_hostil(self):
        for inicio in ("=", "+", "-", "@", "＝", "\t", "\r", "  =", "\x1b[31m="):
            with self.subTest(repr(inicio)):
                self.assertTrue(planilha._celula(f"{inicio}cmd|' /C calc'!A0").startswith("'"))
        self.assertEqual(planilha._celula("a\r\nb\x00c\u2028d"), "a  b c d")
        inv = self.investigacao('80/tcp open http =HYPERLINK("http://x";"y")')
        (linha,) = ler(planilha.montar(inv))
        self.assertEqual(linha[5], '\'=HYPERLINK("http://x";"y")')

    def test_grava_so_para_o_dono_e_nao_marca_como_salva(self):
        inv = self.investigacao("80/tcp open http")
        with tempfile.TemporaryDirectory() as pasta:
            caminho = Path(planilha.salvar(inv, f"{pasta}/portas"))
            self.assertEqual((caminho.name, caminho.stat().st_mode & 0o777), ("portas.csv", 0o600))
            self.assertEqual(list(caminho.parent.iterdir()), [caminho])
        self.assertEqual((inv.salvo, inv.versao), (False, 1))


@unittest.skipUnless(TEM_TELA, "precisa de tela e do GTK")
class Tela(ComInvestigacao):
    """O botão no achado e a opção na tela de salvar."""

    def setUp(self):
        super().setUp()
        troca = mock.patch.object(config, "CFG", Path(__file__).parent / "nao-existe.json")
        troca.start()
        self.addCleanup(troca.stop)
        self.b = Balao(mock.Mock(**{"altura_livre.return_value": 800}))
        self.addCleanup(self.b.destroy)
        self.b.investigacao = self.inv

    def pecas(self, tipo, w=None):
        w = w or self.b
        filhos = w.get_children() if isinstance(w, Gtk.Container) else []
        return [w] * isinstance(w, tipo) + [x for f in filhos for x in self.pecas(tipo, f)]

    def textos(self):
        return "\n".join(x.get_text() for x in self.pecas(Gtk.Label))

    def botao(self):
        return next((x for x in self.pecas(Gtk.Button) if x.get_label() == "Copiar chamado"), None)

    def ver(self, trecho):
        a = self.achar(trecho)
        self.b._ver_achado(a.maquina, a.titulo)
        return a

    def test_copiar_chamado(self):
        a = self.ver("Apache")
        b = self.botao()
        b.clicked()
        self.assertEqual(b.get_label(), "Copiado")
        copiado = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).wait_for_text()
        self.assertEqual(copiado, chamado.montar(a))

    def test_sem_botao_no_descartado_e_no_nao_consultado(self):
        self.ver("vsftpd")
        self.assertIsNone(self.botao())
        self.inv.decidir(self.achar("Apache"), certeza.DESCARTOU)
        self.ver("Apache")
        self.assertIsNone(self.botao())

    def test_planilha_salva(self):
        self.b.escolher_formato()
        self.assertIn("Planilha (CSV)", self.textos())
        with tempfile.TemporaryDirectory() as pasta:
            self.b.salvar_relatorio(f"{pasta}/portas", ".csv")
            self.assertTrue(Path(pasta, "portas.csv").exists())
        self.assertIn("Planilha salva", self.textos())
        self.assertNotIn("Conferir de novo", self.textos())
        self.assertFalse(self.inv.salvo)

    def test_sem_portas_nao_grava(self):
        self.b.investigacao = investigacao.Investigacao("vazia")
        with tempfile.TemporaryDirectory() as pasta:
            self.b.salvar_relatorio(f"{pasta}/portas", ".csv")
            self.assertEqual(list(Path(pasta).iterdir()), [])
        self.assertIn("mostra portas", self.textos())


if __name__ == "__main__":
    unittest.main()
