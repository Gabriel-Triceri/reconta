"""Telas do alvo fixo (0.23), com a interface de verdade."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from base import META, ver  # prepara o caminho do código, por isso vem antes

# isort: split
import alvo_fixo
import config
import montador
from investigacao import Investigacao

try:
    from gi.repository import Gdk, Gtk

    from balao import LARG, Balao
    from painel_alvo import AUTORIZACAO, encurtar, nome_curto

    TEM_TELA = Gdk.Display.get_default() is not None
except (ImportError, ValueError):  # Python sem GTK
    TEM_TELA = False

MEU, OUTRO = "192.168.56.101", "192.168.56.110"
LONGO = "a" * 60 + "." + "b" * 60 + "." + "c" * 60 + ".lan"
TITULO = "Este comando é para outra máquina"


def pecas(onde, tipo):
    """Todas as peças de um tipo que não estão escondidas, em qualquer profundidade."""
    if not onde.get_visible():
        return []
    achadas = [onde] if isinstance(onde, tipo) else []
    if isinstance(onde, Gtk.Container):
        for filha in onde.get_children():
            achadas += pecas(filha, tipo)
    return achadas


@unittest.skipUnless(TEM_TELA, "sem interface gráfica")
class TelasDoAlvo(unittest.TestCase):
    """Usa preferências em uma pasta temporária, sem curiosidades da internet."""

    def setUp(self):
        pasta = tempfile.TemporaryDirectory()
        self.addCleanup(pasta.cleanup)
        arquivo = Path(pasta.name) / "config.json"
        arquivo.write_text('{"curiosidades": false}')
        for troca in (
            mock.patch.object(config, "CFG", arquivo),
            mock.patch("montador.instalado", {"nmap", "whatweb"}.__contains__),
        ):
            troca.start()
            self.addCleanup(troca.stop)
        self.balao = Balao(mock.Mock(**{"altura_livre.return_value": 800}))
        self.addCleanup(self.balao.destroy)

    def explicar(self, texto):
        """Mostra a resposta de um texto, sem esperar o segundo plano."""
        self.balao.mostrar(texto, ver(texto)[0])

    def textos(self):
        """Tudo o que está escrito na tela."""
        return [r.get_text() for r in pecas(self.balao.get_child(), Gtk.Label)]

    def botao(self, nome):
        """O botão com esse texto ou nome de acessibilidade, ou None."""
        for b in pecas(self.balao.get_child(), Gtk.Button):
            if nome in (b.get_label(), b.get_accessible().get_name()):
                return b
        return None

    def grandes(self):
        """Os títulos grandes da tela."""
        rotulos = pecas(self.balao.saida, Gtk.Label)
        return [r.get_text() for r in rotulos if r.get_style_context().has_class("resumo")]

    def test_fixar_e_soltar_sem_perder_a_resposta(self):
        self.explicar(META)
        antes = self.balao.saida.get_children()
        self.assertFalse(self.balao.faixa_alvo.get_visible())
        self.assertIn(f"Estudar só a {MEU}?", self.textos())
        self.botao(f"Fixar o alvo {MEU}").clicked()
        self.assertEqual(self.balao.alvo, MEU)
        self.assertTrue(self.balao.faixa_alvo.get_visible())
        self.assertNotIn(f"Estudar só a {MEU}?", self.textos())
        self.assertEqual(self.balao.saida.get_children(), antes)
        self.botao(f"Soltar o alvo {MEU}").clicked()
        self.assertIsNone(self.balao.alvo)
        self.assertFalse(self.balao.faixa_alvo.get_visible())
        self.assertIn(f"Estudar só a {MEU}?", self.textos())
        self.assertEqual(self.balao.saida.get_children(), antes)

    def test_fixar_com_uma_aba_aberta(self):
        self.explicar(META)
        self.botao("Portas: 4").clicked()
        self.balao.fixar_alvo(alvo_fixo.Alvo(MEU))
        self.assertTrue(self.balao.detalhe.get_visible())
        self.assertFalse(self.balao.saida.get_visible())

    def test_quando_nao_oferecer(self):
        for texto in (
            "-sS",
            "o que é filtered",
            MEU,
            "nmap 192.168.56.0/24",
            "whois example.com",
            f"nmap -sv {MEU}",
            f"nmap -sV {MEU}",
        ):
            self.explicar(texto)
            self.assertIsNone(self.botao("Fixar"), texto)
            self.assertFalse([t for t in self.textos() if t.startswith("Estudar")], texto)

    def test_tela_inicial(self):
        self.assertNotIn("O que quer descobrir?", self.textos())
        self.balao.fixar_alvo(alvo_fixo.Alvo(MEU))
        textos = self.textos()
        for esperado in (f"nmap {MEU}", f"nmap -sV {MEU}", f"whatweb http://{MEU}", "1. Portas abertas"):
            self.assertIn(esperado, textos)
        self.assertNotIn("Este alvo pode ser da internet", textos)
        self.balao.boas_vindas()
        self.assertIn(f"nmap {MEU}", self.textos())
        self.balao.fixar_alvo(None)
        self.assertNotIn(f"nmap {MEU}", self.textos())

    def test_alvo_da_internet_nao_tem_comando_ativo(self):
        self.balao.fixar_alvo(alvo_fixo.Alvo("example.com"))
        textos = self.textos()
        self.assertIn("Este alvo pode ser da internet", textos)
        self.assertNotIn("nmap example.com", textos)
        self.assertNotIn("nmap -sV example.com", textos)
        self.assertIn("whatweb http://example.com", textos)

    def test_aviso_de_outra_maquina(self):
        self.balao.alvo = alvo_fixo.Alvo(MEU)
        self.explicar(f"$ nmap -sV {OUTRO}")
        textos = self.textos()
        self.assertEqual(self.grandes(), [TITULO])
        self.assertIn(f"nmap -sV {MEU}", textos)
        frase = (
            f"Seu alvo é a {MEU}, mas o comando aponta para a {OUTRO}. Pode ter sido um erro de digitação."
        )
        self.assertIn(frase, textos)
        self.assertIn("partes", textos)  # o resto da explicação continua
        self.assertIsNotNone(self.botao(f"Fixar a {OUTRO}"))
        self.assertFalse([t for t in textos if t.startswith("Estudar")])

    def test_esta_certo_assim(self):
        self.balao.alvo = alvo_fixo.Alvo(MEU)
        self.explicar(f"nmap {OUTRO}")
        self.botao("Está certo assim").clicked()
        self.assertNotIn(TITULO, self.textos())
        self.assertEqual(len(self.grandes()), 1)  # a frase da explicação volta ao tamanho normal
        self.explicar(f"nmap -sV {OUTRO}")
        self.assertNotIn(TITULO, self.textos())
        self.explicar("nmap 192.168.56.111")
        self.assertIn(TITULO, self.textos())
        self.balao.fixar_alvo(alvo_fixo.Alvo(MEU))
        self.explicar(f"nmap {OUTRO}")
        self.assertIn(TITULO, self.textos())

    def test_trocar_pelo_aviso(self):
        self.balao.alvo = alvo_fixo.Alvo(MEU)
        self.explicar(f"nmap {OUTRO}")
        self.botao(f"Fixar a {OUTRO}").clicked()
        self.assertEqual(self.balao.alvo, OUTRO)
        self.assertNotIn(TITULO, self.textos())
        self.assertIn("partes", self.textos())

    def test_soltar_no_aviso(self):
        self.balao.alvo = alvo_fixo.Alvo(MEU)
        self.explicar(f"nmap {OUTRO}")
        self.balao.fixar_alvo(None)
        self.assertNotIn(TITULO, self.textos())
        self.assertNotIn(f"Estudar só a {OUTRO}?", self.textos())  # só depois de um resultado

    def test_alvo_da_internet_nao_ganha_comando_ativo(self):
        self.balao.alvo = alvo_fixo.Alvo("8.8.8.8")
        self.explicar(f"nmap {OUTRO}")
        self.assertIn(AUTORIZACAO, self.textos())
        self.assertNotIn("nmap 8.8.8.8", self.textos())
        self.explicar(f"curl -I http://{OUTRO}")  # contato leve, como uma visita comum
        self.assertIn("curl -I http://8.8.8.8", self.textos())

    def test_rede_e_varios_alvos(self):
        self.balao.alvo = alvo_fixo.Alvo(MEU)
        for alvos, titulo, trecho in (
            ("10.0.1.0/24", "Este comando não inclui o seu alvo", "aponta para 10.0.1.0/24."),
            ("10.0.0.9 10.0.0.8", "Este comando é para outras máquinas", "para a 10.0.0.9 e a 10.0.0.8."),
            (
                "10.0.0.9 10.0.0.8 10.0.0.7",
                "Este comando é para outras máquinas",
                "para a 10.0.0.9 e mais 2.",
            ),
        ):
            self.explicar(f"nmap {alvos}")
            self.assertEqual(self.grandes(), [titulo])
            self.assertTrue([x for x in self.textos() if trecho in x], alvos)
            self.assertNotIn("Comando com o seu alvo", self.textos())
            self.assertFalse([x for x in self.textos() if x.startswith("Fixar")])
            self.botao("Está certo assim").clicked()
            self.assertNotIn(titulo, self.textos())

    def test_outros_comandos_dizem_o_alvo(self):
        for alvo in (None, MEU):
            self.balao.alvo = alvo and alvo_fixo.Alvo(alvo)
            fim = f", para a {OUTRO}" if alvo else ""
            self.explicar(f"nmap -sv {OUTRO}")
            self.assertIn("Comando corrigido" + fim, self.textos())
            self.explicar(f"nmap -A -T5 -p- {OUTRO}")
            self.assertIn("Versão mais leve" + fim, self.textos())
            self.explicar(f"httpx -u http://{OUTRO}")
            self.assertIn("No Kali, o nome é httpx-toolkit" + fim, self.textos())

    def test_foco_do_teclado(self):
        self.balao.show()
        self.explicar(META)
        self.botao(f"Fixar o alvo {MEU}").clicked()
        self.assertIs(self.balao.get_focus(), self.botao(f"Soltar o alvo {MEU}"))
        self.balao.get_focus().clicked()
        self.assertIs(self.balao.get_focus(), self.botao(f"Fixar o alvo {MEU}"))
        self.balao.alvo = alvo_fixo.Alvo(MEU)
        self.explicar(f"nmap {OUTRO}")
        self.botao("Está certo assim").grab_focus()
        self.botao("Está certo assim").clicked()
        self.assertTrue(self.balao.get_focus().is_ancestor(self.balao.saida))
        self.balao.boas_vindas()
        self.balao.fixar_alvo(None)
        self.assertIsNotNone(self.balao.get_focus())

    def test_sem_troca_segura_so_avisa(self):
        self.balao.alvo = alvo_fixo.Alvo(MEU)
        self.explicar(f"nmap {OUTRO} | tee saida")
        self.assertIn(TITULO, self.textos())
        self.assertNotIn("Comando com o seu alvo", self.textos())

    def test_resultado_de_outra_maquina(self):
        self.balao.alvo = alvo_fixo.Alvo(OUTRO)
        self.explicar(META)
        self.assertNotIn(TITULO, self.textos())
        self.assertIsNone(self.botao("Fixar"))

    def test_dois_nomes_nao_viram_certeza(self):
        self.balao.alvo = alvo_fixo.Alvo("servidor.lan")
        self.explicar("nmap outro.lan")
        self.assertNotIn(TITULO, self.textos())
        self.assertEqual(self.grandes(), ["Este comando usa outro nome"])
        self.assertIsNotNone(self.botao("Fixar a outro.lan"))

    def test_com_a_investigacao_aberta(self):
        self.balao.investigacao = Investigacao("Aula 5", "")
        self.balao.alvo = alvo_fixo.Alvo(MEU)
        self.explicar(META)
        self.assertTrue(self.balao.faixa.get_visible() and self.balao.faixa_alvo.get_visible())
        self.assertEqual(len(self.balao.investigacao.itens), 1)
        self.balao.fixar_alvo(None)
        self.assertEqual(len(self.balao.investigacao.itens), 1)  # refazer a tela não repete o item

    def test_acompanhar_a_selecao(self):
        self.balao.alvo = alvo_fixo.Alvo(MEU)
        for texto in (f"nmap {OUTRO}", META, f"nmap {OUTRO}"):
            self.explicar(texto)
            self.assertTrue(self.balao.trocavel)
            self.assertEqual(TITULO in self.textos(), texto != META)
            self.assertLessEqual(len(self.balao._areas), 2)

    def test_largura(self):
        for fixo, comando in (
            (LONGO, "nmap " + LONGO.replace("a", "x")),
            ("2001:db8:1111:2222:3333:4444:5555:6666", "nmap -6 2001:db8:1111:2222:3333:4444:5555:7777"),
            ("192.168.156.101", "nmap 172.116.156.110"),
        ):
            for alvo in (None, alvo_fixo.Alvo(fixo)):
                self.balao.alvo = alvo
                for mostrar in (self.balao.boas_vindas, lambda c=comando: self.explicar(c)):
                    mostrar()
                    self.assertLessEqual(self.balao.get_child().get_preferred_width()[1], LARG, (fixo, alvo))

    def test_montar_ja_vem_com_o_alvo(self):
        self.balao.investigacao = Investigacao("Aula 5", "10.0.0.5")
        self.balao.alvo = alvo_fixo.Alvo(MEU)
        for tipo, esperado, outro in (("maquina", MEU, "10.0.0.5"), ("site", f"http://{MEU}", "10.0.0.5")):
            tipo = next(t for t in montador.ALVOS if t["id"] == tipo)
            self.balao._pedir_alvo(tipo, tipo["objetivos"][0])
            campo = pecas(self.balao.get_child(), Gtk.Entry)[0]
            self.assertEqual(campo.get_text(), esperado)
            self.assertIsNotNone(self.botao(f"Usar {outro}"))
            self.balao._pedir_alvo(tipo, tipo["objetivos"][0], "10.0.0.9")  # o texto já veio de outro lugar
            campo = pecas(self.balao.get_child(), Gtk.Entry)[0]
            self.assertEqual(campo.get_text(), "10.0.0.9")
            self.botao(f"Usar {esperado}").clicked()
            self.assertEqual(campo.get_text(), esperado)

    def test_nomes_curtos(self):
        self.assertEqual(nome_curto(OUTRO, MEU), ".110")
        self.assertEqual(nome_curto("10.0.0.110", MEU), "outra")
        self.assertEqual(nome_curto("2001:db8::2", "2001:db8::1"), "outra")
        self.assertEqual(nome_curto("a.lan", "b.lan"), "outra")
        self.assertEqual(encurtar(MEU), MEU)
        self.assertEqual(len(encurtar(LONGO)), 49)


if __name__ == "__main__":
    unittest.main()
