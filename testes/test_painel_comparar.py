"""Telas de Comparar dois scans (0.22), com a interface de verdade e a lógica trocada por exemplos."""

import datetime
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import base  # noqa: F401  (prepara o caminho do código)
import config
import dois_scans
from dois_scans import ABRIU, FECHOU, INCERTA, NOVA, VERSAO, Comparacao, Maquina, Mudanca, Scan
from investigacao import Investigacao
from scan_salvo import FalhaArquivo

try:
    from gi.repository import Gdk, GLib, Gtk

    from balao import Balao
    from painel_comparar import tipo_na_tela

    TEM_TELA = Gdk.Display.get_default() is not None
except (ImportError, ValueError):  # Python sem GTK
    TEM_TELA = False

A, B, C = "192.168.56.110", "192.168.56.101", "192.168.56.102"
IPV6 = "fe80:1234:5678:9abc:def0:1234:5678:9abc"
HOJE = datetime.datetime.now()
ONTEM = HOJE - datetime.timedelta(days=1)
MUDANCAS = [
    Mudanca(NOVA, A, "Máquina nova, com a porta 445 aberta"),
    Mudanca(ABRIU, B, "Porta 3306, do MySQL", "3306/tcp", "", "MySQL 8.0.36"),
    Mudanca(FECHOU, C, "Porta 21, do FTP", "21/tcp", "vsftpd 2.3.4", ""),
    Mudanca(VERSAO, B, "Porta 80, do Apache", "80/tcp", "Apache 2.4.49", "Apache 2.4.62"),
]
DUVIDA = Mudanca(INCERTA, C, "3 portas ficaram fora do segundo scan", "", "", dois_scans.FORA)


def scan(arquivo, data=None, *maquinas):
    """Scan de exemplo."""
    return Scan(arquivo, data, "", {m: Maquina(m) for m in maquinas})


def comparacao(mudancas, avisos=(), refazer=""):
    """Comparacao de exemplo, com os scans de ontem e de hoje."""
    antes, depois = scan("ontem.xml", ONTEM, B, C), scan("hoje.xml", HOJE, A, B, C)
    depois.maquinas[B].nome = "servidor.local"
    return Comparacao(antes, depois, list(mudancas), list(avisos), refazer)


def por_maquina(comp):
    """O mesmo que o contrato promete, sem depender da lógica."""
    grupos = {}
    for m in comp.mudancas:
        grupos.setdefault(m.maquina, []).append(m)
    return grupos


def pecas(onde, tipo):
    """Todas as peças de um tipo, em qualquer profundidade."""
    achadas = [onde] if isinstance(onde, tipo) else []
    if isinstance(onde, Gtk.Container):
        for filha in onde.get_children():
            achadas += pecas(filha, tipo)
    return achadas


@unittest.skipUnless(TEM_TELA, "sem interface gráfica")
class TelasDeComparar(unittest.TestCase):
    """Usa preferências em uma pasta temporária."""

    def setUp(self):
        pasta = tempfile.TemporaryDirectory()
        self.addCleanup(pasta.cleanup)
        self.logica = {
            "abrir": mock.Mock(),
            "comparar": mock.Mock(),
            "por_maquina": mock.Mock(side_effect=por_maquina),
            "titulo": mock.Mock(return_value="4 mudanças em 3 máquinas"),
            "explicar": mock.Mock(return_value=[("Porta nova", "Alguém instalou?", "aviso")]),
            "proximo": mock.Mock(return_value=("Ver o programa", f"nmap -sV -p 3306 {B}")),
            "resumo": mock.Mock(return_value="resumo da comparação"),
        }
        for alvo, trocas in ((config, {"CFG": Path(pasta.name) / "config.json"}), (dois_scans, self.logica)):
            troca = mock.patch.multiple(alvo, **trocas)
            troca.start()
            self.addCleanup(troca.stop)
        self.balao = Balao(mock.Mock(**{"altura_livre.return_value": 800}))
        self.addCleanup(self.balao.destroy)

    def botoes(self):
        """{nome: botão} da tela atual."""
        return {b.get_accessible().get_name(): b for b in pecas(self.balao.saida, Gtk.Button)}

    def clicar(self, comeco):
        """Clica no botão que começa com este texto."""
        next(b for nome, b in self.botoes().items() if nome.startswith(comeco)).clicked()

    def textos(self):
        """Tudo o que está escrito na tela."""
        return " | ".join(t.get_text() for t in pecas(self.balao.saida, Gtk.Label))

    def esperar(self, pronto):
        """Deixa a tela trabalhar até pronto() valer."""
        fim = time.monotonic() + 5
        while not pronto():
            self.assertLess(time.monotonic(), fim, "a tela não respondeu")
            GLib.MainContext.default().iteration(False)
            time.sleep(0.002)

    def abrir(self, lado, resultado):
        """Escolhe um arquivo e espera a leitura terminar."""
        self.logica["abrir"].side_effect = [resultado]
        self.balao.abrir_scan(lado, "/pasta/arquivo.xml")
        self.esperar(lambda: "Lendo" not in self.textos())

    def test_comparar_so_libera_com_os_dois(self):
        self.clicar("Mais")
        self.clicar("Comparar dois scans")
        self.assertIn("Escolher arquivo: Antes", self.botoes())
        self.assertFalse(self.botoes()["Comparar"].get_sensitive())
        self.abrir(0, scan("ontem.xml", ONTEM, B))
        self.assertIn("ontem.xml", self.textos())
        self.assertIn(f"{ONTEM:%H:%M}. 1 máquina ligada", self.textos())
        self.assertIn("Trocar: Antes", self.botoes())
        self.assertFalse(self.botoes()["Comparar"].get_sensitive())
        self.abrir(1, scan("hoje.xml", HOJE, B, C))
        self.assertIn("2 máquinas ligadas", self.textos())
        self.logica["comparar"].return_value = comparacao(MUDANCAS)
        self.clicar("Comparar")
        self.esperar(lambda: "Comparando" not in self.textos())
        self.assertIn("4 mudanças em 3 máquinas", self.textos())
        um, outro = self.logica["comparar"].call_args.args
        self.assertEqual((um.arquivo, outro.arquivo), ("ontem.xml", "hoje.xml"))

    def test_o_mais_antigo_vai_para_antes(self):
        self.balao.comparar_scans()
        self.abrir(0, scan("hoje.xml", HOJE))
        self.abrir(1, scan("ontem.xml", ONTEM))
        self.assertEqual([s.arquivo for s in self.balao.scans], ["ontem.xml", "hoje.xml"])
        self.assertLess(self.textos().index("ontem.xml"), self.textos().index("hoje.xml"))
        self.assertIn("Troquei a ordem", self.textos())

    def test_sem_data_fica_a_ordem_escolhida(self):
        self.balao.comparar_scans()
        self.abrir(0, scan("um.gnmap"))
        self.abrir(1, scan("dois.xml", ONTEM))
        self.assertEqual([s.arquivo for s in self.balao.scans], ["um.gnmap", "dois.xml"])
        self.assertIn("Sem data no arquivo", self.textos())
        self.assertIn("Falta a data", self.textos())
        self.assertTrue(self.botoes()["Comparar"].get_sensitive())

    def test_falha_aparece_na_caixa(self):
        self.balao.comparar_scans()
        self.abrir(0, FalhaArquivo("Este arquivo está vazio."))
        self.assertIn("Este arquivo está vazio.", self.textos())
        self.assertIn("Escolher outro: Antes", self.botoes())
        self.abrir(1, ValueError("texto <b>do arquivo</b>"))
        self.assertIn("defeito do Reconta. Detalhe: ValueError", self.textos())
        self.assertNotIn("do arquivo</b>", self.textos())

    def test_leitura_atrasada_nao_troca_a_tela(self):
        solta, acabou, chamada = threading.Event(), threading.Event(), []

        def demorada(_):
            chamada.append(threading.current_thread())
            solta.wait(5)
            acabou.set()
            return scan("velho.xml", ONTEM)

        self.logica["abrir"].side_effect = demorada
        self.balao.comparar_scans()
        self.balao.abrir_scan(0, "/pasta/velho.xml")
        self.assertIn("Lendo", self.textos())
        self.balao.configuracoes()
        solta.set()
        acabou.wait(5)
        chamada[0].join(5)
        while GLib.MainContext.default().iteration(False):
            pass
        self.assertIsNot(chamada[0], threading.main_thread())
        self.assertIn("Configurações", self.textos())
        self.assertEqual(self.balao.scans, [None, None])

    def test_erro_ao_comparar_nao_prende_a_tela(self):
        self.balao.scans = [scan("a.xml", ONTEM), scan("b.xml", HOJE)]
        self.logica["comparar"].side_effect = ValueError
        self.balao.comparar_scans()
        self.clicar("Comparar")
        self.esperar(lambda: "Comparando" not in self.textos())
        self.assertIn("Não consegui comparar", self.textos())
        self.clicar("◂")
        self.assertIn("a.xml", self.textos())

    def test_lista_contadores_e_maquina(self):
        self.balao.mostrar_comparacao(comparacao([*MUDANCAS, DUVIDA]))
        texto = self.textos()
        self.assertIn("1 | nova | 1 | abriu | 1 | fechou | 1 | versão", texto)
        self.assertNotIn("sumiu", texto)
        self.assertNotIn("não testada", texto)
        self.assertIn(f"{B}, abriu: Porta 3306, do MySQL, e mais 1 mudança", self.botoes())
        self.assertIn(f"{C}, fechou: Porta 21, do FTP", self.botoes())  # a incerta não conta
        self.clicar("Não deu para confirmar")
        self.assertIn("3 portas ficaram fora", self.textos())
        self.clicar(B)
        texto = self.textos()
        for trecho in ("servidor.local", "3306/tcp", "MySQL 8.0.36", "Apache 2.4.49 → Apache 2.4.62"):
            self.assertIn(trecho, texto)
        self.assertIn("Alguém instalou?", texto)
        self.assertIn(f"nmap -sV -p 3306 {B}", texto)
        self.assertIn("Copiar", self.botoes())
        self.clicar("◂ O que mudou")
        self.assertIn("4 mudanças em 3 máquinas", self.textos())

    def test_porta_sem_resposta_nao_aparece_como_fechada(self):
        m = Mudanca(FECHOU, C, "Porta 22, do SSH, parou de responder", "22/tcp", "ssh", "sem resposta")
        self.assertEqual(tipo_na_tela(m), dois_scans.SEM_RESPOSTA)
        self.assertEqual(tipo_na_tela(MUDANCAS[2]), FECHOU)

    def test_so_o_que_ficou_de_fora_e_chamado_de_nao_testada(self):
        m = Mudanca(INCERTA, C, "Porta 161 ficou sem resposta clara", "161/udp", "SNMP", "sem resposta clara")
        self.assertEqual(tipo_na_tela(m), INCERTA)
        self.assertEqual(tipo_na_tela(DUVIDA), dois_scans.FORA)

    def test_sem_proximo_nao_ha_comando(self):
        self.logica["proximo"].return_value = None
        self.balao.mostrar_comparacao(comparacao(MUDANCAS))
        self.clicar(B)
        self.assertNotIn("Copiar", self.botoes())

    def test_scans_diferentes_avisam_antes(self):
        self.balao.mostrar_comparacao(
            comparacao([*MUDANCAS, DUVIDA], ["O segundo testou só 100 portas."], "nmap -sV 192.168.56.0/24")
        )
        texto = self.textos()
        self.assertIn("Os scans são diferentes", texto)
        self.assertIn("O segundo testou só 100 portas.", texto)
        self.assertIn("não testada", texto)
        self.assertIn("nmap -sV 192.168.56.0/24", texto)
        self.assertNotIn("4 mudanças", texto)
        self.clicar("Ver mesmo assim")
        self.assertIn("4 mudanças em 3 máquinas", self.textos())

    def test_sem_comando_seguro_nao_ha_copiar(self):
        self.balao.mostrar_comparacao(comparacao(MUDANCAS, ["O comando não está no arquivo."]))
        self.assertNotIn("Copiar", self.botoes())
        self.assertNotIn("rode igual", self.textos())

    def test_nada_mudou(self):
        self.logica["titulo"].return_value = "Nada mudou"
        self.balao.mostrar_comparacao(comparacao([]))
        self.assertIn("Está tudo igual", self.textos())
        self.balao.mostrar_comparacao(comparacao([DUVIDA]))
        self.assertNotIn("Está tudo igual", self.textos())
        self.assertIn("Não dá para dizer que está igual", self.textos())

    def test_lista_longa_tem_limite(self):
        muitas = [Mudanca(NOVA, f"10.0.0.{i}", "Máquina nova") for i in range(47)]
        self.balao.mostrar_comparacao(comparacao(muitas))
        self.assertEqual(sum(nome.startswith("10.0.0.") for nome in self.botoes()), 30)
        self.assertIn("… e mais 17 máquinas", self.textos())

    def test_copiar_resumo(self):
        self.balao.mostrar_comparacao(comparacao(MUDANCAS))
        self.clicar("Copiar resumo")
        area = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
        self.assertEqual(area.wait_for_text(), "resumo da comparação")

    def test_relatorio_sem_investigacao(self):
        self.balao.mostrar_comparacao(comparacao(MUDANCAS))
        self.clicar("Pôr no relatório")
        self.assertIn("Falta começar uma investigação", self.textos())
        self.clicar("Começar investigação")
        self.assertEqual(len(pecas(self.balao.saida, Gtk.Entry)), 4)

    def test_relatorio_com_investigacao(self):
        inv = self.balao.investigacao = Investigacao("Aula")
        item = mock.Mock(nota="")
        comp = comparacao(MUDANCAS)

        def acrescentar(_):
            inv.itens.append(item)
            return item

        with mock.patch.object(
            inv, "acrescentar_comparacao", create=True, side_effect=acrescentar
        ) as chamado:
            self.balao.mostrar_comparacao(comp)
            self.clicar("Pôr no relatório")
        chamado.assert_called_once_with(comp)
        self.assertIn("Está no relatório", self.textos())
        self.assertFalse(self.botoes()["Pôr no relatório"].get_sensitive())

    def test_textos_enormes_nao_alargam_nem_viram_marcacao(self):
        grande = "<b>" + "x" * 200 + "</b>"
        mudancas = [
            Mudanca(VERSAO, IPV6, grande, "80/tcp", grande, grande),
            Mudanca(INCERTA, "y" * 200, grande),
        ]
        comp = comparacao(mudancas, [grande], "nmap " + "z" * 200)
        comp.antes.arquivo = "w" * 200 + ".xml"
        comp.antes.data = None
        self.logica["proximo"].return_value = (grande, "nmap " + "z" * 200)
        self.balao.scans = [comp.antes, comp.depois]
        for abrir in (
            self.balao.comparar_scans,
            lambda: self.balao.mostrar_comparacao(comp),
            lambda: self.clicar("Ver mesmo assim"),
            lambda: self.clicar(IPV6),
        ):
            abrir()
            minimo, _ = self.balao.corpo.get_preferred_width()
            self.assertLessEqual(minimo, 346)
        self.assertIn("<b>", self.textos())


if __name__ == "__main__":
    unittest.main()
