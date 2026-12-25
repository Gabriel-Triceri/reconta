"""Aba Portas (0.23): o seletor Por máquina e Por serviço e a tela de um serviço, com a interface de verdade."""

import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import base
import config
import scan_salvo

try:
    import gi

    for biblioteca, versao in (("Atk", "1.0"), ("Gdk", "3.0"), ("Gtk", "3.0")):
        gi.require_version(biblioteca, versao)
    from gi.repository import Atk, Gdk, Gtk

    from balao import LARG, Balao
    from painel_portas import AUTORIZACAO, NAO_VULNERAVEL, SO_O_COMECO, frase_das_portas, titulo_do_comando

    TEM_TELA = Gdk.Display.get_default() is not None
except (ImportError, ValueError):  # Python sem GTK
    TEM_TELA = False

A, B, C = "192.168.56.101", "192.168.56.102", "192.168.56.110"
TOPO = "PORT STATE SERVICE VERSION"
TRES = f"""$ nmap -sV 192.168.56.0/24
Nmap scan report for srv.lab ({A})
{TOPO}
22/tcp open ssh OpenSSH 9.6p1 Debian 3 (protocol 2.0)
445/tcp open netbios-ssn Samba smbd 4.17.12-Debian (workgroup: WORKGROUP)
Nmap scan report for {B}
{TOPO}
139/tcp open netbios-ssn Samba smbd 4.7.6-Ubuntu (workgroup: WORKGROUP)
445/tcp open netbios-ssn Samba smbd 4.7.6-Ubuntu (workgroup: WORKGROUP)
Nmap scan report for {C}
{TOPO}
443/tcp filtered https
445/tcp open microsoft-ds?"""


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
class AbaPortas(unittest.TestCase):
    """Usa preferências em uma pasta temporária."""

    def setUp(self):
        pasta = tempfile.TemporaryDirectory()
        self.addCleanup(pasta.cleanup)
        self.cfg = Path(pasta.name) / "config.json"
        troca = mock.patch.object(config, "CFG", self.cfg)
        troca.start()
        self.addCleanup(troca.stop)
        self.balao = Balao(mock.Mock(**{"altura_livre.return_value": 800}))
        self.addCleanup(self.balao.destroy)

    def abrir(self, texto):
        """Monta só a aba Portas de um resultado."""
        self.balao.limpar()
        self.balao.mostrar_portas(base.explicar(texto, base.LAB), self.balao.saida)
        self.esperar()

    def esperar(self):
        while Gtk.events_pending():
            Gtk.main_iteration()

    def textos(self):
        return [x.get_text() for x in pecas(self.balao.saida, Gtk.Label)]

    def botoes(self, comeco=""):
        todos = pecas(self.balao.saida, Gtk.Button)
        return [b for b in todos if (b.get_accessible().get_name() or b.get_label() or "").startswith(comeco)]

    def clicar(self, comeco):
        self.botoes(comeco)[0].clicked()
        self.esperar()

    def test_uma_maquina_continua_como_era(self):
        self.abrir(base.META)
        self.assertEqual(pecas(self.balao.saida, Gtk.RadioButton), [])
        nomes = [b.get_accessible().get_name() for b in self.botoes()]
        self.assertEqual(nomes, ["21/tcp  open", "22/tcp  open", "80/tcp  open", "443/tcp  filtered"])

    def test_seletor_diz_qual_esta_marcado(self):
        self.abrir(TRES)

        def marcados():
            return {
                b.get_accessible().get_name(): b.get_accessible()
                .ref_state_set()
                .contains_state(Atk.StateType.CHECKED)
                for b in pecas(self.balao.saida, Gtk.RadioButton)
            }

        self.assertEqual(marcados(), {"Por máquina": True, "Por serviço": False})
        self.clicar("Por serviço")
        self.assertEqual(marcados(), {"Por máquina": False, "Por serviço": True})
        self.assertFalse(self.cfg.exists())
        self.abrir(TRES)
        self.assertTrue(marcados()["Por máquina"])

    def test_por_maquina_abre_as_portas(self):
        self.abrir(TRES)
        self.assertIn("22 SSH, 445 SMB", self.textos())
        self.assertIn("445 SMB?, mais 1 em outro estado", self.textos())
        self.assertIn("O ? marca um palpite pelo número da porta.", self.textos())
        self.clicar(A)
        self.assertIn("srv.lab", self.textos())
        self.clicar("22/tcp")
        self.assertTrue(any("Programa: OpenSSH 9.6p1" in t for t in self.textos()))
        self.clicar(A)
        self.assertNotIn("srv.lab", self.textos())

    def test_um_servico_e_voltar(self):
        self.abrir(TRES)
        self.clicar("Por serviço")
        self.assertIn("Pastas compartilhadas. Portas 139 e 445", self.textos())
        self.clicar("SMB, cuidado, 3 máquinas")
        textos = self.textos()
        for esperado in (
            "SMB em 3 máquinas",
            "Samba 4.7.6",
            "Palpite pelo número da porta",
            NAO_VULNERAVEL,
            "Ver a versão nas três",
            f"nmap -sV --version-all -p 139,445 {A},102,110",
        ):
            self.assertIn(esperado, textos)
        self.assertEqual(textos.count("mais antiga"), 2)
        self.assertNotIn("Por máquina", textos)
        self.clicar("Voltar")
        self.assertIn("Por máquina", self.textos())
        self.assertNotIn("SMB em 3 máquinas", self.textos())

    def test_alvo_da_internet_pede_autorizacao(self):
        for texto, vezes in ((TRES, 0), (TRES.replace(C, "8.8.8.8"), 1)):
            self.abrir(texto)
            self.clicar("Por serviço")
            self.clicar("SMB")
            self.assertEqual(self.textos().count(AUTORIZACAO), vezes)

    def test_palpite_continua_visivel_com_programa(self):
        porta = "5985/tcp open http Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)"
        self.abrir(
            "\n".join(f"Nmap scan report for {m}\nPORT STATE SERVICE VERSION\n{porta}" for m in (A, C))
        )
        self.clicar("Por serviço")
        self.clicar("WinRM")
        self.assertIn("O nome do serviço é um palpite pelo número da porta.", self.textos())

    def test_maquinas_sem_porta_na_lista(self):
        self.abrir(scan_salvo.abrir(Path(__file__).parent / "amostras" / "scan_antes.xml"))
        self.assertNotIn("172.30.0.1", self.textos())
        self.clicar("1 máquina sem porta na lista")
        self.assertIn("172.30.0.1", self.textos())

    def test_texto_cortado(self):
        self.abrir(TRES)
        self.assertNotIn(SO_O_COMECO, self.textos())
        self.abrir(TRES + "\n" + "x\n" * 100_000)
        self.assertIn(SO_O_COMECO, self.textos())
        self.clicar("Por serviço")
        self.clicar("SMB")
        self.assertEqual(self.textos().count(SO_O_COMECO), 1)

    def test_versao_do_protocolo(self):
        self.abrir(
            TRES.replace(
                "22/tcp open ssh OpenSSH 9.6p1", "111/tcp open rpcbind 2-4 (RPC #100000)\n1/tcp open x"
            )
        )
        self.clicar("Por serviço")
        self.clicar("RPC do Unix")
        self.assertIn("Versão 2-4 do protocolo", self.textos())

    def test_sem_porta_aberta(self):
        self.abrir(TRES.replace(" open ", " closed "))
        self.clicar("Por serviço")
        self.assertIn("Nenhuma porta foi confirmada como aberta.", self.textos())

    def test_marcacao_vira_texto(self):
        self.abrir(TRES.replace("OpenSSH 9.6p1", "<b>&amp;</b>"))
        self.clicar("Por serviço")
        self.clicar("SSH")
        self.assertTrue(any(t.startswith("<b>&amp;</b>") for t in self.textos()))

    def test_trezentas_maquinas(self):
        portas = f"{TOPO}\n80/tcp open http\n" + "\n".join(f"{p}/tcp open unknown" for p in range(9000, 9050))
        texto = "\n".join(
            f"Nmap scan report for 10.0.{i // 200}.{i % 200 + 1}\n{portas}" for i in range(300)
        )[:190_000]
        texto += "\nNmap scan report for " + "x" * 200 + " (10.9.9.9)\n80/tcp open http " + "y" * 300
        r = base.explicar(texto, base.LAB)
        comeco = time.monotonic()
        self.balao.limpar()
        self.balao.mostrar_portas(r, self.balao.saida)
        self.esperar()
        self.assertLess(time.monotonic() - comeco, 3)
        self.assertEqual(len(self.botoes("10.0.")), 30)
        self.clicar("Mostrar mais")
        self.assertEqual(len(self.botoes("10.0.")), 60)
        self.clicar("10.0.0.1,")
        self.assertEqual(len(self.botoes("90")), 29)
        self.clicar("Por serviço")
        self.clicar("Site")
        self.assertTrue(any(t.startswith("Ver a versão em 20 das") for t in self.textos()))
        self.assertLessEqual(self.balao.saida.get_preferred_width()[0], LARG)

    def test_frases(self):
        self.assertEqual(frase_das_portas(["445/tcp"]), "Porta 445")
        self.assertEqual(frase_das_portas(["53/udp", "53/tcp", "53/tcp"]), "Portas 53 e 53 UDP")
        self.assertTrue(frase_das_portas([f"{n}/tcp" for n in range(1, 13)]).endswith("7, 8 e mais 4"))
        self.assertEqual(titulo_do_comando(1, 1), "Ver a versão nesta máquina")
        self.assertEqual(titulo_do_comando(15, 15), "Ver a versão nas 15 máquinas")


if __name__ == "__main__":
    unittest.main()
