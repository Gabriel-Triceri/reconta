"""A primeira tela explica (0.26): frases, perigo, perguntas simples e erros de digitação."""

import unittest
from pathlib import Path
from unittest import mock

import base  # prepara o caminho do código, por isso vem antes

# isort: split
import config
import duvidas
import famosas
import mapa_rede
import por_servico
import primeira_tela as p
import progresso
import reteste
import scan_salvo
from comum import carregar
from correcao import corrigir_comando
from test_progresso import REDE, A, B, C, maquina, scan

try:
    import gi

    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gdk, Gtk

    from balao import Balao

    TEM_TELA = Gdk.Display.get_default() is not None
except (ImportError, ValueError):  # Python sem GTK
    TEM_TELA = False

TRES = """21/tcp open ftp vsftpd 3.0.3
22/tcp open ssh OpenSSH 9.6 (protocol 2.0)
80/tcp open http Apache httpd 2.4.49 ((Unix))
445/tcp filtered microsoft-ds"""


def ler(texto):
    """A resposta do motor, como o balão recebe."""
    r = base.explicar(texto, base.LAB)
    r["mapa"] = mapa_rede.montar(r, [])
    return r


def v(nome, versao, distro=False):
    """Um programa, como nmap.achar_versoes devolve."""
    return {"nome": nome, "versao": versao, "cpe": "a:b", "distro": distro}


class Portas(unittest.TestCase):
    """Cada porta em uma frase."""

    def test_uma_maquina(self):
        r = ler(scan(f"nmap -sV {A}", maquina(A, linhas=TRES)))
        linhas, resto = p.portas(r)
        self.assertEqual(p.titulo(r), "Esta máquina tem 3 portas abertas")
        self.assertEqual([x.nome for x in linhas], ["21", "22", "80"])
        self.assertEqual(linhas[1].titulo, "Acesso remoto (SSH)")
        self.assertEqual((linhas[2].titulo, linhas[2].texto), ("Há um site aqui", "Usa Apache 2.4.49."))
        self.assertEqual((resto, p.maquinas(r)), (0, []))
        self.assertIn("A porta 445 não respondeu", p.sem_resposta(r))

    def test_palpite_nao_vira_certeza(self):
        linhas, _ = p.portas(ler(scan(f"nmap -sV {A}", maquina(A, linhas="9100/tcp open jetdirect?"))))
        self.assertIn("palpite pelo número", linhas[0].texto)

    def test_muitas_portas(self):
        muitas = "\n".join(f"{n}/tcp open http" for n in range(8000, 8009))
        linhas, resto = p.portas(ler(scan(f"nmap {A}", maquina(A, linhas=muitas))))
        self.assertEqual((len(linhas), resto), (p.MAX_PORTAS, 9 - p.MAX_PORTAS))

    def test_sem_porta_aberta(self):
        r = ler(scan(f"nmap {A}", maquina(A, linhas="22/tcp closed ssh")))
        self.assertEqual((p.titulo(r), p.portas(r)), ("", ([], 0)))

    def test_rede_comeca_pela_que_mais_importa(self):
        maquinas = (
            maquina(A, linhas="80/tcp open http"),
            maquina(B, linhas=TRES),
            maquina(C, linhas="139/tcp open netbios-ssn\n445/tcp open microsoft-ds\n22/tcp open ssh"),
        )
        r = ler(scan(f"nmap -sV {REDE}", *maquinas))
        self.assertEqual([x.nome for x in p.maquinas(r)], [B, C, A])
        self.assertEqual(p.titulo(r), "3 máquinas com portas abertas")
        self.assertIn("Apache 2.4.49 pode ter falha grave", p.maquinas(r)[0].texto)
        self.assertEqual(p.maquinas(r, [B])[-1].nome, B)  # este computador vai para o fim

    def test_proximo_comando_nao_e_da_maquina_sem_portas(self):
        vazia = f"Nmap scan report for {A}\nHost is up.\nNot shown: 1000 closed tcp ports (reset)\n"
        r = ler(scan(f"nmap -sV {REDE}", vazia, maquina(B, linhas=TRES)))
        self.assertIn(B, r["proximos"][0][1])


class Famosas(unittest.TestCase):
    """O aviso sem internet só aparece com a versão dentro da faixa."""

    def test_faixas(self):
        for nome, versao, esperado in (
            ("Apache", "2.4.49", True),
            ("Apache", "2.4.60", False),
            ("Apache", "2.4", False),  # pode ser qualquer 2.4
            ("Apache", "2.2.8", False),
            ("Samba", "4.6.3", True),
            ("Samba", "4.6.4", False),
            ("Samba", "4.5.10", False),
            ("Samba", "4.4.14", False),
            ("Tomcat", "9.0.31", False),
            ("PHP", "5.4.2", False),
            ("ProFTPD", "1.3.5", True),
            ("ProFTPD", "1.3.5a", False),
            ("vsftpd", "2.3.4", True),
            ("vsftpd", "3.0.3", False),
        ):
            with self.subTest(f"{nome} {versao}"):
                self.assertEqual(bool(p.falhas_famosas([v(nome, versao)])), esperado)

    def test_a_faixa_mais_grave_vem_primeiro(self):
        (f,) = p.falhas_famosas([v("Apache", "2.4.49"), v("Apache", "2.4.49")])
        self.assertIn("rodar comandos", f.texto)

    def test_dados_completos(self):
        for regra in famosas.lista()["falhas"]:
            self.assertRegex(regra["cve"], r"^CVE-\d{4}-\d+$")
            self.assertTrue(regra["texto"].endswith("."))


class Perguntas(unittest.TestCase):
    """O básico recebe resposta, e não comando."""

    def test_o_que_a_ana_perguntou(self):
        for pergunta, titulo in (
            ("o que é porta", "Porta"),
            ("O que é uma porta?", "Porta"),
            ("porta aberta", "Porta aberta"),
            ("oq é firewall", "Firewall"),
            ("o que significa CVE?", "CVE"),
            ("para que serve o udp", "UDP"),
            ("ip", "Endereço IP"),
            ("o que é um scan", "Scan"),
            ("o que faço agora?", "O que fazer agora"),
            ("isso é perigoso?", "Isso é perigoso?"),
            ("é crime?", "Posso escanear?"),
            ("o que é porta 445", "Porta 445"),
            ("porta 99999", "Porta 99999"),
        ):
            with self.subTest(pergunta):
                (b,) = duvidas.responder_duvida(pergunta)
                self.assertEqual(b["titulo"], titulo)
                self.assertNotIn("comando", b)

    def test_o_que_ja_funcionava(self):
        self.assertEqual(duvidas.responder_duvida("o que é filtered")[0]["titulo"], "filtered")
        self.assertEqual(duvidas.responder_duvida("nmap")[0]["titulo"], "nmap")
        self.assertEqual(duvidas.responder_duvida("-sV")[0]["titulo"], "-sV")
        self.assertTrue(duvidas.responder_duvida("como vejo as versões dos programas")[0]["comando"])

    def test_toda_sugestao_tem_resposta(self):
        for c in carregar("conceitos.json"):
            for nome in c["veja"]:
                with self.subTest(nome):
                    self.assertTrue(duvidas.responder_duvida(f"o que é {nome}"))


class Erros(unittest.TestCase):
    """O que a pessoa digitou errado, sem culpar o que está certo."""

    def test_ip_com_virgula(self):
        r = ler("nmap -sV 192,168,56,101")
        self.assertIn("O IP está com vírgula", [b["titulo"] for b in r["blocos"]])
        self.assertEqual(r["corrigido"]["comando"], f"nmap -sV {A}")
        self.assertIsNone(corrigir_comando("nmap 192.168.56.101,102"))  # isto é uma lista, e está certo

    def test_a_ajuda_do_nmap_nao_e_da_pessoa(self):
        ajuda = (
            "nmap: unrecognized option '-sv'\nUsage: nmap [Scan Type(s)] [Options] {target specification}\n"
            "  -iR <num hosts>: Choose random targets\nEXAMPLES:\n  nmap -v -A scanme.nmap.org\n"
            "  nmap -v -iR 10000 -Pn -p 80\nSEE THE MAN PAGE (https://nmap.org/book/man.html)"
        )
        r = ler(f"$ nmap -sv {A}\n{ajuda}")
        titulos = " ".join(b["titulo"] for b in r["blocos"])
        self.assertEqual(r["corrigido"]["comando"], f"nmap -sV {A}")
        self.assertIn("mostrou a ajuda", titulos)
        for fora in ("-iR", "-A", "scanme"):
            self.assertNotIn(fora, titulos)
        depois = ler(f"$ nmap -sv {A}\n{ajuda}\n$ nmap {B}\n{maquina(B)}")
        self.assertEqual(depois["alvo"], B)

    def test_scan_terminado_nao_pode_demorar(self):
        titulos = [b["titulo"] for b in ler(scan(f"nmap -p- {REDE}", maquina(A)))["blocos"]]
        self.assertFalse([t for t in titulos if "demorar" in t or t.startswith("Atenção com")])
        antes = [b["titulo"] for b in ler(f"nmap -p- {REDE}")["blocos"]]
        self.assertTrue([t for t in antes if "demorar" in t])


class Hostil(unittest.TestCase):
    """Defeitos que os testes de invasão da 0.26 acharam."""

    FALSO = "nmap 8,8.8.8 --script=/tmp/x -oN /tmp/x"

    def test_pagina_nao_poe_comando_para_copiar(self):
        for antes in (
            f"$ curl http://{A}/",
            f"$ snmpwalk -v2c -c public {A} -Oqv",
            "┌──(ana㉿kali)-[~]\n└─$ cat pagina.html",
            f"$ curl http://{A}/\noi",
        ):
            for falso in (self.FALSO, "nmap –sV 8.8.8.8 --script=/tmp/x", "nmap -A 8.8.8.8 -oN /tmp/x"):
                with self.subTest(antes=antes, falso=falso):
                    r = ler(f"{antes}\n{falso}")
                    self.assertIsNone(r["corrigido"])
                    self.assertIsNone(r["leve"])
        titulos = [b["titulo"] for b in ler(f"$ curl http://{A}/\n{self.FALSO}")["blocos"]]
        self.assertIn("Confira o alvo antes de copiar", titulos)
        self.assertEqual(ler("nmap 8,8.8.8")["corrigido"]["comando"], "nmap 8.8.8.8")

    def test_pagina_nao_esconde_o_scan_seguinte(self):
        depois = scan(f"nmap -sV {A}", maquina(A, linhas=TRES))
        for antes in (f"$ curl http://{A}/\nUsage: nmap [", "$ nmap -h\nUsage: nmap ["):
            with self.subTest(antes):
                self.assertEqual(len(p.portas(ler(f"{antes}\n{depois}"))[0]), 3)

    def test_xml_alterado_nao_cria_portas(self):
        falso = "OpenSSH&#10;Nmap scan report for 8.8.8.8&#10;445/tcp open microsoft-ds"
        xml = (
            '<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap -sV x"><host><status state="up"/>'
            f'<address addr="{A}" addrtype="ipv4"/><ports><port protocol="tcp" portid="22">'
            f'<state state="open"/><service name="ssh" product="{falso}" method="probed"/></port></ports>'
            '</host><runstats><finished/><hosts up="1" total="1"/></runstats></nmaprun>'
        )
        r = ler(scan_salvo.converter(xml))
        self.assertEqual(list(por_servico.portas_por_maquina(r)), [A])
        self.assertNotIn("8.8.8.8", " ".join(c for _, c, _ in r["proximos"]))

    def test_titulo_de_pagina_nao_e_versao_do_servidor(self):
        linhas = "80/tcp open http\n|_http-title: Apache httpd 2.4.49"
        r = ler(scan(f"nmap -sC {A}", maquina(A, linhas=linhas)))
        self.assertEqual(p.falhas_famosas(p.versoes_dos_servicos(r)), [])

    def test_relatorio_adulterado_nao_escolhe_o_alvo(self):
        for comando, pode in (
            ("masscan 0.0.0.0/0 -p80 --rate 1000", False),
            ("sudo nmap -p- 8.8.8.0/24", False),
            (f"nmap -sV {A} 8.8.8.8", False),
            (f"nmap -sV {A}", True),
            (f"nmap -sV {REDE}", True),
            (f"curl -sI http://{A}/", True),
        ):
            with self.subTest(comando):
                self.assertEqual(reteste.Ponto(A, "x", 1, "", comando).da_para_copiar, pode)


class Verdade(unittest.TestCase):
    """O que estava errado para quem é da área."""

    def test_samba_462_nao_e_versao(self):
        linha = "445/tcp open netbios-ssn Samba smbd 4.6.2"
        r = ler(scan(f"nmap -sV {A}", maquina(A, linhas=linha)))
        self.assertEqual((r["versoes"], p.falhas_famosas(p.versoes_dos_servicos(r))), ([], []))
        self.assertIn("quando não sabe a versão", p.portas(r)[0][0].texto)
        self.assertTrue(p.falhas_famosas([v("Samba", "4.6.2")]))  # dito por outra ferramenta, vale

    def test_o_pn_continua_nos_proximos(self):
        nada = f"Nmap scan report for {A}\nHost is up.\nAll 1000 scanned ports on {A} are in ignored states."
        nada += "\nNot shown: 1000 filtered tcp ports (no-response)\n"
        r = ler(scan(f"nmap -Pn {A}", nada))
        progresso.avisar_cobertura(r)
        comandos = [c for _, c, _ in r["proximos"]] + [b["comando"] for b in r["blocos"] if b.get("comando")]
        comandos = [c for c in comandos if " install " not in c]  # sem nmap, ele ensina a instalar
        self.assertTrue(comandos)
        for comando in comandos:
            self.assertIn(" -Pn ", comando)

    def test_docker_vem_primeiro_e_o_comando_e_dele(self):
        docker = maquina(A, linhas="2375/tcp open docker Docker 20.10.7")
        windows = maquina(
            B, linhas="80/tcp open http\n445/tcp open microsoft-ds\n3389/tcp open ms-wbt-server"
        )
        r = ler(scan(f"nmap -sV {REDE}", windows, docker))
        self.assertEqual(p.maquinas(r)[0].nome, A)
        muitas = maquina(A, linhas="22/tcp open ssh\n80/tcp open http\n81/tcp open x\n82/tcp open y")
        r = ler(scan(f"nmap {REDE}", muitas, windows))
        p.comecar_pela_primeira(r)
        self.assertEqual(p.maquinas(r)[0].nome, B)
        self.assertIn(B, r["proximos"][0][1])

    def test_a_falha_mais_grave_primeiro(self):
        achadas = p.falhas_famosas([v("Apache", "2.4.6", True), v("Apache", "2.4.50")])
        self.assertEqual(achadas[0].programa, "Apache 2.4.50")
        self.assertTrue(p.falhas_famosas([v("ProFTPD", "1.3.5rc3")]))

    def test_controlador_de_dominio(self):
        linhas = "88/tcp open kerberos-sec\n135/tcp open msrpc\n389/tcp open ldap\n445/tcp open microsoft-ds"
        linhas += (
            "\n3389/tcp open ms-wbt-server Microsoft Terminal Services\n5985/tcp open http Microsoft HTTPAPI"
        )
        linhas += "\nService Info: Host: DC1; OS: Windows; CPE: cpe:/o:microsoft:windows"
        r = ler(scan(f"nmap -sV {A}", maquina(A, linhas=linhas)))
        self.assertIn("Parece: Controlador de domínio Windows", [b["titulo"] for b in r["blocos"]])
        self.assertNotIn("5985", " ".join(c for _, c, _ in r["proximos"]))

    def test_http_que_nao_e_site(self):
        linhas = "593/tcp open ncacn_http Microsoft Windows RPC over HTTP 1.0\n6443/tcp open ssl/http Golang"
        r = ler(scan(f"nmap -sV {A}", maquina(A, linhas=linhas)))
        self.assertNotIn(":593", " ".join(c for _, c, _ in r["proximos"]))
        self.assertIn("Kubernetes", p.portas(r)[0][1].titulo)


@unittest.skipUnless(TEM_TELA, "precisa de tela e do GTK")
class Tela(unittest.TestCase):
    """O que aparece sem nenhum clique."""

    def setUp(self):
        troca = mock.patch.object(config, "CFG", Path(__file__).parent / "nao-existe.json")
        troca.start()
        self.addCleanup(troca.stop)
        self.b = Balao(mock.Mock(**{"altura_livre.return_value": 800}))
        self.addCleanup(self.b.destroy)

    def pecas(self, tipo, w=None):
        w = w or self.b
        filhos = w.get_children() if isinstance(w, Gtk.Container) else []
        if not w.get_visible() and w is not self.b:
            return []
        return [w] * isinstance(w, tipo) + [x for f in filhos for x in self.pecas(tipo, f)]

    def textos(self):
        return "\n".join(x.get_text() for x in self.pecas(Gtk.Label))

    def clicar(self, comeco):
        nomes = [(x.get_accessible().get_name() or x.get_label() or "", x) for x in self.pecas(Gtk.Button)]
        next(x for nome, x in nomes if nome.startswith(comeco)).clicked()

    def test_exemplo_sem_guardar_nada(self):
        self.b.investigacao = mock.Mock(itens=[], nome="x", marcados=set())
        with mock.patch.object(self.b, "mostrar_curiosidades") as internet:
            self.b.mostrar(p.EXEMPLO, ler(p.EXEMPLO))
        for trecho in ("Nada foi escaneado", "Há um site aqui", "Apache 2.4.49 pode ter falha grave"):
            self.assertIn(trecho, self.textos())
        internet.assert_not_called()
        self.b.investigacao.acrescentar.assert_not_called()

    def test_ver_as_falhas_abre_a_aba_sem_consultar(self):
        with mock.patch("falhas.consultar") as consulta:
            self.b.mostrar(p.EXEMPLO, ler(p.EXEMPLO))
            self.clicar("Ver as falhas")
        self.assertIn("Consultar na internet", " ".join(x.get_label() or "" for x in self.pecas(Gtk.Button)))
        consulta.assert_not_called()

    def test_pergunta(self):
        texto = "o que é porta"
        self.b.mostrar(texto, ler(texto))
        self.assertIn("65.535", self.textos())
        with mock.patch.object(self.b, "explicar_texto") as explicar:
            self.clicar("Serviço")
        explicar.assert_called_once_with("o que é serviço")

    def test_comeco_tem_um_caminho_so(self):
        self.b.boas_vindas()
        self.assertIn("Ver um exemplo", " ".join(x.get_label() or "" for x in self.pecas(Gtk.Button)))
        self.assertNotIn("Comparar dois scans", self.textos())
        self.clicar("Mais")
        self.assertIn("Comparar dois scans", self.textos())


if __name__ == "__main__":
    unittest.main()
