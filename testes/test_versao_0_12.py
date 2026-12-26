"""Testes da versão 0.12: scan salvo, terminal, segredos, seleção incompleta e aviso de versão nova."""

import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import atualizacao
import base  # noqa: F401  (prepara o caminho do código)
import comparar
import linha
import scan_salvo
import segredos
from base import ver

XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<!-- Nmap 7.993 scan initiated -->
<nmaprun scanner="nmap" args="nmap -sV -sC -oX a.xml 192.168.56.5" start="1798204544" version="7.993">
<host><status state="up" reason="syn-ack"/><address addr="192.168.56.5" addrtype="ipv4"/>
<address addr="08:00:27:00:00:01" addrtype="mac" vendor="Oracle"/>
<hostnames><hostname name="lab.test" type="PTR"/></hostnames>
<ports><extraports state="closed" count="997"><extrareasons reason="reset" count="997" proto="tcp"/></extraports>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="2.3.4" method="probed"/><script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)&#xa;linha 2"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" product="Apache httpd" version="2.4.49" extrainfo="(Unix)" tunnel="ssl" method="probed"/></port>
<port protocol="tcp" portid="9999"><state state="open"/><service name="abyss" servicefp="SF-Port" method="table"/></port>
</ports></host>
<runstats><finished elapsed="11.34"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>"""
GREP = """# Nmap 7.993 scan initiated Fri Dec 25 13:15:44 2026 as: nmap -sV -oG a.gnmap 192.168.56.5
Host: 192.168.56.5 (lab.test)\tStatus: Up
Host: 192.168.56.5 (lab.test)\tPorts: 22/open/tcp//ssh//OpenSSH 9.6p1 Debian 3 (protocol 2.0)/, 443/open/tcp//ssl|http//Apache httpd 2.4.49 ((Unix))/, 81/closed/tcp//hosts2-ns///\tIgnored State: closed (997)
# Nmap done at Fri Dec 25 13:15:55 2026 -- 1 IP address (1 host up) scanned in 11.34 seconds"""


class ScanSalvo(unittest.TestCase):
    """Arquivos -oX, -oG e -oN viram o texto que o nmap mostra na tela."""

    def test_xml(self):
        t = scan_salvo.converter(XML)
        for linha_esperada in (
            "Nmap scan report for lab.test (192.168.56.5)",
            "Not shown: 997 closed tcp ports (reset)",
            "21/tcp open ftp vsftpd 2.3.4",
            "| ftp-anon: Anonymous FTP login allowed (FTP code 230)",
            "|_linha 2",
            "443/tcp open ssl/http Apache httpd 2.4.49 ((Unix))",
            "9999/tcp open abyss?",
            "MAC Address: 08:00:27:00:00:01 (Oracle)",
            "Nmap done: 1 IP address (1 host up) scanned in 11.34 seconds",
        ):
            self.assertIn(linha_esperada, t.split("\n"))
        r, _ = ver(XML)
        self.assertEqual([v["nome"] for v in r["versoes"]], ["Apache", "vsftpd"])
        self.assertIn("FTP aberto sem senha (porta 21)", [b["titulo"] for b in r["blocos"]])
        self.assertEqual(r["desconhecidas"], [])

    def test_grepavel(self):
        t = scan_salvo.converter(GREP)
        self.assertTrue(t.startswith("Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-25 13:15\n"))
        self.assertIn("443/tcp open ssl/http Apache httpd 2.4.49 ((Unix))", t)
        r, _ = ver(GREP)
        self.assertEqual(r["resumo"], "2 portas abertas (22, 443) e 1 porta fechada (81).")
        self.assertEqual(r["ips_internos"], ["192.168.56.5"])

    def test_xml_cortado_ou_so_um_pedaco(self):
        r, _ = ver(XML[: XML.index('<port protocol="tcp" portid="9999"')])
        titulos = [b["titulo"] for b in r["blocos"]]
        self.assertIn("21/tcp  open", titulos)
        self.assertIn("Scan incompleto", titulos)
        pedaco = XML[XML.index("<host>") : XML.index("<runstats>")]
        self.assertIn("21/tcp open ftp", scan_salvo.converter(pedaco))

    def test_xml_malicioso_nao_e_aberto(self):
        bomba = XML.replace("<!DOCTYPE nmaprun>", '<!DOCTYPE n [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]>')
        self.assertEqual(scan_salvo.converter(bomba), bomba)

    def test_comparar_dois_arquivos(self):
        memoria = comparar.Memoria()
        memoria.registrar(
            scan_salvo.converter(GREP.replace("22/open", "22/closed").replace("13:15:44", "13:01:00"))
        )
        self.assertIn("22/tcp", memoria.registrar(scan_salvo.converter(GREP))["texto"])

    def test_arquivos_que_nao_servem(self):
        with tempfile.TemporaryDirectory() as pasta:
            foto = Path(pasta) / "foto.png"
            foto.write_bytes(b"\x89PNG\0\0")
            for caminho in (foto, Path(pasta), Path(pasta) / "nao_existe.xml"):
                with self.assertRaises(scan_salvo.FalhaArquivo):
                    scan_salvo.abrir(caminho)

    def test_outros_textos_nao_mudam(self):
        for texto in ("nmap -sV 10.0.0.1", "Host: a.test", "<html><host>", "# comentário"):
            self.assertEqual(scan_salvo.converter(texto), texto)


class Terminal(unittest.TestCase):
    """O comando reconta, sem janela."""

    def rodar(self, *argumentos, entrada=None):
        """Roda o comando. Devolve (código de saída, o que foi impresso)."""
        tela, erro = io.StringIO(), io.StringIO()
        teclado = io.StringIO(entrada or "")
        teclado.isatty = lambda: entrada is None
        with mock.patch("sys.stdout", tela), mock.patch("sys.stderr", erro), mock.patch("sys.stdin", teclado):
            codigo = linha.main(list(argumentos))
        return codigo, tela.getvalue() + erro.getvalue()

    def test_comando_com_e_sem_aspas(self):
        for argumentos in (["nmap -sv 192.168.56.5"], ["nmap", "-sv", "192.168.56.5"]):
            codigo, saida = self.rodar(*argumentos)
            self.assertEqual(codigo, 0)
            self.assertIn("    nmap -sV 192.168.56.5\n", saida)

    def test_arquivo_e_entrada(self):
        with tempfile.TemporaryDirectory() as pasta:
            arquivo = Path(pasta) / "scan.xml"
            arquivo.write_text(XML)
            self.assertIn("21/tcp     open           vsftpd 2.3.4", self.rodar(str(arquivo))[1])
        self.assertIn("2 portas abertas", self.rodar(entrada=GREP)[1])

    def test_erros_e_ajuda(self):
        self.assertEqual(self.rodar("sumiu.xml")[0], 1)
        self.assertEqual(self.rodar(entrada=" \n")[0], 1)
        self.assertIn("Como usar", self.rodar()[1])
        self.assertIn("Reconta ", self.rodar("--versao")[1])

    def test_codigo_escondido_nao_chega_ao_terminal(self):
        texto = (
            "Nmap scan report for 10.0.0.5\n80/tcp open http \x1b]0;invadido\x07Apache httpd 2.4.49\x9b31m"
        )
        saida = linha.explicar(texto, tudo=True)
        self.assertFalse([c for c in saida if ord(c) < 32 and c != "\n" or 127 <= ord(c) < 160])

    def test_comando_longo_nao_quebra(self):
        alvo = "a" * 60 + ".test"
        self.assertIn(f"    nmap -sV {alvo}\n", linha.explicar(f"nmap -sv {alvo}", largura=40))


class Segredos(unittest.TestCase):
    """Senhas e chaves somem do texto, e o resto continua sendo explicado."""

    def test_esconde(self):
        for texto, segredo in {
            "gsk_" + "a1B2" * 8: "a1B2",
            "senha=abc12345": "abc12345",
            "password: 'gato#123'": "gato#123",
            '"api_key": "k9f8d7s6"': "k9f8d7s6",
            "shodan:\n    key: ABCDEF1234567890": "ABCDEF1234567890",
            "https://ana:segredo1@a.test/": "segredo1",
            "root:$6$sal$hashhash:19000:0": "hashhash",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1r\n": "b3BlbnNzaC1r",
        }.items():
            with self.subTest(texto):
                novo, achados = segredos.esconder(texto)
                self.assertNotIn(segredo, novo)
                self.assertTrue(achados)

    def test_nao_atrapalha_o_resto(self):
        for texto in (
            GREP,
            XML,
            "nmap --script-args user=ana 10.0.0.1",
            "    key: SUA_CHAVE",
            "| ssh-hostkey: \n|   256 aa:bb:cc (ED25519)",
            "[!] Missing API key for Shodan.",
            "[DBG] Cannot use the shodan source because there was no API key/secret defined for it.",
            "Public Key type: rsa",
        ):
            with self.subTest(texto[:30]):
                self.assertEqual(segredos.esconder(texto), (texto, []))

    def test_no_terminal(self):
        saida = linha.explicar("nmap --script-args ftp.password=abc12345 -sV 192.168.56.5")
        self.assertNotIn("abc12345", saida)
        self.assertIn("Escondi uma senha ou chave", saida)
        self.assertIn("-sV", saida)


class SelecaoIncompleta(unittest.TestCase):
    """Quando falta uma linha, o Reconta diz qual."""

    def test_falta_o_ip(self):
        self.assertIn("dica:Seleção incompleta", ver("80/tcp open http")[1])
        for texto in ("Nmap scan report for 10.0.0.5\n80/tcp open http", "$ nmap 10.0.0.5\n80/tcp open http"):
            self.assertNotIn("dica:", ver(texto)[1])

    def test_falta_a_porta(self):
        self.assertIn("linha da porta", str(ver("|_http-title: Loja")[0]["blocos"]))
        self.assertNotIn("dica:", ver("Host script results:\n|_nbstat: NetBIOS name: LAB")[1])


class VersaoNova(unittest.TestCase):
    """O aviso de versão nova confere uma vez por dia e desconfia do que recebe."""

    def procurar(self, resposta, cfg=None):
        """Procura com uma resposta de exemplo. Devolve (resultado, preferências, vezes que baixou)."""
        cfg = {} if cfg is None else cfg
        baixar = mock.Mock(side_effect=resposta if isinstance(resposta, Exception) else None)
        baixar.return_value = resposta
        with (
            mock.patch("atualizacao.baixar", baixar),
            mock.patch("famosas.atualizar"),
            mock.patch("atualizacao.ler_cfg", lambda: cfg),
            mock.patch("atualizacao.gravar_cfg", lambda **novo: cfg.update(novo)),
        ):
            return atualizacao.procurar(), cfg, baixar.call_count

    def test_versao_maior(self):
        nova = {"versao": "99.1", "novidades": "x"}
        achada, cfg, _ = self.procurar(nova)
        self.assertEqual(achada, nova)
        self.assertEqual(self.procurar(nova, cfg)[::2], (nova, 0))  # no mesmo dia, não baixa de novo

    def test_sem_novidade_ou_resposta_estranha(self):
        for resposta in (
            {"versao": "0.9"},
            {"versao": "$(rm)"},
            {"versao": 99},
            [],
            "99.1",
            None,
            OSError("x"),
        ):
            with self.subTest(resposta):
                self.assertIsNone(self.procurar(resposta)[0])

    def test_readme_com_a_mesma_versao(self):
        readme = Path(__file__).resolve().parent.parent / "README.md"
        self.assertTrue(readme.read_text("utf-8").startswith(f"# Reconta, versão {atualizacao.VERSAO}\n"))

    def test_desligado(self):
        self.assertEqual(self.procurar({"versao": "99.1"}, {"avisar_versao": False})[2], 0)

    def test_comando_de_atualizar(self):
        with tempfile.TemporaryDirectory(prefix="pasta com espaço ") as pasta:
            origem = Path(pasta) / "origem.txt"
            origem.write_text(pasta + "\n")
            with mock.patch("atualizacao.ORIGEM", origem):
                self.assertIn("git clone", atualizacao.comando())
                (Path(pasta) / ".git").mkdir()
                self.assertTrue(atualizacao.comando().startswith(f"cd '{pasta}' && git pull"))


if __name__ == "__main__":
    unittest.main()
