"""Testes de segurança: o que roda, o que sai do computador e textos estranhos."""

import os
import random
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import ia
import manual
from base import LAB, ver
from comum import FERRAMENTAS
from motor import explicar


class Manual(unittest.TestCase):
    """Leitura da ajuda instalada."""

    AJUDA = (
        "OPCOES:\n  -sS/sT/sA: TCP SYN/Connect()/ACK scans\n  -p <portas>: Only scan specified ports\n    Ex:"
        " -p22\n  -D <d1,d2>: Cloak a scan\n" + "".join(f"  --op{i}: texto {i}\n" for i in range(9))
    )

    def test_usa_manual_e_avisa_mudanca(self):
        with (
            mock.patch.dict(manual._textos, {"nmap": self.AJUDA}),
            mock.patch.dict(manual._opcoes, clear=True),
        ):
            r, t = ver("nmap -D 1.2.3.4 192.168.56.101")
            self.assertIn("Cloak a scan", str(r["blocos"]))
            self.assertTrue(r["lacuna"])
            self.assertNotIn("internet", t)  # 1.2.3.4 é valor de -D, não alvo
            self.assertIn("parte:-D 1.2.3.4", t)
            self.assertIn("Conferi só uma parte", t)
            self.assertIn("-O pode ter mudado", ver("nmap -O 192.168.56.101")[1])
            self.assertNotIn("-sT pode ter mudado", ver("nmap -sT 192.168.56.101")[1])
        manual._opcoes.clear()

    def test_sem_ferramenta(self):
        with (
            mock.patch("shutil.which", return_value=None),
            mock.patch.dict(manual._textos, clear=True),
            mock.patch.dict(manual._opcoes, clear=True),
        ):
            r, t = ver("subfinder -d example.com -novidade")
            self.assertIn("subfinder não está instalado", t)
            self.assertNotIn("pode ter mudado", t)
        manual._opcoes.clear()

    def test_nunca_roda_o_comando_do_usuario(self):
        rodados = []

        def falso(args, **k):
            rodados.append(args[1:])
            raise OSError

        with (
            mock.patch("subprocess.run", falso),
            mock.patch("shutil.which", return_value="/usr/bin/x"),
            mock.patch.dict(manual._textos, clear=True),
            mock.patch.dict(manual._opcoes, clear=True),
        ):
            for c in (
                "nmap -sV 10.0.0.1; touch /tmp/x",
                "whatweb http://a.com -novo",
                "subfinder -d a.com | sh",
                "dig a.com +xyz",
                "whois a.com -Z",
                "theHarvester -d a.com -Z",
            ):
                explicar(c)
        manual._opcoes.clear()
        permitidos = [f["ajuda"][1:] for f in FERRAMENTAS.values()] + [["-j", "-4", "addr"]]
        self.assertTrue(rodados and all(a in permitidos for a in rodados), rodados)


class Privacidade(unittest.TestCase):
    """Dados pessoais e chave da IA."""

    TEXTO = """┌──(maria㉿kali)-[~]
└─$ nmap -sV 192.168.56.101 cliente.com.br
Nmap scan report for intranet.cliente.com.br (200.147.3.157)
22/tcp open ssh OpenSSH 7.2p2
80/tcp open http Apache httpd 2.4.49
MAC Address: 08:00:27:AB:CD:EF (Oracle)
-dcliente.com.br joao.silva@cliente.com.br fe80::a00:27ff:fe4e:66a1 /home/maria/x.txt 192.168.56.101"""

    def test_esconde_e_revela(self):
        t, mapa = ia.esconder(self.TEXTO)
        for segredo in ("maria", "192.168.56", "200.147", "cliente", "joao", "08:00:27", "fe80", "a00:27"):
            self.assertNotIn(segredo, t)
        for fica in ("OpenSSH 7.2p2", "Apache httpd 2.4.49", "22/tcp", "x.txt"):
            self.assertIn(fica, t)
        self.assertEqual(t.count("IP_1"), 2)
        self.assertEqual(ia.revelar("Veja IP_1 e ip_1.", mapa), "Veja 192.168.56.101 e 192.168.56.101.")

    def test_muitos_ips_nao_se_misturam(self):
        t, mapa = ia.esconder(" ".join(f"10.0.0.{i}" for i in range(1, 13)))
        self.assertEqual(ia.revelar(t, mapa), " ".join(f"10.0.0.{i}" for i in range(1, 13)))

    def test_chave_e_registro(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.multiple(
                ia,
                PASTA_CFG=Path(d) / "c",
                ARQ_CHAVE=Path(d) / "c/k",
                PASTA_DADOS=Path(d) / "d",
                ARQ_FEEDBACK=Path(d) / "d/f",
            ):
                self.assertRaises(ia.FalhaIA, ia.gravar_chave, "senha123")
                ia.gravar_chave(" gsk_" + "a" * 40 + "\n")
                self.assertEqual(os.stat(ia.ARQ_CHAVE).st_mode & 0o777, 0o600)
                self.assertEqual(ia.ler_chave(), "gsk_" + "a" * 40)
                ia.nao_ajudou(self.TEXTO, "nmap")
                self.assertNotIn("cliente", ia.ARQ_FEEDBACK.read_text())
                ia.apagar_chave()
                self.assertIsNone(ia.ler_chave())


class NaoQuebra(unittest.TestCase):
    """Textos estranhos ou enormes não podem travar o programa."""

    def test_texto_aleatorio(self):
        rnd = random.Random(7)
        pedacos = [
            "nmap",
            "whois",
            "dig",
            "subfinder",
            "theHarvester",
            "whatweb",
            "host",
            "nslookup",
            "dnsrecon",
            "arp-scan",
            "wafw00f",
            "sslscan",
            "rustscan",
            "masscan",
            "httpx",
            "amass enum",
            "Open 1.1.1.1:80",
            "http://a.com [200] [",
            "[*] A a.com 1.1.1.1",
            "1.1.1.1 08:00:27:a6:b3:e6",
            "SSL/TLS Protocols:",
            "Not valid after: Jan 99 1:1:1 0000 GMT",
            "Server: a",
            "-T5",
            "-p-",
            "/99",
            "-p",
            "-d",
            "-a",
            "-t",
            "--script=",
            "=",
            "'",
            '"',
            "|",
            ">",
            "<",
            "$",
            "#",
            "\n",
            "\\\n",
            "192.168.1.1",
            "999.1.1.1",
            "1.2.3",
            "a.com",
            "http://",
            "80/tcp open http",
            "[200 OK]",
            "IP[1.2.3.999]",
            "Nmap scan report for",
            "IN A 1.2.3.999",
            "a.com. 1 IN A 300.1.1.1",
            "[INF] Found 0 subdomains for x",
            "domain:",
            "status: ",
            "é",
            "㉿",
            "\x1b[1m",
            "\x00",
            "+short",
            "@",
            "-",
            "--",
            "/",
            "*",
        ]
        for _ in range(4000):
            t = " ".join(rnd.choice(pedacos) for _ in range(rnd.randint(1, 14)))
            try:
                r = explicar(t, LAB)
                ia.esconder(t)
            except Exception as e:
                self.fail(f"{t!r}: {type(e).__name__}: {e}")
            self.assertTrue(r["blocos"] or r["versoes"] or not re.sub(r"\x1b\[1m|[\x00\s]", "", t), repr(t))

    def test_texto_enorme_e_rapido(self):

        for t in (
            "a" * 200000,
            "a." * 60000,
            "nmap " + "-p " * 50000,
            "[" * 50000,
            "80/tcp open http\n" * 5000,
            "http://a [200 OK] " + "A[" * 9000,
            "0:" * 9000,
            "a-" * 9000,
            "domain: " * 9000,
        ):
            ini = time.time()
            explicar(t, LAB)
            ia.esconder(t[:20000])
            self.assertLess(time.time() - ini, 3, t[:20])
