"""Testes do que aparece no balão: dúvidas, resumo, correção, sugestões e falhas."""

import re
import unittest

from base import META, ver
from comum import BASE


class Duvidas(unittest.TestCase):
    """Dúvidas escritas em português."""

    def test_duvidas(self):
        self.assertIn("porta:filtered", ver("o que é filtered?")[1])
        self.assertIn("parte:-sV", ver("o que faz -sV")[1])
        self.assertIn("sugestao:Ver quais máquinas", ver("quais máquinas estão ligadas na rede?")[1])
        self.assertIn("sugestao:Descobrir programas", ver("como descobrir a versão do serviço")[1])


class Corrigido(unittest.TestCase):
    """Comando corrigido, pronto para copiar."""

    def test_corrige(self):
        for ruim, bom in {
            "nmap –sV 192.168.56.101": "nmap -sV 192.168.56.101",
            "nmap -sv 192.168.56.101": "nmap -sV 192.168.56.101",
            "nmap -sn -p 80 192.168.56.101": "nmap -p 80 192.168.56.101",
            "sudo nmap -sn -sV 192.168.56.101": "sudo nmap -sV 192.168.56.101",
            "nmap http://lab.local/": "nmap lab.local",
            "whois http://example.com/x": "whois example.com",
            "subfinder example.com -silent": "subfinder -d example.com -silent",
            "theHarvester -b crtsh example.com": "theHarvester -b crtsh -d example.com",
        }.items():
            with self.subTest(ruim):
                self.assertEqual((ver(ruim)[0]["corrigido"] or {}).get("comando"), bom)

    def test_nao_inventa(self):
        for cmd in (
            "nmap -sV",
            "nmap 192.168.56.256",
            "nmap -sn -p 80 192.168.56.256",
            "nmap -sV <alvo>",
            "nmap -iR 5 -sv",
            "nmap -sv --script exploit 192.168.56.101",
            "nmap -sv 192.168.56.101; reboot",
            "nmap -sv $(id)",
            "nmap -sv 'a",
            "nmap -sV 192.168.56.101",
            "whois exemplo",
        ):
            with self.subTest(cmd):
                self.assertIsNone(ver(cmd)[0]["corrigido"])


class FalhasEmPortugues(unittest.TestCase):
    """Textos das falhas conhecidas."""

    def test_textos(self):
        self.assertGreaterEqual(len(BASE["falhas"]), 27)
        for cve, f in BASE["falhas"].items():
            self.assertRegex(cve, r"^CVE-\d{4}-\d{4,}$")
            self.assertTrue(
                f["resumo"].endswith(".") and set(f) <= {"resumo", "condicao", "correcao", "so_em"}, cve
            )


class Resumo(unittest.TestCase):
    """Frase curta no topo do balão."""

    def test_resumos(self):
        for texto, esperado in {
            "Nmap scan report for 10.0.2.15\nHost is up.\n22/tcp filtered ssh\n8080/tcp open http": (
                "1 porta aberta (8080) e 1 porta sem resposta clara (22)."
            ),
            "21/tcp open ftp\n22/tcp open ssh\n443/tcp closed https": (
                "2 portas abertas (21, 22) e 1 porta fechada (443)."
            ),
            "Note: Host seems down. If it is really up": "O host parece desligado.",
            "Nmap scan report for 10.0.0.1\nHost is up.\nNmap scan report for 10.0.0.2\nHost is up.": (
                "2 máquinas responderam."
            ),
            "nmap -sn -p 80 192.168.56.256": "O comando tem 2 problemas para corrigir.",
            "nmap -sV 192.168.56.101": "",
            "example.com. 80 IN A 1.1.1.1\nexample.com. 80 IN A 1.0.0.1\nexample.com. 80 IN A 1.0.0.2": (
                "example.com aponta para 1.1.1.1, 1.0.0.1 e mais 1."
            ),
            "   Domain Name: EXAMPLE.COM\n   Registry Expiry Date: 2027-08-13T04:00:00Z": (
                "EXAMPLE.COM, vence em 13/08/2027."
            ),
            "http://a.com [200 OK] Apache[2.4.49], PHP[7.4.3], Title[x]": (
                "O site respondeu com o código 200. Usa Apache 2.4.49, PHP 7.4.3."
            ),
            "www.a.com\nvpn.a.com": "2 nomes em fontes públicas.",
            "ERROR Opening: http://10.0.2.15:8080 - execution expired": (
                "O whatweb não conseguiu abrir o site."
            ),
            "o que é filtered": "",
        }.items():
            with self.subTest(texto[:40]):
                self.assertEqual(ver(texto)[0]["resumo"], esperado)


class ProximoComando(unittest.TestCase):
    """Sugestão do próximo comando."""

    def test_nmap(self):
        r, _ = ver(
            "Nmap scan report for 192.168.56.101\nHost is up.\n22/tcp open ssh\n80/tcp open http\n443/tcp"
            " closed https"
        )
        self.assertEqual(
            [p[1] for p in r["proximos"]],
            ["nmap -sV -p 22,80 192.168.56.101", "whatweb http://192.168.56.101"],
        )
        r, _ = ver(
            "$ nmap 192.168.56.77\nNote: Host seems down. If it is really up, but blocking our ping probes,"
            " try -Pn"
        )
        self.assertEqual(r["proximos"][0][1], "nmap -Pn --reason 192.168.56.77")
        r, _ = ver(
            "Nmap scan report for casa (192.168.56.5)\nHost is up.\n8443/tcp open ssl/http nginx 1.18.0"
        )
        self.assertEqual(r["proximos"][0][1], "whatweb https://192.168.56.5:8443")

    def test_so_filtered(self):
        base = (
            "Nmap scan report for 10.0.2.15\nHost is up.\n\nPORT     STATE    SERVICE    VERSION\n22/tcp  "
            " filtered ssh\n8080/tcp filtered http-proxy"
        )
        self.assertEqual([p[1] for p in ver(base)[0]["proximos"]], ["nmap --reason -p 22,8080 10.0.2.15"])
        self.assertNotIn("--reason", str(ver(base + "\n80/tcp open http")[0]["proximos"]))
        r, _ = ver(
            "Nmap scan report for 10.0.2.15\nHost is up, received user-set.\n\nPORT   STATE    SERVICE"
            " REASON\n22/tcp filtered ssh     no-response\n23/tcp filtered telnet  admin-prohibited ttl 64"
        )
        self.assertEqual(r["proximos"], [])  # já tem o motivo: não sugere de novo
        self.assertIn("Motivo (no-response): não veio resposta", str(r["blocos"]))
        self.assertNotIn("A opção --reason", str(r["blocos"]))
        self.assertIn("A opção --reason", str(ver(base)[0]["blocos"]))
        self.assertIn("Motivo (admin-prohibited): um firewall", str(r["blocos"]))
        self.assertEqual(r["desconhecidas"], [])
        self.assertEqual(ver("nmap --reason -p 22,8080 192.168.56.101")[0]["nivel"], "ativo")

    def test_nada_malicioso_vira_comando(self):
        for nome in ("$(reboot)", "a;reboot", "`id`", "-oN/etc/x", "a|sh", "x'y", 'x"y', "a&&b"):
            r, _ = ver(f"Nmap scan report for {nome}\nHost is up.\n80/tcp open http")
            self.assertEqual(r["proximos"], [], nome)
            r, _ = ver(f"domain: {nome}\nowner: x\nstatus: y")
            self.assertEqual(r["proximos"], [], nome)

    def test_so_reconhecimento(self):
        permitido = re.compile(
            r"(nmap (-sV|-p-|-Pn|\d)|whatweb |whois |dig |subfinder -d |httpx-toolkit -u )"
        )
        for t in (META, "www.example.com\nvpn.example.com"):
            for p in ver(t)[0]["proximos"]:
                self.assertRegex(p[1], permitido)
                self.assertNotIn("--script", p[1])
