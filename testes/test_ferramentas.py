"""Testes das outras ferramentas."""

import unittest

from base import ver


class OutrasFerramentas(unittest.TestCase):
    """Comandos e resultados das outras ferramentas."""

    def test_niveis(self):
        for cmd, nivel in {
            "whois example.com": "passivo",
            "dig MX example.com": "leve",
            "dig @ns1.example.com example.com AXFR": "ativo",
            "dig -t axfr example.com": "ativo",
            "subfinder -d example.com -silent": "passivo",
            "subfinder -d example.com -nW": "leve",
            "theHarvester -d example.com -b crtsh": "passivo",
            "theHarvester -d example.com -b crtsh -c": "ativo",
            "theharvester -d a.com -b all": "passivo",
            "whatweb example.com": "leve",
            "whatweb -a 3 http://192.168.56.101": "ativo",
            "whatweb --aggression=4 example.com": "ativo",
            "whatweb -a3 example.com": "ativo",
            "sudo whatweb -v example.com": "leve",
        }.items():
            with self.subTest(cmd):
                r, t = ver(cmd)
                self.assertEqual(r["nivel"], nivel)
                self.assertNotIn("erro:", t)
                self.assertTrue(r["defesa"])

    def test_erros(self):
        for cmd, erro in {
            "subfinder example.com": "ficou solto",
            "subfinder -d": "Faltou o valor",
            "whois": "Faltou o alvo",
            "whois http://example.com/": "não aceita http",
            "subfinder -d 192.168.56.101": "não um IP",
            "whatweb": "Faltou o alvo",
            "whois <dominio>": "Troque pelo alvo",
            "whois exemplo": "Domínio incompleto",
            "theHarvester -b crtsh": "Faltou o alvo",
            "whatweb http://192.168.56.300": "escrito errado",
            "subfinder –d example.com": "traço está errado",
        }.items():
            with self.subTest(cmd):
                self.assertRegex(ver(cmd)[1], f"erro:[^/]*{erro}")

    def test_informacoes(self):
        self.assertIn("IP de rede interna", ver("whois 192.168.56.101")[1])
        self.assertIn("Tire o www", ver("whois www.example.com")[1])
        self.assertIn("Transferência de zona", ver("dig axfr example.com")[1])
        self.assertNotIn("erro:", ver("dig -x 8.8.8.8 +short")[1])
        self.assertNotIn("erro:", ver("whatweb http://192.168.56.101:8080/loja")[1])

    def test_whois(self):
        r, t = ver(
            "domain:      exemplo.com.br\nowner:       Empresa Exemplo\nnserver:     a.dns.br\ncreated:    "
            " 19990415 #162310\nexpires:     20270415\nstatus:      published"
        )
        self.assertEqual(r["ferramenta"], "whois")
        self.assertIn("Criado em: 15/04/1999", r["blocos"][0]["texto"])
        self.assertIn(("Procurar subdomínios", "subfinder -d exemplo.com.br", "passivo"), r["proximos"])
        r, t = ver(
            "   Domain Name: EXAMPLE.COM\n   Registry Expiry Date: 2027-08-13T04:00:00Z\n   Domain Status:"
            " clientTransferProhibited https://icann.org/epp\n   Name Server: A.IANA-SERVERS.NET"
        )
        self.assertIn("13/08/2027", r["blocos"][0]["texto"])
        self.assertIn("clientTransferProhibited", t)
        self.assertIn("Domínio não encontrado", ver('No match for "NAOEXISTE123.COM".')[1])

    def test_nomes(self):
        r, t = ver("www.example.com\nvpn.example.com\ndev-api.example.com")
        self.assertIn("3 nomes encontrados", t)
        self.assertIn("Nomes que dão pistas", t)
        r, t = ver(
            "[*] Target: example.com\n[!] Source shodan skipped: missing credentials.\n[*] Emails found:"
            " 1\n----------------------\njoao@example.com\n[*] Hosts found:"
            " 1\n---------------------\nwww.example.com:93.184.216.34"
        )
        self.assertIn("1 e-mail(s)", t)
        self.assertIn("Fontes puladas", t)
        self.assertNotIn("joao", str(r["blocos"]))

    def test_harvester_real_do_kali(self):
        r, t = ver(
            "[*] Target: example.com\n[*] Searching CRTsh.\n[*] No IPs found.\n[*] No emails found.\n[*] No"
            " people found.\n[*] No hosts found."
        )
        self.assertEqual(r["ferramenta"], "theHarvester")
        self.assertIn("Não encontrei IPs, e-mails, pessoas nem subdomínios", t)
        self.assertEqual(len(r["blocos"]), 1)
        self.assertEqual(r["desconhecidas"], [])
        self.assertNotIn("erro:", ver("theHarvester -d example.com -b crtsh -e 1.1.1.1")[1])

    def test_whatweb_lento_no_kali(self):
        r, t = ver("ERROR Opening: http://10.0.2.15:8080 - execution expired")
        self.assertEqual(r["ferramenta"], "whatweb")
        self.assertIn("o próprio whatweb também pode estar lento", r["blocos"][0]["texto"])
        self.assertEqual(r["proximos"][0][1], "curl -I -m 10 http://10.0.2.15:8080")
        self.assertEqual(ver("ERROR Opening: http://a.com/$(id) - execution expired")[0]["proximos"], [])

    def test_whatweb(self):
        r, t = ver(
            "http://192.168.56.101 [200 OK] Apache[2.2.8], Country[RESERVED][ZZ], HTTPServer[Ubuntu"
            " Linux][Apache/2.2.8 (Ubuntu) DAV/2], IP[192.168.56.101], PHP[5.2.4-2ubuntu5.10],"
            " Title[Metasploitable2 - Linux, teste]"
        )
        self.assertEqual(
            [(v["nome"], v["versao"], v["distro"]) for v in r["versoes"]],
            [("Apache", "2.2.8", True), ("PHP", "5.2.4", True)],
        )
        self.assertIn("Title Metasploitable2 - Linux, teste", str(r["blocos"]))

    def test_dig(self):
        self.assertIn("Transferência recusada", ver("; <<>> DiG 9.18 <<>> axfr a.com\n; Transfer failed.")[1])
        self.assertIn(
            "Sem resposta do DNS",
            ver(";; communications error to 1.2.3.4#53: timed out\n;; no servers could be reached")[1],
        )

    def test_varios_comandos(self):
        r, t = ver(
            "$ whois 8.8.8.8\nNetRange: 8.8.8.0 - 8.8.8.255\nOrgName: Google LLC\n$ nmap -sn"
            " 192.168.56.0/24\nNmap scan report for 192.168.56.101\nHost is up (0.0002s latency)."
        )
        self.assertEqual(r["nivel"], "ativo")
        self.assertIn("O que o registro mostra", t)
        self.assertIn("A máquina está ligada", t)

    def test_duvidas(self):
        for d, esperado in {
            "quem é o dono de um domínio?": "quem registrou",
            "como achar subdomínios": "Procurar subdomínios",
            "o que é whois?": "sugestao:whois",
            "o que faz -d no subfinder": "parte:-d",
            "quais tecnologias o site usa": "tecnologias de um site",
        }.items():
            with self.subTest(d):
                self.assertIn(esperado, ver(d)[1])
