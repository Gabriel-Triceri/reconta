"""Testes de host, nslookup, dnsrecon, arp-scan, wafw00f e sslscan, com saídas reais."""

import unittest

from base import ver

HOST = """Using domain server:
Name: 127.0.0.1
Address: 127.0.0.1#53
Aliases:

"""
NSLOOKUP = "Server:\t\t127.0.0.1\nAddress:\t127.0.0.1#53\n\n"
TLS = """Testing SSL server 10.0.2.15 on port 443 using SNI name 10.0.2.15
  SSL/TLS Protocols:
SSLv3     {velho}
TLSv1.2   enabled
TLSv1.2 {falha}vulnerable to heartbleed
Preferred TLSv1.2  256 bits  {cifra}
Subject:  lab.test
Issuer:   lab.test
Not valid after:  Jan 23 21:46:30 {ano} GMT"""


class ComandosNovos(unittest.TestCase):
    """Níveis de contato, erros e avisos dos comandos."""

    def test_niveis(self):
        for cmd, nivel in {
            "host example.com": "leve",
            "host -t mx example.com 1.1.1.1": "leve",
            "host -l example.com": "ativo",
            "nslookup -type=mx example.com 8.8.8.8": "leve",
            "nslookup": "leve",
            "dnsrecon -d example.com": "leve",
            "dnsrecon -d example.com -t axfr": "ativo",
            "dnsrecon -r 192.168.56.0/24": "leve",
            "sudo arp-scan --interface=eth0 192.168.56.0/24": "ativo",
            "sudo /usr/sbin/arp-scan -l": "ativo",
            "wafw00f http://192.168.56.101": "ativo",
            "sslscan 192.168.56.101:443": "ativo",
        }.items():
            with self.subTest(cmd):
                r, t = ver(cmd)
                self.assertEqual(r["nivel"], nivel)
                self.assertNotIn("erro:", t)
                self.assertTrue(r["defesa"])

    def test_erros_e_avisos(self):
        for cmd, esperado in {
            "dnsrecon example.com": "ficou solto",
            "dnsrecon -d 192.168.56.101": "não um IP",
            "arp-scan": "Faltou o alvo",
            "arp-scan -l": "Precisa de administrador",
            "host http://example.com": "não aceita http",
            "wafw00f http://192.168.56.101": "Envia pedidos parecidos com ataques",
            "sslscan example.com": "Este site é seu",
            "nslookup": "Modo interativo",
            "host example.com 1.1.1.1": "parte:1.1.1.1",
        }.items():
            with self.subTest(cmd):
                self.assertIn(esperado, ver(cmd)[1])
        self.assertNotIn("aviso:", ver("wafw00f -l")[1])

    def test_host_tambem_e_uma_palavra(self):
        self.assertEqual(ver("Host is up")[0]["ferramenta"], "nmap")
        self.assertIn("sugestao:host", ver("o que é host")[1])
        self.assertIn("host parece desligado", ver("host seems down?")[1])


class ResultadosNovos(unittest.TestCase):
    """Leitura das saídas reais."""

    def conferir(self, texto, ferramenta, resumo, *trechos):
        """Confere a ferramenta, o resumo, trechos da resposta e se não sobrou linha sem explicação."""
        r, _ = ver(texto)
        self.assertEqual((r["ferramenta"], r["resumo"]), (ferramenta, resumo))
        self.assertEqual(r["desconhecidas"], [])
        for trecho in trechos:
            self.assertIn(trecho, str(r["blocos"]))
        return r

    def test_host(self):
        r = self.conferir(
            HOST + "lab.test has address 1.1.1.1\nlab.test mail is handled by 10 mail.lab.test.",
            "host",
            "lab.test aponta para 1.1.1.1.",
            "MX 10 mail.lab.test",
        )
        self.assertEqual([p[1] for p in r["proximos"]], ["whatweb lab.test", "whois 1.1.1.1"])
        self.conferir(HOST + "Host x.lab.test not found: 3(NXDOMAIN)", "host", "Este nome não existe.")
        r, _ = ver("host -l lab.test\n" + HOST + "Host lab.test not found: 5(REFUSED)\n; Transfer failed.")
        self.assertEqual(r["ferramenta"], "host")
        self.assertIn("Transferência recusada", str(r["blocos"]))
        aberta = "host -l lab.test\nlab.test name server ns1.lab.test.\ndev.lab.test has address 1.1.1.1"
        self.assertIn("O DNS entrega a lista completa", ver(aberta)[1])

    def test_nslookup(self):
        self.conferir(
            NSLOOKUP
            + "Non-authoritative answer:\nName:\tlab.test\nAddress: 1.1.1.1\nName:\tlab.test\nAddress: 2606::1",
            "nslookup",
            "lab.test aponta para 1.1.1.1, 2606::1.",
            "AAAA 2606::1",
        )
        self.conferir(
            NSLOOKUP + "** server can't find x.lab.test: NXDOMAIN", "nslookup", "Este nome não existe."
        )
        self.conferir(
            NSLOOKUP + "lab.test\tmail exchanger = 10 mail.lab.test.",
            "nslookup",
            "Resposta: 10 mail.lab.test.",
        )

    def test_dnsrecon_formatos_antigo_e_novo(self):
        for prefixo in ("[*]", "2026-12-24T21:52:41.056207+0000 INFO"):
            with self.subTest(prefixo):
                linhas = (
                    "std: Performing General Enumeration against: lab.test...",
                    "\t NS ns1.lab.test 1.1.1.1",
                    "\t MX mail.lab.test 1.1.1.1",
                    "\t A lab.test 1.1.1.1",
                    "\t TXT lab.test v=spf1 mx -all",
                )
                r = self.conferir(
                    "\n".join(f"{prefixo} {x}" for x in linhas),
                    "dnsrecon",
                    "4 registros de DNS de lab.test.",
                    "NS ns1.lab.test (1.1.1.1)",
                )
                self.assertEqual(r["proximos"][0][1], "subfinder -d lab.test")
        r, _ = ver("[*] NS Servers found:\n[+] \t NS ns1.a.test 1.1.1.1\n[+] Zone Transfer was successful!!")
        self.assertIn("O servidor entregou a cópia da zona.", r["resumo"])
        self.assertNotIn("Servers", str(r["blocos"]))

    def test_arp_scan(self):
        r = self.conferir(
            "Interface: eth0, type: EN10MB, MAC: 08:00:27:00:00:09, IPv4: 192.168.56.10\n"
            "192.168.56.1\t0a:00:27:00:00:00\t(Unknown: locally administered)\n"
            "192.168.56.101\t08:00:27:a6:b3:e6\tPCS Systemtechnik GmbH",
            "arp-scan",
            "2 máquinas responderam.",
            "endereço físico virtual ou trocado",
        )
        self.assertEqual([p[1] for p in r["proximos"]], ["nmap 192.168.56.1", "nmap 192.168.56.101"])
        r, _ = ver("arp-scan -l\npcap_activate: eth0: You don't have permission to perform this capture")
        self.assertEqual(r["resumo"], "Faltou permissão de administrador.")

    def test_wafw00f(self):
        achou = "The site https://10.0.2.15 is behind Cloudflare (Cloudflare Inc.) WAF."
        self.conferir(achou, "wafw00f", "O site usa um WAF: Cloudflare.")
        self.conferir(
            "[-] No WAF detected by the generic detection", "wafw00f", "Nenhum WAF identificado.", "não prova"
        )
        self.conferir(
            "ERROR:wafw00f:Site a.test appears to be down", "wafw00f", "O wafw00f não conseguiu abrir o site."
        )

    def test_sslscan(self):
        ruim = TLS.format(velho="enabled", falha="", cifra="DES-CBC3-SHA", ano=2020)
        self.conferir(
            ruim,
            "sslscan",
            "Afetado pela falha Heartbleed. Aceita protocolos antigos: SSLv3.",
            "Cifras fracas aceitas",
            "o certificado venceu",
            "autoassinado",
        )
        bom = TLS.format(velho="disabled", falha="not ", cifra="ECDHE-RSA-AES256-GCM-SHA384", ano=2090)
        r = self.conferir(bom, "sslscan", "Só aceita protocolos atuais: TLSv1.2.", "Vale até: 23/01/2090")
        for ausente in ("Heartbleed", "Cifras fracas", "venceu"):
            self.assertNotIn(ausente, str(r["blocos"]))
