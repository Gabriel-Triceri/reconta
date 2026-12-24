"""Testes do motor. Rode com: python3 testes.py"""
import ipaddress
import os
import random
import re
import tempfile
import unittest
from unittest import mock

import ferramentas as fer
import ia
import manual
from motor import achar_versoes, explicar

LAB = [ipaddress.ip_interface("192.168.56.10/24")]


def ver(texto):
    r = explicar(texto, LAB)
    return r, " // ".join(f"{b['tipo']}:{b['titulo']}" for b in r["blocos"])


class Comandos(unittest.TestCase):
    def test_comando_certo(self):
        r, t = ver("nmap -sV -p 22,80 192.168.56.101")
        self.assertEqual(r["nivel"], "ativo")
        self.assertIn("parte:-p 22,80", t)
        self.assertIn("ok:", t)
        self.assertNotIn("erro:", t)

    def test_sem_alvo(self):
        self.assertIn("erro:Faltou o alvo", ver("nmap -sV")[1])
        r, _ = ver("nmap -p 192.168.56.101")
        self.assertIn("lido como se fosse a porta", r["blocos"][0]["texto"])

    def test_conflito(self):
        self.assertIn("erro:-sn não combina com -p", ver("nmap -sn -p 80 192.168.56.101")[1])

    def test_ip(self):
        self.assertIn("erro:Este IP está escrito errado", ver("nmap 192.168.56.256")[1])
        self.assertIn("fora da rede", ver("nmap 192.168.57.101")[1])
        self.assertIn("esta própria VM", ver("nmap 192.168.56.10")[1])
        self.assertIn("IP é da internet", ver("nmap 8.8.8.8")[1])
        self.assertIn("mesma rede", ver("nmap 192.168.56.1-50")[1])
        self.assertIn("não aceita http", ver("nmap http://site.com/")[1])

    def test_formas_juntas(self):
        _, t = ver("nmap -sSCV -T4 -p80 -oN saida.txt 192.168.56.101")
        for p in ("parte:-sS", "parte:-sC", "parte:-sV", "parte:-T4", "parte:-p80", "parte:-oN saida.txt"):
            self.assertIn(p, t)
        self.assertNotIn("erro:", t)
        self.assertIn("parte:-p-", ver("nmap -p- 192.168.56.101")[1])

    def test_traco_copiado(self):
        self.assertIn("erro:O traço está errado", ver("nmap –sV 192.168.56.101")[1])

    def test_maiuscula(self):
        self.assertIn("erro:-sv não existe", ver("nmap -sv 192.168.56.101")[1])

    def test_script_fora(self):
        self.assertIn("passa do reconhecimento", ver("nmap --script vuln 192.168.56.101")[1])
        self.assertIn("passa do reconhecimento", ver("nmap --script=default,exploit 192.168.56.101")[1])
        self.assertNotIn("passa do reconhecimento", ver("nmap --script http-title 192.168.56.101")[1])

    def test_exemplo_de_aula(self):
        self.assertIn("Troque pelo IP", ver("nmap -sV <alvo>")[1])
        self.assertIn("Troque pelo IP", ver("nmap -sV <ip do alvo>")[1])

    def test_prompt_do_kali(self):
        r, t = ver("┌──(kali㉿kali)-[~]\n└─$ sudo nmap -sS 192.168.56.101")
        self.assertIn("parte:-sS", t)
        self.assertEqual(r["desconhecidas"], [])

    def test_pipe_e_ajuda(self):
        self.assertIn("parte:| grep open", ver("nmap 192.168.56.101 | grep open")[1])
        self.assertIsNone(ver("nmap -h")[0]["nivel"])
        self.assertEqual(ver("nmap -sL 192.168.56.0/24")[0]["nivel"], "leve")


class Resultados(unittest.TestCase):
    META = """Starting Nmap 7.94SVN ( https://nmap.org ) at 2026-12-24 20:11 UTC
Nmap scan report for 192.168.56.101
Host is up (0.00036s latency).
Not shown: 977 closed tcp ports (reset)
PORT     STATE SERVICE VERSION
21/tcp   open  ftp     vsftpd 2.3.4
22/tcp   open  ssh     OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)
80/tcp   open  http    Apache httpd 2.2.8 ((Ubuntu) DAV/2)
443/tcp  filtered https
MAC Address: 08:00:27:00:00:01 (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 11.41 seconds"""

    def test_metasploitable(self):
        r, t = ver(self.META)
        for p in ("porta:21/tcp  open", "porta:443/tcp  filtered", "Endereço físico", "Portas fechadas"):
            self.assertIn(p, t)
        self.assertEqual(r["desconhecidas"], [])
        self.assertEqual([(v["nome"], v["versao"], v["distro"]) for v in r["versoes"]],
                         [("Apache", "2.2.8", True), ("OpenSSH", "4.7p1", True)])

    def test_host_desligado(self):
        r, t = ver("Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn\nNmap done: 1 IP address (0 hosts up) scanned in 3.04 seconds")
        self.assertIn("O host parece desligado", t)

    def test_linha_sozinha(self):
        self.assertIn("porta:22/tcp  filtered", ver("22/tcp filtered ssh")[1])
        r, _ = ver("Apache httpd 2.4.49")
        self.assertEqual(r["versoes"][0]["versao"], "2.4.49")

    def test_reason(self):
        r, _ = ver("80/tcp open  http    syn-ack ttl 64 nginx 1.18.0")
        self.assertIn("Programa: nginx 1.18.0", r["blocos"][0]["texto"])
        self.assertIn("Motivo (syn-ack)", r["blocos"][0]["texto"])

    def test_versoes_que_nao_sao(self):
        self.assertEqual(achar_versoes("8080/tcp open http Apache Tomcat 8.5.5"), [])
        self.assertEqual(achar_versoes("SimpleHTTPServer 0.6 (Python 3.13.18)"), [])

    def test_honesto(self):
        self.assertIn("vazio:", ver("receita de bolo de cenoura")[1])
        self.assertEqual(ver("80/tcp open http\nlinha estranha")[0]["desconhecidas"], ["linha estranha"])


class Duvidas(unittest.TestCase):
    def test_duvidas(self):
        self.assertIn("porta:filtered", ver("o que é filtered?")[1])
        self.assertIn("parte:-sV", ver("o que faz -sV")[1])
        self.assertIn("sugestao:Ver quais máquinas", ver("quais máquinas estão ligadas na rede?")[1])
        self.assertIn("sugestao:Descobrir programas", ver("como descobrir a versão do serviço")[1])


class OutrasFerramentas(unittest.TestCase):
    def test_niveis(self):
        for cmd, nivel in {
            "whois example.com": "passivo", "dig MX example.com": "leve", "dig @ns1.example.com example.com AXFR": "ativo",
            "dig -t axfr example.com": "ativo", "subfinder -d example.com -silent": "passivo", "subfinder -d example.com -nW": "leve",
            "theHarvester -d example.com -b crtsh": "passivo", "theHarvester -d example.com -b crtsh -c": "ativo", "theharvester -d a.com -b all": "passivo",
            "whatweb example.com": "leve", "whatweb -a 3 http://192.168.56.101": "ativo", "whatweb --aggression=4 example.com": "ativo",
            "whatweb -a3 example.com": "ativo", "sudo whatweb -v example.com": "leve",
        }.items():
            with self.subTest(cmd):
                r, t = ver(cmd)
                self.assertEqual(r["nivel"], nivel)
                self.assertNotIn("erro:", t)
                self.assertTrue(r["defesa"])

    def test_erros(self):
        for cmd, erro in {
            "subfinder example.com": "ficou solto", "subfinder -d": "Faltou o valor", "whois": "Faltou o alvo", "whois http://example.com/": "não aceita http",
            "subfinder -d 192.168.56.101": "não um IP", "whatweb": "Faltou o alvo", "whois <dominio>": "Troque pelo alvo", "whois exemplo": "Domínio incompleto",
            "theHarvester -b crtsh": "Faltou o alvo", "whatweb http://192.168.56.300": "escrito errado", "subfinder –d example.com": "traço está errado",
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
        r, t = ver("domain:      exemplo.com.br\nowner:       Empresa Exemplo\nnserver:     a.dns.br\ncreated:     19990415 #162310\nexpires:     20270415\nstatus:      published")
        self.assertEqual(r["ferramenta"], "whois")
        self.assertIn("Criado em: 15/04/1999", r["blocos"][0]["texto"])
        self.assertIn(("Procurar subdomínios", "subfinder -d exemplo.com.br", "passivo"), r["proximos"])
        r, t = ver("   Domain Name: EXAMPLE.COM\n   Registry Expiry Date: 2027-08-13T04:00:00Z\n   Domain Status: clientTransferProhibited https://icann.org/epp\n   Name Server: A.IANA-SERVERS.NET")
        self.assertIn("13/08/2027", r["blocos"][0]["texto"])
        self.assertIn("clientTransferProhibited", t)
        self.assertIn("Domínio não encontrado", ver('No match for "NAOEXISTE123.COM".')[1])

    def test_nomes(self):
        r, t = ver("www.example.com\nvpn.example.com\ndev-api.example.com")
        self.assertIn("3 nomes encontrados", t)
        self.assertIn("Nomes que dão pistas", t)
        r, t = ver("[*] Target: example.com\n[!] Source shodan skipped: missing credentials.\n[*] Emails found: 1\n----------------------\njoao@example.com\n[*] Hosts found: 1\n---------------------\nwww.example.com:93.184.216.34")
        self.assertIn("1 e-mail(s)", t)
        self.assertIn("Fontes puladas", t)
        self.assertNotIn("joao", str(r["blocos"]))

    def test_harvester_real_do_kali(self):
        r, t = ver("[*] Target: example.com\n[*] Searching CRTsh.\n[*] No IPs found.\n[*] No emails found.\n[*] No people found.\n[*] No hosts found.")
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
        r, t = ver("http://192.168.56.101 [200 OK] Apache[2.2.8], Country[RESERVED][ZZ], HTTPServer[Ubuntu Linux][Apache/2.2.8 (Ubuntu) DAV/2], IP[192.168.56.101], PHP[5.2.4-2ubuntu5.10], Title[Metasploitable2 - Linux, teste]")
        self.assertEqual([(v["nome"], v["versao"], v["distro"]) for v in r["versoes"]], [("Apache", "2.2.8", True), ("PHP", "5.2.4", True)])
        self.assertIn("Title Metasploitable2 - Linux, teste", str(r["blocos"]))

    def test_dig(self):
        self.assertIn("Transferência recusada", ver("; <<>> DiG 9.18 <<>> axfr a.com\n; Transfer failed.")[1])
        self.assertIn("Sem resposta do DNS", ver(";; communications error to 1.2.3.4#53: timed out\n;; no servers could be reached")[1])

    def test_varios_comandos(self):
        r, t = ver("$ whois 8.8.8.8\nNetRange: 8.8.8.0 - 8.8.8.255\nOrgName: Google LLC\n$ nmap -sn 192.168.56.0/24\nNmap scan report for 192.168.56.101\nHost is up (0.0002s latency).")
        self.assertEqual(r["nivel"], "ativo")
        self.assertIn("O que o registro mostra", t)
        self.assertIn("A máquina está ligada", t)

    def test_duvidas(self):
        for d, esperado in {"quem é o dono de um domínio?": "quem registrou", "como achar subdomínios": "Procurar subdomínios", "o que é whois?": "sugestao:whois",
                            "o que faz -d no subfinder": "parte:-d", "quais tecnologias o site usa": "tecnologias de um site"}.items():
            with self.subTest(d):
                self.assertIn(esperado, ver(d)[1])


class Corrigido(unittest.TestCase):
    def test_corrige(self):
        for ruim, bom in {
            "nmap –sV 192.168.56.101": "nmap -sV 192.168.56.101", "nmap -sv 192.168.56.101": "nmap -sV 192.168.56.101",
            "nmap -sn -p 80 192.168.56.101": "nmap -p 80 192.168.56.101", "sudo nmap -sn -sV 192.168.56.101": "sudo nmap -sV 192.168.56.101",
            "nmap http://lab.local/": "nmap lab.local", "whois http://example.com/x": "whois example.com",
            "subfinder example.com -silent": "subfinder -d example.com -silent", "theHarvester -b crtsh example.com": "theHarvester -b crtsh -d example.com",
        }.items():
            with self.subTest(ruim):
                self.assertEqual((ver(ruim)[0]["corrigido"] or {}).get("comando"), bom)

    def test_nao_inventa(self):
        for cmd in ("nmap -sV", "nmap 192.168.56.256", "nmap -sn -p 80 192.168.56.256", "nmap -sV <alvo>", "nmap -iR 5 -sv", "nmap -sv --script exploit 192.168.56.101",
                    "nmap -sv 192.168.56.101; reboot", "nmap -sv $(id)", "nmap -sv 'a", "nmap -sV 192.168.56.101", "whois exemplo"):
            with self.subTest(cmd):
                self.assertIsNone(ver(cmd)[0]["corrigido"])


class FalhasEmPortugues(unittest.TestCase):
    def test_textos(self):
        from motor import BASE
        self.assertGreaterEqual(len(BASE["falhas"]), 27)
        for cve, f in BASE["falhas"].items():
            self.assertRegex(cve, r"^CVE-\d{4}-\d{4,}$")
            self.assertTrue(f["resumo"].endswith(".") and set(f) <= {"resumo", "condicao", "correcao"}, cve)


class Resumo(unittest.TestCase):
    def test_resumos(self):
        for texto, esperado in {
            "Nmap scan report for 10.0.2.15\nHost is up.\n22/tcp filtered ssh\n8080/tcp open http": "1 porta aberta (8080) e 1 porta sem resposta clara (22).",
            "21/tcp open ftp\n22/tcp open ssh\n443/tcp closed https": "2 portas abertas (21, 22) e 1 porta fechada (443).",
            "Note: Host seems down. If it is really up": "O host parece desligado.",
            "Nmap scan report for 10.0.0.1\nHost is up.\nNmap scan report for 10.0.0.2\nHost is up.": "2 máquinas responderam.",
            "nmap -sn -p 80 192.168.56.256": "O comando tem 2 problemas para corrigir.",
            "nmap -sV 192.168.56.101": "",
            "example.com. 80 IN A 1.1.1.1\nexample.com. 80 IN A 1.0.0.1\nexample.com. 80 IN A 1.0.0.2": "example.com aponta para 1.1.1.1, 1.0.0.1 e mais 1.",
            "   Domain Name: EXAMPLE.COM\n   Registry Expiry Date: 2027-08-13T04:00:00Z": "EXAMPLE.COM, vence em 13/08/2027.",
            "http://a.com [200 OK] Apache[2.4.49], PHP[7.4.3], Title[x]": "O site respondeu com o código 200. Usa Apache 2.4.49, PHP 7.4.3.",
            "www.a.com\nvpn.a.com": "2 nomes em fontes públicas.",
            "ERROR Opening: http://10.0.2.15:8080 - execution expired": "O whatweb não conseguiu abrir o site.",
            "o que é filtered": "",
        }.items():
            with self.subTest(texto[:40]):
                self.assertEqual(ver(texto)[0]["resumo"], esperado)


class ProximoComando(unittest.TestCase):
    def test_nmap(self):
        r, _ = ver("Nmap scan report for 192.168.56.101\nHost is up.\n22/tcp open ssh\n80/tcp open http\n443/tcp closed https")
        self.assertEqual([p[1] for p in r["proximos"]], ["nmap -sV -p 22,80 192.168.56.101", "whatweb http://192.168.56.101"])
        r, _ = ver("$ nmap 192.168.56.77\nNote: Host seems down. If it is really up, but blocking our ping probes, try -Pn")
        self.assertEqual(r["proximos"][0][1], "nmap -Pn --reason 192.168.56.77")
        r, _ = ver("Nmap scan report for casa (192.168.56.5)\nHost is up.\n8443/tcp open ssl/http nginx 1.18.0")
        self.assertEqual(r["proximos"][0][1], "whatweb https://192.168.56.5:8443")

    def test_so_filtered(self):
        base = "Nmap scan report for 10.0.2.15\nHost is up.\n\nPORT     STATE    SERVICE    VERSION\n22/tcp   filtered ssh\n8080/tcp filtered http-proxy"
        self.assertEqual([p[1] for p in ver(base)[0]["proximos"]], ["nmap --reason -p 22,8080 10.0.2.15"])
        self.assertNotIn("--reason", str(ver(base + "\n80/tcp open http")[0]["proximos"]))
        r, _ = ver("Nmap scan report for 10.0.2.15\nHost is up, received user-set.\n\nPORT   STATE    SERVICE REASON\n22/tcp filtered ssh     no-response\n23/tcp filtered telnet  admin-prohibited ttl 64")
        self.assertEqual(r["proximos"], [])                   # já tem o motivo: não sugere de novo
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
        permitido = re.compile(r"(nmap (-sV|-p-|-Pn|\d)|whatweb |whois |dig |subfinder -d )")
        for t in (Resultados.META, "www.example.com\nvpn.example.com"):
            for p in ver(t)[0]["proximos"]:
                self.assertRegex(p[1], permitido)
                self.assertNotIn("--script", p[1])


class Manual(unittest.TestCase):
    AJUDA = "OPCOES:\n  -sS/sT/sA: TCP SYN/Connect()/ACK scans\n  -p <portas>: Only scan specified ports\n    Ex: -p22\n  -D <d1,d2>: Cloak a scan\n" + "".join(f"  --op{i}: texto {i}\n" for i in range(9))

    def test_usa_manual_e_avisa_mudanca(self):
        with mock.patch.dict(manual._textos, {"nmap": self.AJUDA}), mock.patch.dict(manual._opcoes, clear=True):
            r, t = ver("nmap -D 1.2.3.4 192.168.56.101")
            self.assertIn("Cloak a scan", str(r["blocos"]))
            self.assertTrue(r["lacuna"])
            self.assertNotIn("internet", t)      # 1.2.3.4 é valor de -D, não alvo
            self.assertIn("parte:-D 1.2.3.4", t)
            self.assertIn("Conferi só uma parte", t)
            self.assertIn("-O pode ter mudado", ver("nmap -O 192.168.56.101")[1])
            self.assertNotIn("-sT pode ter mudado", ver("nmap -sT 192.168.56.101")[1])
        manual._opcoes.clear()

    def test_sem_ferramenta(self):
        with mock.patch("shutil.which", return_value=None), mock.patch.dict(manual._textos, clear=True), mock.patch.dict(manual._opcoes, clear=True):
            r, t = ver("subfinder -d example.com -novidade")
            self.assertIn("subfinder não está instalado", t)
            self.assertNotIn("pode ter mudado", t)
        manual._opcoes.clear()

    def test_nunca_roda_o_comando_do_usuario(self):
        rodados = []

        def falso(args, **k):
            rodados.append(args[1:])
            raise OSError
        with mock.patch("subprocess.run", falso), mock.patch("shutil.which", return_value="/usr/bin/x"), mock.patch.dict(manual._textos, clear=True), mock.patch.dict(manual._opcoes, clear=True):
            for c in ("nmap -sV 10.0.0.1; touch /tmp/x", "whatweb http://a.com -novo", "subfinder -d a.com | sh", "dig a.com +xyz", "whois a.com -Z", "theHarvester -d a.com -Z"):
                explicar(c)
        manual._opcoes.clear()
        permitidos = [f["ajuda"][1:] for f in fer.FERRAMENTAS.values()] + [["-j", "-4", "addr"]]
        self.assertTrue(rodados and all(a in permitidos for a in rodados), rodados)


class Privacidade(unittest.TestCase):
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
            from pathlib import Path
            with mock.patch.multiple(ia, PASTA_CFG=Path(d) / "c", ARQ_CHAVE=Path(d) / "c/k", PASTA_DADOS=Path(d) / "d", ARQ_FEEDBACK=Path(d) / "d/f"):
                self.assertRaises(ia.FalhaIA, ia.gravar_chave, "senha123")
                ia.gravar_chave(" gsk_" + "a" * 40 + "\n")
                self.assertEqual(os.stat(ia.ARQ_CHAVE).st_mode & 0o777, 0o600)
                self.assertEqual(ia.ler_chave(), "gsk_" + "a" * 40)
                ia.nao_ajudou(self.TEXTO, "nmap")
                self.assertNotIn("cliente", ia.ARQ_FEEDBACK.read_text())
                ia.apagar_chave()
                self.assertIsNone(ia.ler_chave())


class NaoQuebra(unittest.TestCase):
    def test_texto_aleatorio(self):
        rnd = random.Random(7)
        pedacos = ["nmap", "whois", "dig", "subfinder", "theHarvester", "whatweb", "-p", "-d", "-a", "-t", "--script=", "=", "'", '"', "|", ">", "<", "$", "#", "\n", "\\\n", "192.168.1.1", "999.1.1.1",
                   "1.2.3", "a.com", "http://", "80/tcp open http", "[200 OK]", "IP[1.2.3.999]", "Nmap scan report for", "IN A 1.2.3.999", "a.com. 1 IN A 300.1.1.1", "[INF] Found 0 subdomains for x", "domain:", "status: ", "é", "㉿", "\x1b[1m", "\x00", "+short", "@", "-", "--", "/", "*"]
        for i in range(4000):
            t = " ".join(rnd.choice(pedacos) for _ in range(rnd.randint(1, 14)))
            try:
                r = explicar(t, LAB)
                ia.esconder(t)
            except Exception as e:
                self.fail(f"{t!r}: {type(e).__name__}: {e}")
            self.assertTrue(r["blocos"] or r["versoes"] or not re.sub(r"\x1b\[1m|[\x00\s]", "", t), repr(t))

    def test_texto_enorme_e_rapido(self):
        import time
        for t in ("a" * 200000, "a." * 60000, "nmap " + "-p " * 50000, "[" * 50000, "80/tcp open http\n" * 5000, "http://a [200 OK] " + "A[" * 9000, "0:" * 9000, "a-" * 9000, "domain: " * 9000):
            ini = time.time()
            explicar(t, LAB)
            ia.esconder(t[:20000])
            self.assertLess(time.time() - ini, 3, t[:20])


if __name__ == "__main__":
    unittest.main()
