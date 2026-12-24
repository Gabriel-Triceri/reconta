"""Testes do nmap."""

import unittest

from base import META, ver
from nmap import achar_versoes


class Comandos(unittest.TestCase):
    """Explicação e erros de comandos do nmap."""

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
    """Explicação de resultados do nmap."""

    def test_metasploitable(self):
        r, t = ver(META)
        for p in ("porta:21/tcp  open", "porta:443/tcp  filtered", "Endereço físico", "Portas fechadas"):
            self.assertIn(p, t)
        self.assertEqual(r["desconhecidas"], [])
        self.assertEqual(
            [(v["nome"], v["versao"], v["distro"]) for v in r["versoes"]],
            [("Apache", "2.2.8", True), ("OpenSSH", "4.7p1", True), ("vsftpd", "2.3.4", False)],
        )

    def test_host_desligado(self):
        r, t = ver(
            "Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn\nNmap done: 1"
            " IP address (0 hosts up) scanned in 3.04 seconds"
        )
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
        self.assertEqual(achar_versoes("8180/tcp open http Apache Tomcat/Coyote JSP engine 1.1"), [])
        self.assertEqual(achar_versoes("445/tcp open netbios-ssn Samba smbd 3.X - 4.X"), [])
        self.assertEqual(achar_versoes("SimpleHTTPServer 0.6 (Python 3.13.18)"), [])

    def test_honesto(self):
        self.assertIn("vazio:", ver("receita de bolo de cenoura")[1])
        self.assertEqual(ver("80/tcp open http\nlinha estranha")[0]["desconhecidas"], ["linha estranha"])
