"""Testes dos scripts do nmap (linhas com |) e dos programas consultados no NVD."""

import re
import unittest
from unittest import mock

import falhas
import leitor_scripts
from base import ver
from nmap import achar_versoes

REAL = """Nmap scan report for 192.168.56.101
Host is up (0.0010s latency).
21/tcp open   ftp          vsftpd 2.3.4
| ftp-anon: Anonymous FTP login allowed (FTP code 230)
|_drwxr-xr-x   2 root     root         4096 Dec 24 22:16 pub
| ftp-syst:
|   STAT:
|  Connected to: 127.0.0.1:2121
|_End of status.
22/tcp open   ssh          OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 (Ubuntu Linux; protocol 2.0)
| ssh-hostkey:
|   256 bc:42:6e:c5:a0:be:84:51:14:31:1c:5b:ae:3a:b8:63 (ECDSA)
|_  256 91:91:4b:be:ad:84:30:da:17:3c:25:e8:bd:c9:0f:e4 (ED25519)
80/tcp open   http         Apache httpd 2.4.58 ((Ubuntu))
|_http-title: Loja de teste
| http-git:
|   127.0.0.1:8081/.git/
|_    Potential Git repository found (found 1/6 expected files)
| ssl-cert: Subject: commonName=lab.test
| Not valid before: 2026-12-24T21:46:30
|_Not valid after:  2027-01-23T21:46:30

Host script results:
| smb-security-mode:
|   account_used: guest
|_  message_signing: disabled (dangerous, but default)
|_script-novo: valor"""


class Scripts(unittest.TestCase):
    """Explicação das respostas dos scripts."""

    def test_saida_real(self):
        r, t = ver(REAL)
        self.assertEqual(r["desconhecidas"], [])
        for esperado in (
            "alerta:FTP aberto sem senha (porta 21)",
            "script:Situação do FTP (porta 21)",
            "script:Chaves de identidade do SSH (porta 22)",
            "script:Título do site (porta 80)",
            "alerta:Pasta .git exposta (porta 80)",
            "alerta:Segurança do compartilhamento (SMB 1) //",
            "script:script-novo",
        ):
            self.assertIn(esperado, t)
        blocos = str(r["blocos"])
        for esperado in (
            "Resposta: Loja de teste",
            "Resposta: ECDSA; ED25519",
            "Not valid after:  2027-01-23",
        ):
            self.assertIn(esperado, blocos)

    def test_sem_problema_nao_alarma(self):
        for linhas in (
            ["| smb-security-mode:", "|_  message_signing: required"],
            ["|_http-cookie-flags: ok"],
            ["|_ftp-anon: got code 530"],
        ):
            (bloco,) = leitor_scripts.explicar(linhas)
            self.assertEqual(bloco["tipo"], "script")
            self.assertNotIn("Como corrigir", bloco["texto"])

    def test_dados_bem_escritos(self):
        campos = {"titulo", "texto", "dado", "alerta", "atencao", "corrigir"}
        for nome, script in leitor_scripts.SCRIPTS.items():
            self.assertTrue(set(script) <= campos and script["texto"].endswith("."), nome)
            for campo in ("dado", "alerta"):
                re.compile(script.get(campo, ""))

    def test_servico_nao_reconhecido(self):
        r, t = ver(
            "8082/tcp open blackice-alerts?\n1 service unrecognized despite returning data. If you know\n"
            "SF-Port8082-TCP:V=7.94\nSF:r(GetRequest"
        )
        self.assertIn("Serviço não reconhecido", t)
        self.assertEqual(r["desconhecidas"], [])


class Programas(unittest.TestCase):
    """Programas e versões reconhecidos, e a consulta ao NVD."""

    def test_versoes(self):
        for texto, esperado in {
            "vsftpd 2.3.4": [("vsftpd", "2.3.4")],
            "|      vsFTPd 3.0.3 - secure, fast, stable": [("vsftpd", "3.0.3")],
            "ProFTPD 1.3.5b": [("ProFTPD", "1.3.5b")],
            "Samba smbd 3.0.20-Debian": [("Samba", "3.0.20")],
            "OS: Unix (Samba 4.13.13-Debian)": [("Samba", "4.13.13")],
            "MySQL 5.0.51a-3ubuntu5": [("MySQL", "5.0.51")],
            "MySQL 5.5.5-10.3.23-MariaDB-0+deb10u1": [("MariaDB", "10.3.23")],
            "MariaDB 10.11.6": [("MariaDB", "10.11.6")],
            "Apache Tomcat 8.5.5": [("Tomcat", "8.5.5")],
            "Microsoft IIS httpd 7.5": [("IIS", "7.5")],
            "Microsoft-IIS/10.0": [("IIS", "10.0")],
        }.items():
            with self.subTest(texto):
                self.assertEqual([(v["nome"], v["versao"]) for v in achar_versoes(texto)], esperado)

    def test_identificador(self):
        self.assertIn(":proftpd:1.3.5:b:", falhas.montar_cpe("proftpd:proftpd", "1.3.5b"))
        self.assertIn(":openssh:9.6:p1:", falhas.montar_cpe("openbsd:openssh", "9.6p1"))
        self.assertIn(":tomcat:5.5:*:", falhas.montar_cpe("apache:tomcat", "5.5"))

    def test_dois_nomes_no_nvd(self):
        def falsa(url, espera=0):
            if "first.org" in url:
                raise OSError
            ids = ["CVE-1-1", "CVE-1-2"] if "services" in url.split("cpeName")[1] else ["CVE-1-2", "CVE-1-3"]
            return {"vulnerabilities": [{"cve": {"id": i, "descriptions": []}} for i in ids]}

        with mock.patch("falhas.baixar", falsa), mock.patch.dict(falhas._memoria, clear=True):
            lista = falhas.consultar("microsoft:iis_services|microsoft:iis_server", "7.5")
        self.assertEqual(sorted(f["id"] for f in lista), ["CVE-1-1", "CVE-1-2", "CVE-1-3"])
