"""Testes do aviso de comando pesado e da trilha guiada."""

import unittest

import ritmo
import trilha
from base import META, ver


class Ritmo(unittest.TestCase):
    """Aviso de demora, barulho e erro, com a versão mais leve."""

    def test_contas(self):
        for alvo, total in {
            "10.0.0.1": 1,
            "10.0.0.0/24": 256,
            "10.0.0.1-50": 50,
            "10.0.0-1.*": 512,
            "10.0.0.1,5,9": 3,
            "lab.local": 1,
        }.items():
            self.assertEqual(ritmo.contar_enderecos(alvo), total, alvo)
        for usadas, total in (
            ({}, 1000),
            ({"-p-": None}, 65535),
            ({"-p": "22,80,100-199"}, 102),
            ({"-p": "1-"}, 65535),
            ({"-p": "http*"}, 1),
            ({"-F": None}, 100),
            ({"--top-ports": "50"}, 50),
            ({"-sn": None}, 0),
        ):
            self.assertEqual(ritmo.contar_portas(usadas), total, usadas)

    def test_versao_leve(self):
        for pesado, leve in {
            "nmap -p- 192.168.56.101": "nmap 192.168.56.101",
            "nmap -sV 192.168.56.0/24": "nmap -sn 192.168.56.0/24",
            "sudo nmap -sU 192.168.56.101": "sudo nmap -sU --top-ports 20 192.168.56.101",
            "nmap -T1 -p 80 192.168.56.101": "nmap -p 80 192.168.56.101",
            "nmap -T5 192.168.56.101 -oN 'meu arquivo.txt'": "nmap -oN 'meu arquivo.txt' 192.168.56.101",
            "nmap -A -sV 192.168.56.101": "nmap -sV 192.168.56.101",
            "subfinder -all -d example.com": "subfinder -d example.com",
            "theHarvester -d example.com -b all": "theHarvester -d example.com -b crtsh",
            "whatweb -a 4 http://192.168.56.101": "whatweb -a 1 http://192.168.56.101",
        }.items():
            with self.subTest(pesado):
                r, t = ver(pesado)
                self.assertIn("aviso:Este comando pode", t)
                self.assertEqual(r["leve"]["comando"], leve)
                r, t = ver(leve)
                self.assertNotIn("erro:", t)
                self.assertNotIn("Este comando pode", t)

    def test_quando_nao_sugerir(self):
        for cmd in ("nmap 192.168.56.101", "nmap -p- 127.0.0.1", "nmap -T4 192.168.56.101", "whois a.com"):
            r, t = ver(cmd)
            self.assertNotIn("Este comando pode", t, cmd)
            self.assertIsNone(r["leve"], cmd)
        for cmd in (
            "nmap -p- 192.168.56.300",
            "nmap -p- --script exploit 192.168.56.101",
            "nmap -p- 192.168.56.101 | grep open",
            "nmap 0.0.0.0/0",
            "nmap -p- 192.168.56.101\nNmap scan report for 192.168.56.101\n80/tcp open http",
        ):
            self.assertIsNone(ver(cmd)[0]["leve"], cmd)
        self.assertIn("internet", ver("nmap 0.0.0.0/0")[1])


class Trilha(unittest.TestCase):
    """Etapa atual e próximo comando."""

    def test_etapas(self):
        for texto, atual, proximo in (
            ("whois example.com", 0, "dnsrecon -d example.com"),
            ("dig www.example.com", 1, "subfinder -d example.com"),
            ("example.com. 80 IN A 1.1.1.1", 1, "subfinder -d example.com"),
            ("dnsrecon -d example.com -t crt", 2, None),
            ("subfinder -d example.com", 2, None),
            ("nmap -sn 192.168.56.0/24", 3, None),
            ("192.168.56.7\t08:00:27:a6:b3:e6\tPCS", 3, "nmap 192.168.56.7"),
            ("Nmap scan report for 192.168.56.7\nHost is up (0.1s latency).", 3, "nmap 192.168.56.7"),
            ("nmap 192.168.56.101", 4, "nmap -sV 192.168.56.101"),
            (
                "Nmap scan report for 192.168.56.7\n22/tcp open ssh\n80/tcp open http",
                4,
                "nmap -sV -p 22,80 192.168.56.7",
            ),
            ("nmap 8.8.8.8", 4, None),
        ):
            with self.subTest(texto):
                t = ver(texto)[0]["trilha"]
                self.assertEqual((t["atual"], t["proxima"]), (atual, atual + 1))
                self.assertEqual(t["etapas"][atual + 1]["comando"], proximo)
        self.assertIsNone(ver(META)[0]["trilha"]["proxima"])
        self.assertIsNone(ver("o que é filtered")[0]["trilha"])

    def test_exemplos_sao_validos(self):
        for etapa in trilha.montar()["etapas"]:
            r, t = ver(etapa["exemplo"])
            self.assertNotIn("erro:", t)
            self.assertEqual(r["nivel"], etapa["nivel"])

    def test_nada_malicioso_vira_comando(self):
        for nome in ("$(reboot)", "a.com;reboot", "`id`.com", "-oN.com", "a.com|sh"):
            t = ver(f"domain: {nome}\nowner: x\nstatus: y")[0]["trilha"]
            self.assertNotIn(nome, str([e["comando"] for e in t["etapas"]]))
