"""Montador de comandos (0.16): alvos aceitos, autorização, alternativas e comandos sem erro."""

import re
import unittest
from unittest import mock

import base  # noqa: F401  (prepara o caminho do código)
import montador as m
from base import LAB, ver
from comum import FERRAMENTAS, nome_oficial

EXEMPLOS = {
    "rede": "192.168.56.0/24",
    "maquina": "192.168.56.101",
    "site": "https://example.com:8443/a?b=1",
    "dominio": "www.example.com",
}
PERMITIDO = re.compile(
    r"((?:sudo )?nmap|nbtscan|smbclient -N -L|enum4linux(?:-ng -A| -a)|snmpwalk -v2c -c public|sudo arp-scan|rustscan -a|httpx-toolkit -u|whatweb|sslscan|wafw00f|whois|dnsrecon -d|dig|host"
    r"|subfinder -d|theHarvester -d|curl -sI?L) "
)


def objetivos():
    """Gera (tipo, objetivo, opção) de tudo o que o montador oferece."""
    for tipo in m.ALVOS:
        for objetivo in tipo["objetivos"]:
            for opcao in objetivo["opcoes"]:
                yield tipo["id"], objetivo, opcao


class Comandos(unittest.TestCase):
    """O que sai do montador."""

    def test_todo_comando_e_aceito_pelo_proprio_reconta(self):
        for tipo, _, opcao in objetivos():
            for velocidade in range(len(m.VELOCIDADES)):
                cmd = m.montar(opcao, m.ler_alvo(tipo, EXEMPLOS[tipo]), velocidade)
                r, titulos = ver(cmd)
                self.assertNotRegex(titulos, "erro:|vazio:|Fora do", cmd)
                self.assertEqual(r["ferramenta"], nome_oficial(opcao["programa"]), cmd)
                self.assertRegex(cmd, PERMITIDO)
                self.assertNotRegex(cmd, r"[{}]|  ")
                self.assertFalse([b for b in r["blocos"] if b.get("desconhecida")], cmd)

    def test_toda_alternativa_diz_o_que_muda(self):
        for _, objetivo, opcao in objetivos():
            self.assertIn(nome_oficial(opcao["programa"]), FERRAMENTAS)
            self.assertEqual("diferenca" in opcao, opcao is not objetivo["opcoes"][0])

    def test_velocidade(self):
        opcao = m.ALVOS[0]["objetivos"][0]["opcoes"][0]
        alvo = m.ler_alvo("rede", "192.168.56.7/24")
        self.assertEqual(m.montar(opcao, alvo), "nmap -sn 192.168.56.0/24")
        self.assertEqual(m.montar(opcao, alvo, 0), "nmap -T2 -sn 192.168.56.0/24")

    def test_site_com_porta(self):
        site = m.ler_alvo("site", EXEMPLOS["site"])
        self.assertEqual(
            (site["alvo"], site["seguro"], site["portas"]),
            ("https://example.com:8443", "example.com:8443", "8443"),
        )
        self.assertEqual(m.ler_alvo("site", "example.com")["portas"], "80,443")

    def test_escolha_da_ferramenta(self):
        tecnologias = m.ALVOS[2]["objetivos"][1]
        for existe, esperado in (
            ({"whatweb", "nmap"}, ("whatweb", None)),
            ({"nmap"}, ("nmap", "whatweb")),
            (set(), ("whatweb", "whatweb")),
        ):
            with mock.patch("montador.instalado", existe.__contains__):
                opcao, falta = m.escolher(tecnologias)
            self.assertEqual((opcao["programa"], falta and falta["programa"]), esperado)
        self.assertEqual(m.instalar(tecnologias["opcoes"][0], FERRAMENTAS), "sudo apt install whatweb")


class Alvos(unittest.TestCase):
    """O que a pessoa escreve."""

    def test_errados(self):
        for tipo, textos in {
            "rede": ("", "192.168.56.1", "192.168.56.0/33", "10.0.0.0/8", "abc/24", "fe80::/64"),
            "maquina": ("", "192.168.56.300", "192.168.56", "192.168.56.0/24", "a b", "-oN", "::1"),
            "site": ("", "ftp://a.com", "http://", "a.com:99999", "http://1.2.3.400"),
            "dominio": ("", "servidor", "192.168.0.1", "a..com"),
        }.items():
            for texto in textos:
                with self.assertRaises(m.AlvoErrado, msg=(tipo, texto)):
                    m.ler_alvo(tipo, texto)

    def test_nada_estranho_entra_no_comando(self):
        for tipo in m.LEITORES:
            for mau in (
                "a.com;id",
                "$(id).com",
                "`id`.com",
                "a.com|id",
                "a.com&&id",
                "a.com\nid",
                "--script=x",
                "a.com'",
            ):
                with self.assertRaises(m.AlvoErrado, msg=(tipo, mau)):
                    m.ler_alvo(tipo, mau)
        # o caminho do site é descartado, então o que vier nele também some
        self.assertEqual(m.ler_alvo("site", "http://a.com/$(id);x")["alvo"], "http://a.com")

    def test_publico(self):
        for tipo, texto, publico in (
            ("rede", "192.168.56.0/24", False),
            ("rede", "8.8.8.0/24", True),
            ("maquina", "10.0.0.1", False),
            ("maquina", "8.8.8.8", True),
            ("maquina", "servidor", False),
            ("maquina", "lab.local", False),
            ("maquina", "example.com", True),
            ("site", "http://127.0.0.1", False),
            ("site", "example.com", True),
        ):
            self.assertEqual(m.ler_alvo(tipo, texto)["publico"], publico, texto)

    def test_sugestoes(self):
        with mock.patch("montador.redes_da_maquina", return_value=LAB):
            self.assertEqual(m.sugerir("rede"), ["192.168.56.0/24"])
            self.assertEqual(m.sugerir("rede", "10.1.0.0/24"), ["10.1.0.0/24", "192.168.56.0/24"])
            self.assertEqual(m.sugerir("rede", "192.168.56.101"), ["192.168.56.0/24"])
            self.assertEqual(m.sugerir("maquina", "192.168.56.101"), ["192.168.56.101"])
            self.assertEqual(m.sugerir("maquina"), [])


if __name__ == "__main__":
    unittest.main()
