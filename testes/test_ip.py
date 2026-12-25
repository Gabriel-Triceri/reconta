"""Testes da consulta "De quem é este IP?": o que é achado no texto e como a resposta é explicada."""

import unittest
import urllib.error
from unittest import mock

import base  # noqa: F401  (prepara o caminho do código)
import ip_publico
from base import META, ver

REDE = {
    "data": {
        "resource": "104.16.128.0/20",
        "asns": [{"asn": 13335, "holder": "CLOUDFLARENET - Cloudflare, Inc."}],
    }
}
CDN = {
    "ports": [80, 443, 2052, 2082, 2083, 2086, 2087],
    "cpes": ["cpe:/a:cloudflare:cloudflare"],
    "tags": ["cdn"],
}
SITE = {"ports": [80, 443], "cpes": ["cpe:/a:f5:nginx", "cpe:/a:openbsd:openssh:7.4"], "tags": []}


def pesquisar(rede, visto):
    """Resposta completa, com as duas APIs trocadas por respostas de exemplo ou por erros."""

    def baixar(url, _espera):
        achado = rede if "ripe" in url else visto
        if isinstance(achado, Exception):
            raise achado
        return achado

    with mock.patch("ip_publico.baixar", baixar), mock.patch.dict(ip_publico._memoria, clear=True):
        return {fonte: ip_publico.consultar(fonte, "104.16.132.229") for fonte in ip_publico.FONTES}


class IpsDoTexto(unittest.TestCase):
    """Só IP público de máquina vira consulta."""

    def test_onde_o_ip_aparece(self):
        casos = {
            "loja.test has address 1.1.1.1": ["1.1.1.1"],
            "$ dig +short a.com\n1.1.1.1\n1.0.0.1\n1.1.1.1": ["1.1.1.1", "1.0.0.1"],
            "$ nmap -sn 8.8.8.8": ["8.8.8.8"],
            "$ whois 8.8.8.8\ninetnum: 8.8.8.0 - 8.8.8.255\nnetname: GOGL\ncountry: US": ["8.8.8.8"],
            "Nmap scan report for a.com (1.1.1.1)\n80/tcp open http": ["1.1.1.1"],
            "http://a.com [200 OK] Country[X][US], IP[1.1.1.1], JQuery[3.4.5.6]": ["1.1.1.1"],
            "a.com. 300 IN AAAA 2606:4700:4700::1111": ["2606:4700:4700::1111"],
            "2001:4860:4860:0:0:0:0:8888": ["2001:4860:4860::8888"],
        }
        for texto, esperado in casos.items():
            with self.subTest(texto):
                self.assertEqual(ver(texto)[0]["ips"], esperado)

    def test_o_que_nao_e_ip_do_alvo(self):
        for texto in (
            META,
            ";; SERVER: 8.8.8.8#53(8.8.8.8)\na.com. 300 IN A 192.168.0.9",
            "Server:\t\t8.8.8.8\nAddress:\t8.8.8.8#53\n\nName:\ta.test\nAddress: 10.0.0.3",
            "$ dig @8.8.8.8 a.com",
            "$ nmap 8.8.8.0/24",
            "$ nmap 8.8.8.1-50",
            "80/tcp open http Servidor 9.18.1.2",
            "| ssl-cert: Subject: commonName=1.1.1.1",
            "4.3.2.1.in-addr.arpa domain name pointer a.com.",
            'a.com descriptive text "v=spf1 ip4:1.1.1.1 -all"',
            "MAC Address: 08:00:27:00:00:01 (Oracle)",
            "0.0.0.0\n224.0.0.1\n127.0.0.1\n203.0.113.5\n::1\nfe80::1\n999.1.1.1",
            "Net::HTTP 12:30:45 a::b",
        ):
            with self.subTest(texto):
                self.assertEqual(ver(texto)[0]["ips"], [])

    def test_ip_interno_fica_separado(self):
        r, _ = ver("192.168.56.101\n1.1.1.1\n10.0.0.1")
        self.assertEqual((r["ips"], r["ips_internos"]), (["1.1.1.1"], ["192.168.56.101", "10.0.0.1"]))

    def test_so_um_ip_selecionado(self):
        self.assertIn("mensagem:IP da internet", ver("1.1.1.1")[1])
        self.assertIn("mensagem:2 IPs da internet", ver("1.1.1.1\n8.8.8.8")[1])
        self.assertIn("mensagem:IP interno", ver("192.168.56.101")[1])


class Resposta(unittest.TestCase):
    """O que é dito com cada resposta das APIs."""

    def test_cdn(self):
        r = pesquisar(REDE, CDN)
        self.assertEqual(ip_publico.dono(r), "Cloudflare, Inc.")
        self.assertEqual(
            ip_publico.dados(r),
            [("Portas vistas", "80, 443, 2052, 2082, 2083 e mais 2"), ("Rede", "104.16.128.0/20")],
        )
        self.assertEqual(ip_publico.significado(r)[0], "Provavelmente não é o servidor do site")
        frase = ip_publico.frase("104.16.132.229", r)
        self.assertIn("rede de Cloudflare, Inc. (104.16.128.0/20)", frase)
        self.assertIn("provavelmente não é o servidor do site", frase)

    def test_site_comum(self):
        r = pesquisar(REDE, SITE)
        self.assertIn(("Programas", "nginx, openssh 7.4"), ip_publico.dados(r))
        self.assertIn("O dono do site pode ser outro", ip_publico.significado(r)[1])

    def test_sem_registro_nao_e_erro(self):
        r = pesquisar(
            {"data": {"resource": "x", "asns": []}}, urllib.error.HTTPError("u", 404, "nada", {}, None)
        )
        self.assertEqual(r, {"rede": None, "visto": None})
        self.assertIn("Não quer dizer que ele esteja desligado", ip_publico.significado(r)[1])
        self.assertEqual(ip_publico.dono(r), "Nenhuma empresa informada")

    def test_falha_de_uma_fonte_nao_esconde_a_outra(self):
        r = pesquisar(OSError("sem rede"), SITE)
        self.assertEqual(ip_publico.dono(r), "Não consegui consultar o RIPEstat")
        self.assertIn(("Portas vistas", "80, 443"), ip_publico.dados(r))
        r = pesquisar(REDE, urllib.error.HTTPError("u", 429, "muitas", {}, None))
        self.assertIn(("Portas vistas", "não consegui consultar o Shodan"), ip_publico.dados(r))

    def test_formato_inesperado_ou_sem_internet(self):
        for ruim in (OSError("x"), ValueError("x"), [], {}, {"data": None}, None):
            with self.subTest(ruim):
                r = pesquisar(ruim, ruim)
                self.assertEqual(set(r.values()), {ip_publico.FALHOU})
                self.assertIsNone(ip_publico.frase("1.1.1.1", r))

    def test_erro_nao_fica_guardado(self):
        with mock.patch.dict(ip_publico._memoria, clear=True):
            with mock.patch("ip_publico.baixar", side_effect=OSError):
                self.assertEqual(ip_publico.consultar("rede", "1.1.1.1"), ip_publico.FALHOU)
            with mock.patch("ip_publico.baixar", return_value=REDE) as baixar:
                ip_publico.consultar("rede", "1.1.1.1")
                ip_publico.consultar("rede", "1.1.1.1")
                self.assertEqual(baixar.call_count, 1)


if __name__ == "__main__":
    unittest.main()
