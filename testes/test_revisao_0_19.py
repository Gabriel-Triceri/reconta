"""Defeitos achados na revisão da 0.13 à 0.19."""

import time
import unittest

import base  # noqa: F401  (prepara o caminho do código)
import ia
import investigacao as i
import motor
import reteste
import segredos
import tipo_maquina
from base import ver
from test_relatorio_arquivo import com
from test_reteste import salvar
from test_site import PAGINA

SITE = "$ curl -sIL https://example.com\n"


def alertas(texto, aba=None):
    """Títulos dos alertas de uma aba. Sem aba, os de cookies e os gerais."""
    return [b["titulo"] for b in ver(texto)[0]["blocos"] if b["tipo"] == "alerta" and b.get("aba") == aba]


class Site(unittest.TestCase):
    """Cabeçalhos e cookies."""

    def test_cookie_contra_csrf_nao_e_de_sessao(self):
        for nome in ("csrftoken", "XSRF-TOKEN"):
            self.assertEqual(alertas(f"{SITE}HTTP/1.1 200 OK\nSet-Cookie: {nome}=abcdef", "Cookies"), [])

    def test_cookie_sendo_apagado(self):
        texto = f"{SITE}HTTP/1.1 200 OK\nSet-Cookie: session=x; Max-Age="
        self.assertEqual(alertas(texto + "0", "Cookies"), [])
        self.assertEqual(alertas(texto + "60", "Cookies"), ["Cookie session sem HttpOnly e Secure"])

    def test_desvio_para_dentro_do_mesmo_site_continua_em_https(self):
        texto = f"{SITE}HTTP/2 302\nlocation: /login\n\nHTTP/2 200\nserver: x"
        self.assertIn("Strict-Transport-Security", alertas(texto, "Faltam"))


class Segredos(unittest.TestCase):
    """O que não pode aparecer."""

    def test_todas_as_senhas_do_comando(self):
        cmd = "snmpwalk -v3 -u ana -a SHA -A SenhaUm99 -x AES -X SenhaDois99 192.168.56.2"
        limpo = segredos.esconder(cmd)[0]
        self.assertNotIn("Senha", limpo)
        self.assertIn("192.168.56.2", limpo)

    def test_usuarios_da_rede_nao_vao_para_a_ia(self):
        texto, mapa = ia.esconder("user:[maria] rid:[0x3e8]\nusername: joao\nuser:[maria] rid:[0x1]")
        self.assertNotRegex(texto, "maria|joao")
        self.assertEqual(set(mapa.values()), {"maria", "joao"})

    def test_texto_enorme_nao_trava(self):
        for texto in (
            "smbclient -U " * 5000,
            "enum4linux " * 5000,
            "<html>" + "/wp-content/plugins/a/" * 5000,
        ):
            comeco = time.time()
            motor.explicar(segredos.esconder(texto)[0])
            self.assertLess(time.time() - comeco, 8, texto[:20])


class Rede(unittest.TestCase):
    """SNMP e tipo da máquina."""

    def test_snmp_3_nao_e_sem_criptografia(self):
        resposta = '\niso.3.6.1.2.1.1.5.0 = STRING: "x"'
        for versao in ("-v3", "-v 3"):
            self.assertEqual(alertas(f"$ snmpwalk {versao} -u ana 192.168.56.2{resposta}"), [])

    def test_sistema_que_o_nmap_informa(self):
        for texto, tipo in (
            ("Service Info: OS: Linux; CPE: cpe:/o:linux", "Servidor Linux"),
            ("Service Info: Host: PC; OS: Windows; CPE: x", "Computador Windows"),
            ("445/tcp open a\n135/tcp open b\nMAC (TP-Link Technologies)", "Pode ser: computador Windows"),
        ):
            self.assertEqual(tipo_maquina.supor(tipo_maquina.evidencias(texto, "nmap", "x")["x"])[0], tipo)

    def test_dono_do_ip_nao_vira_tipo(self):
        self.assertEqual(i.tipos(com("$ whois 198.51.100.7\nOrgName: Cisco Systems\nNetRange: 1 - 2")), {})


class Conferir(unittest.TestCase):
    """Conferir de novo uma página salva."""

    def test_pagina_corrigida(self):
        inv = reteste.comecar(salvar(com(PAGINA)))
        self.assertEqual({s for _, s in reteste.conferir(inv)}, {reteste.FALTA})
        inv.itens += com(PAGINA).itens
        self.assertEqual({s for _, s in reteste.conferir(inv)}, {reteste.AINDA})


if __name__ == "__main__":
    unittest.main()
