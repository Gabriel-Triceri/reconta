"""Investigação de domínio (0.14). Todas as respostas são simuladas: nenhum teste usa a internet."""

import re
import unittest
import urllib.error
from unittest import mock

import base  # noqa: F401  (prepara o caminho do código)
import curiosidades
import dominio
import ip_publico
from base import ver

NOME = "example.com"
CERTIFICADOS = [
    {"dns_names": ["example.com", "*.example.com", "www.example.com", "DEV.example.com"]},
    {"dns_names": ["vpn2.example.com", "blog.example.com", "outro.example.org", "malexample.com"]},
]
REGISTROS = {
    ("example.com", "A"): [(1, "104.16.132.229")],
    ("www.example.com", "A"): [(5, "example.com."), (1, "104.16.132.229"), (1, "10.0.0.5")],
    ("example.com", "MX"): [(15, "1 aspmx.l.google.com.")],
    ("example.com", "TXT"): [(16, "outra=coisa"), (16, '"v=spf1 include:_spf.google.com" " ~all"')],
}


def http(codigo):
    """Erro que a API devolve, como 404."""
    return urllib.error.HTTPError("x", codigo, "x", {}, None)


class Internet:
    """Faz o papel das APIs. fora tem pedaços de endereços que não respondem."""

    def __init__(self, registros=REGISTROS, fora=(), rdap=None):
        self.registros, self.fora, self.rdap, self.pedidos = registros, fora, rdap, []

    def __call__(self, url, espera=0):
        self.pedidos.append(url)
        if any(f in url for f in self.fora):
            raise OSError("fora do ar")
        if "data.iana.org" in url:
            return {"services": [[["com"], ["https://rdap.teste/"]]]}
        if "rdap.teste" in url:
            if self.rdap:
                raise self.rdap
            return {
                "events": [
                    {"eventAction": "registration", "eventDate": "2016-03-08T00:00:00Z"},
                    {"eventAction": "expiration", "eventDate": "2030-03-08T00:00:00Z"},
                ],
                "secureDNS": {"delegationSigned": False},
            }
        if "dns.google" in url:
            nome, tipo = re.search(r"name=(.+)&type=(\w+)", url).groups()
            if self.registros is None:
                return {"Status": 3}
            return {
                "Status": 0,
                "Answer": [{"type": t, "data": v} for t, v in self.registros.get((nome, tipo), [])],
            }
        if "certspotter" in url:
            return CERTIFICADOS
        if "crt.sh" in url:
            return [{"name_value": "old.example.com\npessoa@example.com"}]
        return {
            "data": {"asns": [{"holder": "CLOUDFLARENET - Cloudflare, Inc."}], "resource": "104.16.0.0/12"}
        }


class Dominio(unittest.TestCase):
    """O que é oferecido, o que é enviado e como as respostas são explicadas."""

    def setUp(self):
        for modulo in (dominio, curiosidades, ip_publico):
            p = mock.patch.dict(modulo._memoria, clear=True)
            p.start()
            self.addCleanup(p.stop)

    def investigar(self, internet=None):
        """Faz as mesmas consultas da tela e devolve as respostas."""
        self.internet = internet or Internet()
        with (
            mock.patch("dominio.baixar", self.internet),
            mock.patch("curiosidades.baixar", self.internet),
            mock.patch("ip_publico.baixar", self.internet),
        ):
            r = {f: dominio.consultar(f, NOME) for f in dominio.FONTES}
            r["donos"] = dominio.donos(r["dns"])
        return r

    def test_quando_oferece(self):
        for texto, esperado in {
            "example.com": NOME,
            "https://www.example.com/a?senha=1": NOME,
            "loja.example.com.br": "example.com.br",
            "whois example.com": NOME,
            "Domain Name: EXAMPLE.COM\nCreation Date: 2016-03-08": NOME,
            "scan.txt": None,
            "servidor.local": None,
            "maquina.htb": None,
            "192.168.0.1": None,
            "nmap 192.168.56.101": None,
            "o que é filtered": None,
        }.items():
            self.assertEqual(ver(texto)[0]["investigar"], esperado, texto)

    def test_dominio_sozinho_nao_e_lacuna(self):
        self.assertFalse(ver(NOME)[0]["lacuna"])

    def test_explicar_nao_usa_a_internet(self):
        with mock.patch("dominio.baixar", side_effect=AssertionError):
            ver(NOME)

    def test_ficha_completa(self):
        r = self.investigar()
        linhas = dict(dominio.linhas(r))
        self.assertIn("08/03/2016, há ", linhas["Registrado"])
        self.assertEqual(linhas["Vence em"], "08/03/2030")
        self.assertEqual(linhas["Hospedagem"], "Cloudflare, Inc.")
        self.assertEqual(linhas["E-mail"], "Google Workspace")
        self.assertEqual(linhas["DNSSEC"], "desligado")
        self.assertTrue(dominio.completo(r))
        self.assertEqual(dominio.falhas(r), [])
        texto = dominio.ficha(NOME, r)
        for trecho in ("vpn2.example.com (acesso remoto)", "- blog.example.com", "SPF: tem", "DMARC: falta"):
            self.assertIn(trecho, texto)

    def test_nomes_so_do_dominio_e_pistas_primeiro(self):
        nomes = self.investigar()["nomes"]["nomes"]
        self.assertEqual(nomes, [f"{n}.example.com" for n in ("blog", "dev", "vpn2", "www")])
        com_pista, outros = dominio.separar(nomes, NOME)
        self.assertEqual([n for n, _ in com_pista], ["dev.example.com", "vpn2.example.com"])
        self.assertEqual(outros, ["blog", "www"])

    def test_ip_interno_nao_sai_da_maquina(self):
        r = self.investigar()
        self.assertIsNone(r["donos"]["10.0.0.5"])
        self.assertFalse([u for u in self.internet.pedidos if "10.0.0.5" in u])
        self.assertIn("interno", dominio.empresa("10.0.0.5", r))
        self.assertEqual(dominio.cdn(r), "Cloudflare, Inc.")

    def test_reserva_quando_o_cert_spotter_falha(self):
        r = self.investigar(Internet(fora=["certspotter"]))
        self.assertEqual(r["nomes"], {"nomes": ["old.example.com"], "fonte": "crt.sh"})  # sem o e-mail

    def test_cert_spotter_bom_nao_chama_o_crt_sh(self):
        self.investigar()
        self.assertFalse([u for u in self.internet.pedidos if "crt.sh" in u])

    def test_falha_parcial_e_nova_tentativa(self):
        r = self.investigar(Internet(fora=["certspotter", "crt.sh"]))
        self.assertEqual(dominio.falhas(r), ["nomes"])
        self.assertIn("Não consegui buscar os nomes", dominio.ficha(NOME, r))
        self.assertIsNone(dominio.comando_sites(NOME, r))
        self.assertEqual(dominio.falhas(self.investigar()), [])  # a falha não ficou guardada
        self.assertFalse([u for u in self.internet.pedidos if "dns.google" in u])  # o resto, sim

    def test_tudo_fora_do_ar(self):
        r = self.investigar(Internet(fora=["http"]))
        self.assertEqual(dominio.falhas(r), ["registro", "dns", "nomes"])
        self.assertFalse(dominio.nao_existe(r))
        dominio.ficha(NOME, r)

    def test_ripestat_fora_do_ar(self):
        self.assertEqual(dominio.falhas(self.investigar(Internet(fora=["ripe.net"]))), ["donos"])

    def test_dominio_que_nao_existe(self):
        self.assertTrue(dominio.nao_existe(self.investigar(Internet(registros=None, rdap=http(404)))))

    def test_registro_com_defeito_nao_quer_dizer_que_nao_existe(self):
        self.assertFalse(dominio.nao_existe(self.investigar(Internet(registros=None, rdap=http(500)))))

    def test_protecao_do_email(self):
        def titulos(spf, dmarc):
            return [t for t, _, _ in dominio.protecao({"spf": spf, "dmarc": dmarc}).values()]

        self.assertEqual(titulos(None, None), ["SPF: falta", "DMARC: falta"])
        self.assertEqual(
            titulos("v=spf1 +all", "v=DMARC1; p=none; sp=reject"), ["SPF: aberto demais", "DMARC: só observa"]
        )
        self.assertEqual(titulos("v=spf1 all", "v=DMARC1;p=quarantine")[0], "SPF: aberto demais")
        self.assertEqual(titulos("v=spf1 -all", "v=DMARC1; p=reject"), ["SPF: tem", "DMARC: tem"])
        bom = {"spf": "v=spf1 -all", "dmarc": "v=DMARC1; p=reject"}
        self.assertEqual(dominio.selo_email(bom), ("ok", "e-mail", "ok"))
        self.assertEqual(dominio.selo_email({**bom, "dmarc": None}), ("falta", "DMARC", "aviso"))
        self.assertEqual(dominio.selo_email({**bom, "spf": None}), ("falta", "SPF", "aviso"))

    def test_quem_cuida_do_email(self):
        for mx, esperado in (
            ([], "nenhum servidor anunciado"),
            ([""], "não recebe e-mail"),
            (["x.mail.protection.outlook.com"], "Microsoft 365"),
            (["mx.falsogoogle.com"], "mx.falsogoogle.com"),
        ):
            self.assertEqual(dominio.quem_cuida_do_email({"mx": mx}), esperado)

    def test_comando_sugerido(self):
        comando = dominio.comando_sites(NOME, self.investigar())
        self.assertTrue(comando.startswith("httpx-toolkit -u www.example.com,dev.example.com,vpn2."))
        self.assertNotIn("erro:", ver(comando)[1])


if __name__ == "__main__":
    unittest.main()
