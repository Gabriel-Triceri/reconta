"""Testes das curiosidades, sem usar a internet: as respostas são cópias das reais, resumidas."""

import unittest
from unittest import mock

import base  # noqa: F401  (prepara o caminho do código)
import curiosidades

LINHAS = [
    {"name": "2.4", "isEol": False, "eolFrom": None, "latest": {"name": "2.4.72"}},
    {"name": "2.2", "isEol": True, "eolFrom": "2017-07-11", "latest": {"name": "2.2.34"}},
]
DOMINIO = {
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
    ],
    "secureDNS": {"delegationSigned": True},
}


def titular(tipo, nome):
    """Entidade do RDAP com o dono do domínio."""
    vcard = ["vcard", [["version", {}, "text", "4.0"], ["kind", {}, "text", tipo], ["fn", {}, "text", nome]]]
    return {"roles": ["registrant"], "vcardArray": vcard}


class Curiosidades(unittest.TestCase):
    """O que é mostrado, o que é enviado e o que acontece quando a rede falha."""

    def setUp(self):
        self.pedidos, self.dominio = [], dict(DOMINIO)
        for alvo in (
            mock.patch("curiosidades.baixar", self.falsa),
            mock.patch.dict(curiosidades._memoria, clear=True),
        ):
            alvo.start()
            self.addCleanup(alvo.stop)

    def falsa(self, url, espera=0):
        """Imita as APIs e anota cada endereço pedido."""
        self.pedidos.append(url)
        if url == curiosidades.SERVIDORES_RDAP:
            return {"services": [[["com"], ["https://rdap.com/v1/"]], [["br"], ["https://rdap.br/"]]]}
        return self.dominio if "/domain/" in url else {"result": {"releases": LINHAS}}

    def versao(self, numero, distro=False):
        """Pesquisa uma versão do Apache."""
        achadas = list(curiosidades.pesquisar([{"nome": "Apache", "versao": numero, "distro": distro}], None))
        return achadas[0][0] if achadas else None

    def test_suporte(self):
        self.assertIn("não recebe mais correções oficiais desde 11/07/2017", self.versao("2.2.8"))
        self.assertIn("distribuição", self.versao("2.2.8", True))
        self.assertIn("A mais nova dela é a 2.4.72; esta é a 2.4.49", self.versao("2.4.49"))
        self.assertEqual(self.versao("2.4.72"), "A linha 2.4 do Apache ainda recebe correções.")
        self.assertIn("mais antiga que todas", self.versao("1.3.1"))
        self.assertIsNone(self.versao("3.0.0"))
        self.assertEqual(self.pedidos, [f"{curiosidades.SUPORTE}/apache-http-server/"])  # sem a versão

    def test_registro(self):
        self.dominio["entities"] = [titular("org", "Empresa S.A.")]
        ((texto, fonte),) = curiosidades.pesquisar([], "loja.exemplo.com.br")
        self.assertIn("exemplo.com.br existe desde 14/08/1995", texto)
        self.assertIn("vence em 13/08/2027. Titular: Empresa S.A. Usa DNSSEC", texto)
        self.assertEqual(fonte, "RDAP. Enviei só exemplo.com.br")
        self.assertEqual(self.pedidos[-1], "https://rdap.br/domain/exemplo.com.br")

    def test_nao_mostra_nome_de_pessoa(self):
        self.dominio["entities"] = [titular("individual", "Maria da Silva")]
        ((texto, _),) = curiosidades.pesquisar([], "exemplo.com")
        self.assertNotIn("Maria", texto)
        self.assertIn("pessoa física", texto)

    def test_nomes_internos_nao_saem(self):
        for nome in (
            "dc01.empresa.local",
            "servidor.interno",
            "lab.test",
            "192.168.56.101",
            "8.8.8.8",
            "a b.com",
        ):
            self.assertEqual(list(curiosidades.pesquisar([], nome)), [])
        self.assertLessEqual(set(self.pedidos), {curiosidades.SERVIDORES_RDAP})

    def test_dominio_principal(self):
        for nome, esperado in {
            "www.example.com": "example.com",
            "a.b.exemplo.com.br": "exemplo.com.br",
            "registro.br": "registro.br",
            "www.registro.br": "registro.br",
            "bbc.co.uk": "bbc.co.uk",
        }.items():
            self.assertEqual(curiosidades.principal(nome), esperado)

    def test_rede_fora_do_ar_ou_resposta_estranha(self):
        for defeito in (OSError, ValueError):
            with mock.patch("curiosidades.baixar", side_effect=defeito):
                self.assertIsNone(self.versao("2.2.8"))
        for resposta in ({}, [], None, {"result": None}, {"services": []}):
            with mock.patch("curiosidades.baixar", return_value=resposta):
                curiosidades._memoria.clear()
                self.assertIsNone(self.versao("2.2.8"))
                self.assertEqual(list(curiosidades.pesquisar([], "exemplo.com")), [])
