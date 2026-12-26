"""A lista de falhas famosas: o formato, a cópia baixada e o robô que confere tudo uma vez por semana."""

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import base  # prepara o caminho do código, por isso vem antes

# isort: split
import famosas

sys.path.insert(0, str(Path(base.__file__).parent.parent / "manutencao"))
import atualizar_famosas as robo  # noqa: E402

FALHA = {
    "nome": "Samba",
    "cve": "CVE-2017-7494",
    "nota": 9.8,
    "texto": "Escrito por uma pessoa.",
    "faixas": [{"de": "4.5.0", "antes": "4.5.10"}, {"de": "4.6.0", "ate": "4.6.3"}],
    "exatas": ["4.7.0rc1"],
}


def com(**troca):
    """Uma lista com uma falha, com algum campo trocado."""
    return {"data": "2027-01-04", "falhas": [{**copy.deepcopy(FALHA), **troca}]}


def do_nvd(cve="CVE-2017-7494", nota=9.8, vetor="NETWORK", **faixa):
    """Uma resposta do NVD, no formato real, só com o que o robô lê."""
    alvo = {"vulnerable": True, "criteria": "cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*", **faixa}
    sistema = {"vulnerable": True, "criteria": "cpe:2.3:o:debian:debian_linux:8.0:*:*:*:*:*:*:*"}
    metricas = {"cvssMetricV31": [{"cvssData": {"baseScore": nota, "attackVector": vetor}}]}
    nos = [{"nodes": [{"cpeMatch": [alvo]}]}, {"nodes": [{"cpeMatch": [sistema]}]}]
    return {"vulnerabilities": [{"cve": {"id": cve, "metrics": metricas, "configurations": nos}}]}


class Lista(unittest.TestCase):
    """O que o programa aceita e como usa."""

    def setUp(self):
        pasta = tempfile.TemporaryDirectory()
        self.addCleanup(pasta.cleanup)
        self.pasta = Path(pasta.name) / "reconta"
        troca = mock.patch("config.CFG", self.pasta / "config.json")
        troca.start()
        self.addCleanup(troca.stop)
        famosas.lista.cache_clear()
        self.addCleanup(famosas.lista.cache_clear)

    def test_faixas(self):
        for versao, esperado in (
            ("4.4.9", False),
            ("4.5.0", True),
            ("4.5.9", True),
            ("4.5.10", False),
            ("4.6.3-Debian", True),
            ("4.6.4", False),
            ("4.5", False),  # incompleta: não dá para dizer
            ("4.7.0rc1", True),
            ("4.7.0", False),
            ("9" * 5000, False),
            ("x", False),
        ):
            with self.subTest(versao[:20]):
                self.assertEqual(famosas.atinge(FALHA, versao), esperado)

    def test_a_lista_do_programa_esta_certa(self):
        dados = json.loads(robo.ARQUIVO.read_text("utf-8"))
        self.assertEqual(len(famosas.validar(dados)["falhas"]), len(dados["falhas"]))
        chaves = [(f["nome"], f["cve"]) for f in dados["falhas"]]
        self.assertEqual(len(chaves), len(set(chaves)))
        self.assertFalse({c for _, c in chaves} & set(dados["ignoradas"]))

    def test_recusa_lista_estranha(self):
        for dados in (
            [],
            {},
            {"data": "ontem", "falhas": []},
            {"data": "2027-01-04", "falhas": [1]},
            com(texto="uma\nduas"),
            com(texto=None),
            com(cve="CVE-1; rm"),
            com(nota="alta"),
            com(exatas=["(a+)+$"]),
            com(exatas="4.6.3"),
            com(faixas=[{"de": "4.6"}]),
            com(faixas=[{"de": "4.6", "antes": "x"}]),
            com(faixas={}),
        ):
            with self.subTest(str(dados)[:80]), self.assertRaises(ValueError):
                famosas.validar(dados)
        self.assertEqual(famosas.validar(com(nome="Programa do futuro"))["falhas"], [])

    def test_vale_a_mais_nova(self):
        minha = famosas.lista()["data"]
        for data, vale in (("2099-01-01", "2099-01-01"), ("2020-01-01", minha)):
            with mock.patch("famosas.baixar", return_value={**com(), "data": data}):
                famosas.atualizar()
            self.assertEqual(famosas.lista()["data"], vale)
        (self.pasta / famosas.GUARDADA).write_text("{estragado")
        famosas.lista.cache_clear()
        self.assertEqual(famosas.lista()["data"], minha)

    def test_lista_ruim_da_internet_nao_troca_a_boa(self):
        with mock.patch("famosas.baixar", return_value=com()):
            famosas.atualizar()
        antes = (self.pasta / famosas.GUARDADA).read_text()
        with mock.patch("famosas.baixar", return_value=com(texto="a\nb")), self.assertRaises(ValueError):
            famosas.atualizar()
        self.assertEqual((self.pasta / famosas.GUARDADA).read_text(), antes)


class Robo(unittest.TestCase):
    """O que ele propõe. A internet é de mentira."""

    def buscar(self, resposta):
        with mock.patch.object(robo, "baixar", return_value=resposta), mock.patch.object(robo.time, "sleep"):
            return list(robo.do_nvd("Samba", "samba:samba").values())

    def test_le_a_resposta_do_nvd(self):
        (f,) = self.buscar(do_nvd(versionStartIncluding="4.6.0", versionEndExcluding="4.6.4"))
        self.assertEqual((f["faixas"], f["exatas"]), ([{"de": "4.6.0", "antes": "4.6.4"}], []))
        self.assertTrue(f["texto"].startswith(robo.INICIO))
        famosas.validar({"data": "2027-01-04", "falhas": [f]})

    def test_so_o_que_e_grave_e_pela_rede(self):
        faixa = {"versionEndExcluding": "4.6.4"}
        self.assertEqual(self.buscar(do_nvd(nota=8.9, **faixa)), [])
        self.assertEqual(self.buscar(do_nvd(vetor="LOCAL", **faixa)), [])
        self.assertEqual(self.buscar(do_nvd()), [])  # sem dizer até qual versão, não dá para usar

    def test_juntar(self):
        nova = {**copy.deepcopy(FALHA), "texto": "Do robô.", "faixas": [{"de": "4.5.0", "antes": "4.5.11"}]}
        outra = {**nova, "cve": "CVE-2027-1000", "nota": 10.0}
        falhas, mudancas = robo.juntar([FALHA], [nova, outra])
        self.assertEqual([f["cve"] for f in falhas], ["CVE-2027-1000", FALHA["cve"]])
        self.assertEqual(falhas[1]["texto"], FALHA["texto"])
        self.assertEqual(falhas[1]["faixas"], nova["faixas"])
        self.assertEqual(len(mudancas), 2)
        self.assertEqual(robo.juntar([FALHA], [copy.deepcopy(FALHA)]), ([FALHA], []))
        self.assertEqual(robo.juntar([FALHA], [outra], [outra["cve"]]), ([FALHA], []))
        self.assertEqual(robo.juntar([FALHA], [])[0], [FALHA])  # sumir do NVD não apaga


if __name__ == "__main__":
    unittest.main()
