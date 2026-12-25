"""Escolha da IA (0.20). As respostas vêm de um servidor falso neste computador, sem usar a internet."""

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

import base  # noqa: F401  (prepara o caminho do código)
import config
import ia
import segredos


class Falso(BaseHTTPRequestHandler):
    """Responde no formato da OpenAI e anota o que recebeu."""

    codigo, corpo, recebidos = 200, None, []

    def _responder(self, corpo):
        self.send_response(self.codigo)
        if self.codigo == 302:
            self.send_header("Location", "/roubar")
        self.end_headers()
        self.wfile.write(json.dumps(corpo).encode())

    def do_GET(self):  # noqa: N802  (nome exigido pelo http.server)
        """Lista de modelos do Ollama."""
        type(self).recebidos.append((self.path, dict(self.headers), None))
        self._responder(
            {
                "models": [
                    {"name": "grande:cloud"},
                    {"name": "x", "remote_host": "https://ollama.com"},
                    {"name": "gemma3:4b"},
                ]
            }
        )

    def do_POST(self):  # noqa: N802
        """Uma pergunta."""
        dados = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).recebidos.append((self.path, dict(self.headers), dados))
        self._responder(self.corpo or {"choices": [{"message": {"content": " Olá "}}]})

    def log_message(self, *_):
        """Sem mensagens no meio dos testes."""


class ComServidor(unittest.TestCase):
    """Cada teste usa preferências e chaves em uma pasta temporária."""

    def setUp(self):
        self.servidor = HTTPServer(("127.0.0.1", 0), Falso)
        threading.Thread(target=self.servidor.serve_forever, daemon=True).start()
        base_url = f"http://127.0.0.1:{self.servidor.server_port}"
        Falso.codigo, Falso.corpo, Falso.recebidos = 200, None, []
        self.pasta = tempfile.TemporaryDirectory()
        falsos = {n: {**d, "url": f"{base_url}/{n}"} for n, d in ia.PROVEDORES.items()}
        falsos["ollama"]["modelos"] = f"{base_url}/api/tags"
        cfg = Path(self.pasta.name)
        for alvo, trocas in (
            (ia, {"PROVEDORES": falsos, "PASTA_CFG": cfg}),
            (config, {"CFG": cfg / "config.json"}),
        ):
            troca = mock.patch.multiple(alvo, **trocas)
            troca.start()
            self.addCleanup(troca.stop)

    def tearDown(self):
        self.servidor.shutdown()
        self.servidor.server_close()
        self.pasta.cleanup()

    def test_cada_ia_tem_a_sua_chave(self):
        chaves = {"groq": "gsk_" + "a" * 40, "gemini": "AQ." + "b" * 40, "openrouter": "sk-or-v1-" + "c" * 40}
        for nome, chave in chaves.items():
            ia.escolher(nome)
            self.assertFalse(ia.pronta())
            for outra in chaves.values():
                if outra != chave:
                    self.assertRaises(ia.FalhaIA, ia.gravar_chave, outra)
            ia.gravar_chave(chave)
        for nome, chave in chaves.items():
            ia.escolher(nome)
            self.assertEqual(ia.perguntar("oi"), "Olá")
            caminho, cabecalhos, corpo = Falso.recebidos[-1]
            self.assertEqual((caminho, cabecalhos["Authorization"]), (f"/{nome}", f"Bearer {chave}"))
            self.assertEqual(corpo["model"], ia.PROVEDORES[nome]["modelo"])
        ia.apagar_chave()
        self.assertFalse(ia.pronta())
        ia.escolher("groq")
        self.assertTrue(ia.pronta())

    def test_ollama_so_usa_modelo_deste_computador(self):
        ia.escolher("ollama")
        self.assertTrue(ia.pronta())
        with mock.patch.dict("os.environ", {"http_proxy": "http://127.0.0.1:1"}):
            self.assertEqual(ia.perguntar("oi"), "Olá")
        _, cabecalhos, corpo = Falso.recebidos[-1]
        self.assertEqual(corpo["model"], "gemma3:4b")
        self.assertNotIn("Authorization", cabecalhos)
        ia.PROVEDORES["ollama"]["modelos"] = "http://127.0.0.1:1/api/tags"
        with self.assertRaisesRegex(ia.FalhaIA, "Não achei o Ollama"):
            ia.perguntar("oi")

    def test_erros_viram_frases(self):
        ia.gravar_chave("gsk_" + "a" * 40)
        for codigo, frase in (
            (401, "recusou a chave"),
            (404, "não oferece mais"),
            (429, "limite"),
            (500, "500"),
        ):
            Falso.codigo = codigo
            with self.assertRaisesRegex(ia.FalhaIA, frase):
                ia.perguntar("oi")
        Falso.codigo = 200
        for corpo in ({"choices": []}, {"choices": [{"message": {"content": None}}]}, [1]):
            Falso.corpo = corpo
            self.assertRaises(ia.FalhaIA, ia.perguntar, "oi")

    def test_a_chave_nao_segue_um_desvio(self):
        ia.gravar_chave("gsk_" + "a" * 40)
        Falso.codigo = 302
        self.assertRaises(ia.FalhaIA, ia.perguntar, "oi")
        self.assertEqual([caminho for caminho, *_ in Falso.recebidos], ["/groq"])

    def test_chaves_sao_escondidas_na_selecao(self):
        for chave in ("AQ." + "b" * 40, "sk-or-v1-" + "c" * 40, "gsk_" + "a" * 40):
            self.assertNotIn(chave, segredos.esconder(f"minha chave é {chave}")[0])

    def test_preferencia_estragada_volta_ao_padrao(self):
        ia.escolher("../../etc")
        self.assertEqual(ia.escolhido(), "groq")


class Citacao(unittest.TestCase):
    """O trecho do manual que a IA diz ter usado."""

    MANUAL = "-sV: Probe open ports to determine\n   service/version info"

    def test_confere_no_manual(self):
        for citacao, existe in (
            ("Probe open ports to determine service/version info", True),
            ("probe OPEN ports", True),
            ("Scans everything quickly", False),
            ("....", False),
        ):
            texto, trecho, achou = ia.conferir_citacao(f'Mostra versões.\nManual: "{citacao}"', self.MANUAL)
            self.assertEqual((texto, trecho, achou), ("Mostra versões.", citacao, existe))

    def test_sem_citacao(self):
        self.assertEqual(ia.conferir_citacao("Só a resposta.", self.MANUAL), ("Só a resposta.", None, None))


if __name__ == "__main__":
    unittest.main()
