"""Conferir de novo (0.19): leitura do relatório salvo e o que ainda aparece."""

import base64
import json
import tempfile
import unittest
import zlib
from pathlib import Path

import base  # noqa: F401  (prepara o caminho do código)
import linha
import relatorio_arquivo as arq
import reteste as t
from scan_salvo import FalhaArquivo
from test_rede_interna import AMOSTRAS, IP
from test_relatorio_arquivo import TEM_PDF, com

NMAP = f"""$ nmap -sV {IP}
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-25 14:00
Nmap scan report for {IP}
Host is up (0.0010s latency).
PORT   STATE SERVICE VERSION
21/tcp open  ftp     vsftpd 2.3.4
80/tcp open  http    Apache httpd 2.4.49
Nmap done: 1 IP address (1 host up) scanned in 6.51 seconds"""
SEM_FTP = NMAP.replace("21/tcp open  ftp     vsftpd 2.3.4", "21/tcp closed ftp")
DESLIGADA = (
    f"$ nmap -sV {IP}\nNote: Host seems down.\nNmap done: 1 IP address (0 hosts up) scanned in 3 seconds"
)


def salvar(inv, formato=".html"):
    """Salva em um lugar temporário e lê de volta."""
    with tempfile.TemporaryDirectory() as pasta:
        return t.ler(arq.salvar(inv, f"{pasta}/r", formato))


def de_novo(antes, *textos):
    """Situação de cada ponto antigo depois de rodar estes textos."""
    inv = t.comecar(salvar(com(*antes)))
    for item in com(*textos).itens:
        inv.itens.append(item)
    return inv, {p.titulo.split(":")[0]: s for p, s in t.conferir(inv)}


class Arquivo(unittest.TestCase):
    """A lista de achados dentro do relatório."""

    def test_vai_e_volta_nos_tres_formatos(self):
        inv = com(NMAP, AMOSTRAS["enum_ng"], nome="Aula é 6", alvo=IP, autorizacao="Professor")
        for formato in (".html", ".md", *([".pdf"] if TEM_PDF else [])):
            lido = salvar(inv, formato)
            self.assertEqual((lido.nome, lido.alvo, lido.autorizacao), ("Aula é 6", IP, "Professor"))
            self.assertEqual([p.titulo for p in lido.pontos], [a.titulo for a in arq.inv_.achados(inv)])

    def test_senha_nao_vai_na_lista(self):
        cmd = AMOSTRAS["enum_ng"].replace("enum4linux-ng -A", "enum4linux-ng -u ana -p S3gredo9 -A")
        dados = zlib.decompress(base64.b64decode(t.guardar(com(cmd)).removeprefix(t.MARCA)))
        self.assertNotIn(b"S3gredo9", dados)
        self.assertIn("[escondido]", dados.decode())

    def test_arquivos_ruins(self):
        certo = {"formato": 1, "nome": "a", "alvo": "", "autorizacao": "", "responsavel": "", "data": "x"}
        certo |= {"versao": 1, "pontos": []}

        def em_bytes(dados):
            return t.MARCA + base64.b64encode(zlib.compress(json.dumps(dados).encode()))

        with tempfile.TemporaryDirectory() as pasta:
            caminho = Path(pasta) / "r.html"
            for conteudo in (
                b"<html>antigo</html>",
                t.MARCA + b"abc",
                t.MARCA + base64.b64encode(b"nada"),
                t.MARCA + base64.b64encode(zlib.compress(b" " * 9_000_000)),
                em_bytes([]),
                em_bytes({**certo, "formato": 9}),
                em_bytes({**certo, "nome": 5}),
                em_bytes({**certo, "pontos": [["a", "b", 77, "", ""]]}),
                em_bytes({**certo, "pontos": [["a"]]}),
            ):
                caminho.write_bytes(conteudo)
                with self.assertRaises(FalhaArquivo, msg=conteudo[:60]):
                    t.ler(caminho)
            caminho.write_bytes(em_bytes(certo))
            self.assertEqual(t.ler(caminho).pontos, [])
            self.assertFalse(t.tem_dados(Path(pasta) / "nao-existe"))

    def test_comando_perigoso_nao_ganha_botao(self):
        for comando, pode in (
            (f"nmap -sV {IP}", True),
            (f"sudo nmap -sU {IP}", True),
            ("rm -rf /", False),
            (f"nmap {IP}; rm -rf ~", False),
            (f"nmap {IP} $(id)", False),
            ("", False),
        ):
            self.assertEqual(t.Ponto(IP, "x", 1, "", comando).da_para_copiar, pode, comando)


class Conferir(unittest.TestCase):
    """O que ainda aparece, o que não aparece mais e o que falta."""

    def test_situacoes(self):
        self.assertEqual(set(de_novo([NMAP])[1].values()), {t.FALTA})
        inv, agora = de_novo([NMAP], SEM_FTP)
        self.assertEqual(agora, {"vsftpd 2.3.4": t.SUMIU, "Apache 2.4.49": t.AINDA})
        self.assertEqual(t.frase(inv), "1 ainda aparece, 1 não aparece mais")

    def test_so_conclui_se_a_maquina_respondeu(self):
        self.assertEqual(set(de_novo([NMAP], DESLIGADA)[1].values()), {t.FALTA})
        self.assertEqual(set(de_novo([AMOSTRAS["enum_ng"]], AMOSTRAS["enum_nada"])[1].values()), {t.FALTA})

    def test_so_conclui_com_o_mesmo_comando(self):
        sem_versao = SEM_FTP.replace("nmap -sV", "nmap").replace("Apache httpd 2.4.49", "")
        self.assertEqual(set(de_novo([NMAP], sem_versao)[1].values()), {t.FALTA})
        com_sudo = SEM_FTP.replace("$ nmap", "$ sudo nmap")
        self.assertEqual(de_novo([NMAP], com_sudo)[1]["vsftpd 2.3.4"], t.SUMIU)

    def test_correcao_de_uma_pasta(self):
        fechada = AMOSTRAS["enum_ng"].replace("Mapping: OK, Listing: OK", "Mapping: DENIED, Listing: N/A")
        _, agora = de_novo([AMOSTRAS["enum_ng"]], fechada)
        self.assertEqual(agora["Pasta aberta sem senha"], t.SUMIU)
        self.assertEqual(agora["SMB 1 ligado"], t.AINDA)

    def test_o_que_falta_segue_no_proximo_relatorio(self):
        inv, _ = de_novo([NMAP, AMOSTRAS["enum_ng"]], SEM_FTP)
        proximo = salvar(inv)
        titulos = [p.titulo for p in proximo.pontos]
        self.assertIn("SMB 1 ligado", titulos)
        self.assertNotIn("vsftpd 2.3.4: falhas não consultadas", titulos)
        self.assertEqual((inv.anterior.versao, proximo.versao), (1, 2))

    def test_relatorio_e_terminal(self):
        inv, _ = de_novo([NMAP], SEM_FTP, AMOSTRAS["snmp"])
        texto = arq.montar(inv, ".md").decode()
        self.assertIn("1 ainda aparece, 1 não aparece mais, de um total de 2", texto)
        self.assertRegex(texto, r"\| vsftpd 2\.3\.4, versão visível .* \| Não aparece mais \|")
        self.assertRegex(texto, r"\| SNMP com a senha de fábrica .* \| Novo \|")
        self.assertNotIn("Comparação", arq.montar(com(NMAP), ".md").decode())
        self.assertIn(f"  nmap -sV {IP}\n", linha._relatorio(salvar(com(NMAP))))


if __name__ == "__main__":
    unittest.main()
