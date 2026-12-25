"""Análise de site (0.17): cabeçalhos do curl, limite 429 e código-fonte. Nenhum teste usa a internet."""

import time
import unittest

import base  # noqa: F401  (prepara o caminho do código)
import investigacao as i
import pagina
import relatorio_arquivo as arq
import scan_salvo
import segredos
from base import ver

CABECALHOS = """$ curl -I http://192.168.56.101
HTTP/1.1 200 OK
Date: Fri, 25 Dec 2026 12:00:00 GMT
Server: Apache/2.2.8 (Ubuntu) DAV/2
X-Powered-By: PHP/5.2.4
Set-Cookie: PHPSESSID=segredo123; path=/
Content-Type: text/html"""
PAGINA = """$ curl -s http://192.168.56.101
<!DOCTYPE html>
<html><head><title>Loja de teste</title>
<meta name="generator" content="WordPress 5.8.1">
<script src="/js/jquery-1.12.4.min.js"></script>
<script src="https://cdn.example.com/x.js"></script>
<script src="https://cdn.example.com/y.js" integrity="sha384-abc"></script>
<link rel="stylesheet" href="/wp-content/plugins/contato/estilo.css?ver=4.2">
</head><body>
<!-- senha: minhasenha99 -->
<!-- TODO: tirar o servidor de testes -->
<a href="/admin/">x</a> <a href="/backup/site.sql">y</a> <a href="https://outro.example/admin">z</a>
<p>Fale com pessoa@example.com. API em http://10.0.0.12/v1</p>
<form action="/login.php" method="post"><input type="text" name="u"><input type="password" name="p"></form>
<script>var a=1; //# sourceMappingURL=app.js.map
</script></body></html>"""


def alertas(r):
    """Títulos dos alertas."""
    return [b["titulo"] for b in r["blocos"] if b["tipo"] == "alerta"]


class Cabecalhos(unittest.TestCase):
    """Resultado do curl -I."""

    def test_o_que_falta(self):
        r, _ = ver(CABECALHOS)
        self.assertEqual(
            (r["ferramenta"], r["nivel"], r["resumo"]), ("curl", "leve", "O site respondeu: 200.")
        )
        faltam = [b["titulo"] for b in r["blocos"] if b.get("aba") == "Faltam"]
        self.assertIn("Content-Security-Policy", faltam)
        self.assertNotIn("Strict-Transport-Security", faltam)  # só vale em HTTPS
        self.assertEqual(alertas(r)[-1], "Cookie PHPSESSID sem HttpOnly")
        self.assertEqual({v["nome"] for v in r["versoes"]}, {"Apache", "PHP"})
        self.assertNotIn("segredo123", str(r["blocos"]))

    def test_https_cobra_mais(self):
        r, _ = ver(CABECALHOS.replace("http://", "https://"))
        self.assertIn("Strict-Transport-Security", alertas(r))
        self.assertIn("Cookie PHPSESSID sem HttpOnly e Secure", alertas(r))

    def test_cookies(self):
        r, _ = ver(
            "HTTP/1.1 200 OK\nSet-Cookie: _ga=GA1.2.3; Max-Age=63072000; Domain=.a.example\n"
            "Set-Cookie: connect.sid=abc; HttpOnly; Secure; SameSite=None\nSet-Cookie: tema=claro"
        )
        self.assertEqual([t for t in alertas(r) if "Cookie" in t], [])
        texto = next(b["texto"] for b in r["blocos"] if b["titulo"] == "Cookies que o site entrega")
        for trecho in (
            "estatística do Google; dura 730 dias; vale em todos",
            "Express",
            "SameSite=None: outros",
        ):
            self.assertIn(trecho, texto)
        self.assertIn("tema: uso não identificado; vale até fechar o navegador; sem marcas", texto)
        for data in ("Thu, 01-Jan-1970 00:00:00 GMT", "lixo", "Fri, 01 Jan 2100 00:00:00 GMT"):
            ver(f"HTTP/1.1 200 OK\nSet-Cookie: a=b; Expires={data}")

    def test_site_protegido(self):
        bons = """HTTP/2 200
content-security-policy: default-src 'self'; frame-ancestors 'none'
x-content-type-options: nosniff
referrer-policy: no-referrer
set-cookie: id=1; HttpOnly; Secure"""
        self.assertEqual(alertas(ver("curl -I http://a.example\n" + bons)[0]), [])

    def test_redirecionamento(self):
        r, titulos = ver("HTTP/1.1 301 Moved\nLocation: https://a.example/")
        self.assertEqual(alertas(r), [])
        self.assertIn("Ainda não é a página final", titulos)
        r, _ = ver("HTTP/1.1 301 Moved\nLocation: https://a.example/\n\nHTTP/2 200\nserver: nginx/1.18.0")
        self.assertIn("301 → 200", r["resumo"])
        self.assertIn("Strict-Transport-Security", alertas(r))

    def test_pagina_de_erro_nao_cobra_protecao(self):
        self.assertEqual(alertas(ver("HTTP/1.1 404 Not Found\nServer: nginx")[0]), [])

    def test_modo_detalhado_e_erros(self):
        self.assertIn(
            "O site respondeu: 200", ver("curl -v http://a.example\n< HTTP/1.1 200 OK\n< Server: x")[1]
        )
        self.assertIn("não aceitou a conexão", ver("curl: (7) Failed to connect to 10.0.0.1 port 80")[1])
        self.assertIn("erro 99", ver("curl: (99) algo novo")[1])

    def test_comando(self):
        r, titulos = ver("curl -sIL http://192.168.56.101")
        self.assertNotIn("erro:", titulos)
        for parte in ("parte:-s", "parte:-I", "parte:-L"):
            self.assertIn(parte, titulos)
        self.assertIn("Atenção com -X", ver("curl -X DELETE http://192.168.56.101/a")[1])
        self.assertEqual(ver("curl -d a=1 http://192.168.56.101")[0]["nivel"], "ativo")
        self.assertIn("erro:", ver("curl -I")[1])


class Limite(unittest.TestCase):
    """O aviso de limite de acesso."""

    def test_httpx_mais_devagar(self):
        r, titulos = ver("httpx-toolkit -l a.txt -sc -rl 100\nhttp://192.168.56.101 [429]")
        self.assertIn("aviso:O site pediu para ir mais devagar", titulos)
        self.assertEqual(r["leve"]["comando"], "httpx-toolkit -l a.txt -sc -rl 10")
        self.assertNotIn("erro:", ver(r["leve"]["comando"])[1])

    def test_sem_opcao_so_avisa(self):
        r, titulos = ver("curl -I http://a.example\nHTTP/1.1 429 Too Many Requests")
        self.assertIn("ir mais devagar", titulos)
        self.assertIsNone(r["leve"])

    def test_numero_429_em_outro_lugar_nao_conta(self):
        self.assertNotIn("mais devagar", ver("http://192.168.56.101 [200] [429]")[1])


class CodigoFonte(unittest.TestCase):
    """O código de uma página."""

    def test_reconhece(self):
        self.assertTrue(pagina.parece(PAGINA))
        for texto in ("nmap -sV <alvo>", "o que é <script>", CABECALHOS, "<nmaprun><host></host></nmaprun>"):
            self.assertFalse(pagina.parece(texto), texto)

    def test_achados(self):
        r, _ = ver(PAGINA)
        self.assertEqual(
            alertas(r),
            ["Senha ou chave em comentário", "Login sem HTTPS", "Scripts de outros sites sem conferência"],
        )
        self.assertEqual((r["nivel"], r["alvo"]), ("passivo", "http://192.168.56.101"))
        self.assertEqual({v["nome"] for v in r["versoes"]}, {"WordPress", "jQuery"})
        caminhos = next(b["pares"] for b in r["blocos"] if b.get("pares"))
        self.assertEqual([c for c, _ in caminhos], ["10.0.0.12", "app.js.map", "/admin/", "/backup/site.sql"])
        tudo = str(r)
        self.assertNotIn("minhasenha99", tudo)
        self.assertNotIn("pessoa@", tudo)
        self.assertIn("plugin contato 4.2", tudo)
        self.assertIn("linha 10: TODO", tudo)

    def test_pagina_limpa(self):
        r, _ = ver("<!DOCTYPE html><html><head><title>Oi</title></head><body><p>oi</p></body></html>")
        self.assertEqual((alertas(r), r["resumo"]), ([], "Nenhum alerta no código."))

    def test_login_com_https_nao_alerta(self):
        r, _ = ver(PAGINA.replace("http://192.168.56.101", "https://192.168.56.101", 1))
        self.assertNotIn("Login sem HTTPS", alertas(r))

    def test_token_de_formulario_nao_e_chave(self):
        r, _ = ver('<html><script>var csrf_token = "abcdef123456";</script></html>')
        self.assertEqual(alertas(r), [])
        r, _ = ver('<html><script>var api_key = "abcdef123456";</script></html>')
        self.assertEqual(alertas(r), ["Possível chave no código"])
        self.assertNotIn("abcdef123456", str(r))

    def test_erro_e_lista_de_arquivos(self):
        r, _ = ver(
            "<html><title>Index of /backup</title><body><b>Warning</b>: mysqli_connect() in /var/www/a.php on"
            " line <b>3</b></body></html>"
        )
        self.assertEqual(alertas(r), ["Mensagem de erro exposta", "Lista de arquivos aberta"])

    def test_codigo_quebrado_nao_trava(self):
        for texto in ("<html><!--", "<html><form><input type=password>", "<html " * 500, "<html><![CDATA[ x"):
            ver(texto)
        for texto in (
            "<html>" + "A" * 500_000,
            "<html>" + "<a href='x'" * 40_000,
            "<html>" + "1.1.1." * 80_000,
        ):
            inicio = time.monotonic()
            ver(texto)
            self.assertLess(time.monotonic() - inicio, 15, texto[:20])

    def test_esconder_senhas_e_rapido(self):
        inicio = time.monotonic()
        segredos.esconder("ab1" * 100_000)
        self.assertLess(time.monotonic() - inicio, 5)
        self.assertEqual(segredos.esconder("MYSQL_PASSWORD=abcd1234")[0], "MYSQL_PASSWORD=[escondido]")

    def test_arquivo(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as pasta:
            caminho = Path(pasta) / "pagina.html"
            caminho.write_text(PAGINA, "utf-8")
            self.assertTrue(pagina.parece(scan_salvo.abrir(caminho)))

    def test_relatorio(self):
        inv = i.Investigacao("x")
        for texto in (PAGINA, CABECALHOS):
            texto, _ = segredos.esconder(texto)  # como o balão faz antes de explicar
            inv.acrescentar(texto, ver(texto)[0], [])
        achados = {a.titulo: a for a in i.achados(inv)}
        self.assertEqual(achados["Senha ou chave em comentário"].nivel, i.ALTA)
        self.assertEqual(achados["Senha ou chave em comentário"].codigos, ["CWE-615"])
        self.assertIn("linha 9", achados["Senha ou chave em comentário"].prova[0])
        self.assertNotIn("inha 9", achados["Senha ou chave em comentário"].descricao)
        self.assertEqual(achados["Proteções do navegador ausentes"].nivel, i.BAIXA)
        self.assertEqual({a.maquina for a in achados.values()}, {"192.168.56.101"})
        texto = arq.montar(inv, ".md").decode()
        self.assertNotIn("minhasenha99", texto)
        self.assertNotIn("segredo123", texto)
        self.assertNotIn("pessoa@", texto)


if __name__ == "__main__":
    unittest.main()
