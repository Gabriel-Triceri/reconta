"""Missões do laboratório: sorteio, conferência dos resultados, dicas e resumo."""

import random
import re
import subprocess
import time
import unittest

import base
import laboratorio

# A máquina dos textos abaixo, que foram copiados de um laboratório ligado de verdade.
MAQUINA = {
    "endereco": "192.0.2.5",
    "servicos": [
        {"nome": "ssh", "tipo": "ssh", "porta": 22, "versao": "OpenSSH_9.2p1 Debian-2+deb12u3"},
        {
            "nome": "site",
            "tipo": "http",
            "porta": 80,
            "servidor": "Apache/2.4.62 (Debian)",
            "php": "8.2.24",
            "titulo": "Escola",
        },
        {
            "nome": "escondida",
            "tipo": "http",
            "porta": 36812,
            "servidor": "nginx/1.18.0",
            "php": "",
            "titulo": "Painel antigo",
        },
    ],
}
TOPO = "Nmap scan report for 192.0.2.5\nHost is up (0.0000010s latency).\n"
FIM = "\nNmap done: 1 IP address (1 host up) scanned in 0.30 seconds"
DUAS = "PORT   STATE SERVICE\n22/tcp open  ssh\n80/tcp open  http"
SIMPLES = f"$ nmap 192.0.2.5\n{TOPO}Not shown: 998 closed tcp ports (reset)\n{DUAS}{FIM}"
VERSOES = """PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 9.2p1 Debian 2+deb12u3 (protocol 2.0)
80/tcp open  http    Apache httpd 2.4.62 ((Debian))"""
SV = f"$ nmap -sV -p 22,80 192.0.2.5\n{TOPO}{VERSOES}{FIM}"
TUDO = f"""$ nmap -sV -p- 192.0.2.5
{TOPO}Not shown: 65532 closed tcp ports (reset)
{VERSOES}
36812/tcp open  http    nginx 1.18.0{FIM}"""
CABECALHOS = """HTTP/1.1 200 OK
Date: Sun, 27 Dec 2026 10:00:00 GMT
Server: Apache/2.4.62 (Debian)
X-Powered-By: PHP/8.2.24
Content-Type: text/html; charset=UTF-8
Connection: close"""
PAGINA = "<!DOCTYPE html>\n<html><head><title>Escola</title></head><body><h1>Escola</h1></body></html>"
CURL_V = (
    f"{PAGINA}\n*   Trying 192.0.2.5:80...\n* Connected to 192.0.2.5 (192.0.2.5) port 80\n> GET / HTTP/1.1\n"
    + "\n".join(f"< {linha}" for linha in CABECALHOS.split("\n"))
)
HTTP_HEADERS = f"""$ nmap --script http-headers -p 80 192.0.2.5
{TOPO}PORT   STATE SERVICE
80/tcp open  http
| http-headers:
|   Server: Apache/2.4.62 (Debian)
|   X-Powered-By: PHP/8.2.24
|_  (Request type: HEAD){FIM}"""
WHATWEB = (
    "$ whatweb http://192.0.2.5\nhttp://192.0.2.5 [200 OK] Apache[2.4.62], IP[192.0.2.5], PHP[8.2.24],"
    " Title[Escola], X-Powered-By[PHP/8.2.24]"
)


def jogo(missao=1):
    """Uma partida parada na missão pedida."""
    j = laboratorio.Jogo(MAQUINA)
    for _ in range(missao - 1):
        j.aceitar()
    return j


def conferir(j, texto):
    """Explica o texto como o balão faz e confere."""
    return j.conferir(texto, base.explicar(texto))


def numeros(c):
    """Os números das missões cumpridas."""
    return [x["numero"] for x in c.cumpridas]


class Sorteio(unittest.TestCase):
    """A máquina sorteada."""

    @unittest.skipUnless(base.nmap_roda(), "precisa do nmap")
    def test_portas_dentro_e_fora_das_comuns_do_nmap(self):
        comando = ["nmap", "-oG", "-", "-v", "--top-ports", "1000"]  # sem alvo: só mostra a lista
        saida = subprocess.run(comando, capture_output=True, text=True, timeout=60, check=True).stdout
        comuns = set()
        for faixa in re.search(r"TCP\(1000;([\d,-]+)\)", saida)[1].split(","):
            inicio, _, fim = faixa.partition("-")
            comuns |= set(range(int(inicio), int(fim or inicio) + 1))
        for n, fase in enumerate(laboratorio.FASES):
            for servico in fase["servicos"]:
                if "faixa" in servico:
                    primeira, ultima = servico["faixa"]
                    faixa = set(range(primeira, ultima + 1))
                    self.assertLess(len(comuns & faixa), len(faixa) / 100, (n, servico))
                elif n < 2 and "portas" in servico:  # o scan simples precisa bastar
                    self.assertTrue(set(servico["portas"]) <= comuns, (n, servico))

    def test_portas_e_versoes(self):
        rng, vistas = random.Random(1), set()
        for _ in range(300):
            m = laboratorio.sortear(rng)
            ssh, site, outro = m["servicos"]
            self.assertEqual(m["endereco"], "192.0.2.5")
            self.assertIn(ssh["porta"], (22, 2222))
            self.assertIn(site["porta"], (80, 8080, 8000, 81))
            self.assertTrue(36000 <= outro["porta"] <= 37999)
            self.assertEqual(outro["php"], "")
            self.assertNotEqual(site["servidor"].split("/")[0], outro["servidor"].split("/")[0])
            vistas.add((ssh["porta"], site["porta"], ssh["versao"], site["servidor"], site["php"]))
        self.assertGreater(len(vistas), 40)

    def test_versoes_sorteadas_sao_aceitas(self):
        for semente in range(40):
            m = laboratorio.sortear(random.Random(semente))
            ssh, site, _ = m["servicos"]
            j = laboratorio.Jogo(m)
            programa, numero = site["servidor"].split()[0].split("/")
            programa = {"Apache": "Apache httpd"}.get(programa, programa)
            texto = (
                f"$ nmap -sV 192.0.2.5\n{TOPO}PORT STATE SERVICE VERSION\n"
                f"{ssh['porta']}/tcp open ssh {ssh['versao'].replace('_', ' ')} (protocol 2.0)\n"
                f"{site['porta']}/tcp open http {programa} {numero}{FIM}"
            )
            self.assertEqual(numeros(conferir(j, texto)), [1, 2], texto)
            self.assertEqual(numeros(conferir(j, f"X-Powered-By: PHP/{site['php']}")), [])
            j.aceitar()
            self.assertEqual(numeros(conferir(j, f"X-Powered-By: PHP/{site['php']}")), [4])


class Caminhos(unittest.TestCase):
    """Os vários jeitos de cumprir as missões."""

    def test_missoes_em_ordem(self):
        j = jogo()
        c = conferir(j, SIMPLES)
        self.assertEqual(numeros(c), [1])
        self.assertEqual(c.aviso, "")
        self.assertIn("a 22 e a 80", c.cumpridas[0]["frase"])
        self.assertTrue(c.cumpridas[0]["importa"])
        self.assertEqual(numeros(conferir(j, SV)), [2])
        self.assertEqual(numeros(conferir(j, TUDO)), [3])
        self.assertEqual(numeros(conferir(j, f"$ curl -I http://192.0.2.5\n{CABECALHOS}")), [4])
        self.assertTrue(j.terminou)
        self.assertEqual(conferir(j, SIMPLES).cumpridas, [])

    def test_um_resultado_cumpre_tres(self):
        j = jogo()
        self.assertEqual(numeros(conferir(j, TUDO)), [1, 2, 3])
        self.assertEqual({x["seu"] for x in j.resumo()[:3]}, {"nmap -sV -p- 192.0.2.5"})

    def test_sem_o_comando(self):
        j = jogo()
        self.assertEqual(numeros(conferir(j, TUDO.split("\n", 1)[1])), [1, 2, 3])
        self.assertEqual(j.resumo()[0]["seu"], "")

    def test_outros_scanners(self):
        for texto in (
            "$ rustscan -a 192.0.2.5\nOpen 192.0.2.5:22\nOpen 192.0.2.5:80",
            "192.0.2.5 -> [22,80]",
            "$ sudo masscan -p1-1000 192.0.2.5\nDiscovered open port 22/tcp on 192.0.2.5\n"
            "Discovered open port 80/tcp on 192.0.2.5",
        ):
            self.assertEqual(numeros(conferir(jogo(), texto)), [1], texto)
        texto = "Open 192.0.2.5:36812"
        self.assertEqual(numeros(conferir(jogo(3), texto)), [3])

    def test_cabecalhos(self):
        for texto in (
            f"$ curl -I http://192.0.2.5\n{CABECALHOS}",
            f"$ curl -i http://192.0.2.5\n{CABECALHOS}\n\n{PAGINA}",
            f"$ curl -v http://192.0.2.5\n{CURL_V}",
            CURL_V,
            CABECALHOS,
            "X-Powered-By: PHP/8.2.24",
            HTTP_HEADERS,
            WHATWEB,
            "WhatWeb report for http://192.0.2.5\nStatus    : 200 OK\nSummary   : PHP[8.2.24]",
        ):
            self.assertEqual(numeros(conferir(jogo(4), texto)), [4], texto)

    def test_versoes_em_dois_resultados(self):
        j = jogo(2)
        c = conferir(j, f"$ curl -I http://192.0.2.5\n{CABECALHOS}")
        self.assertEqual(c.aviso, "Você viu a versão da porta 80. Falta a da porta 22.")
        c = conferir(j, f"$ nmap -sV -p 22 192.0.2.5\n{TOPO}{VERSOES.rsplit(chr(10), 1)[0]}{FIM}")
        self.assertEqual(numeros(c), [2])
        self.assertEqual(j.resumo()[1]["seu"], "nmap -sV -p 22 192.0.2.5; curl -I http://192.0.2.5")


class Avisos(unittest.TestCase):
    """O que a pessoa lê quando ainda não cumpriu."""

    def aviso(self, missao, texto):
        c = conferir(jogo(missao), texto)
        self.assertEqual(c.cumpridas, [], texto)
        self.assertNotIn("errado", c.aviso.lower())
        self.assertFalse(c.outro_alvo, texto)
        return c.aviso

    def test_uma_das_duas_portas(self):
        texto = f"$ nmap -p 22 192.0.2.5\n{TOPO}PORT STATE SERVICE\n22/tcp open ssh{FIM}"
        self.assertEqual(self.aviso(1, texto), "Você achou a 22. Falta 1 porta.")
        j = jogo()
        conferir(j, texto)
        self.assertEqual(numeros(conferir(j, "Open 192.0.2.5:80")), [1])

    def test_scan_sem_versao(self):
        self.assertIn("não o programa e a versão", self.aviso(2, SIMPLES))

    def test_porta_escondida(self):
        casos = {
            "nmap 192.0.2.5": (998, "Você testou 1000 portas e viu 2 abertas. A que falta está fora disso."),
            "nmap -p 1-10000 192.0.2.5": (9998, "Você testou até a porta 10000 e viu 2 abertas."),
            "nmap -p1-100 192.0.2.5": (98, "Você testou até a porta 100 e viu 2 abertas."),
            "nmap -p 22,80 192.0.2.5": (0, "Você testou 2 portas e viu 2 abertas."),
            "nmap -p- 192.0.2.5": (65532, "Selecione o resultado inteiro."),
        }
        for comando, (fechadas, esperado) in casos.items():
            resumo = f"Not shown: {fechadas} closed tcp ports (reset)\n" if fechadas else ""
            aviso = self.aviso(3, f"$ {comando}\n{TOPO}{resumo}{DUAS}{FIM}")
            self.assertIn(esperado, aviso, comando)
            self.assertNotIn("36812", aviso)

    def test_sem_a_linha_da_maquina(self):
        for missao, texto in ((1, DUAS), (2, VERSOES), (3, "36812/tcp open  unknown")):
            self.assertIn("Selecione desde a linha do comando", self.aviso(missao, texto))

    def test_so_o_comando_ou_nada(self):
        self.assertIn("Vi só o comando", self.aviso(1, "$ nmap 192.0.2.5"))
        for texto in ("", "   \n  ", "bom dia"):
            self.assertIn("Não achei um resultado", self.aviso(1, texto))

    def test_maquina_nao_respondeu(self):
        texto = "$ nmap 192.0.2.5\nNote: Host seems down. If it is really up, try -Pn"
        self.assertIn("terminal do laboratório", self.aviso(1, texto))

    def test_cabecalhos_sem_o_php(self):
        self.assertIn("porta 80", self.aviso(4, SIMPLES))
        self.assertIn("não falam do PHP", self.aviso(4, "HTTP/1.1 200 OK\nServer: nginx/1.18.0"))
        self.assertIn("não é a deste site", self.aviso(4, "X-Powered-By: PHP/5.4.1"))
        self.assertIn("cabeçalhos", self.aviso(4, f"$ curl http://192.0.2.5\n{PAGINA}"))

    def test_outro_alvo(self):
        for texto in (
            SIMPLES.replace("192.0.2.5", "192.168.0.1"),
            "$ curl -I http://example.com\n" + CABECALHOS,
            CURL_V.replace("192.0.2.5", "10.0.0.7"),
            "Open 127.0.0.1:22\nOpen 127.0.0.1:80",
            WHATWEB.replace("192.0.2.5", "10.0.0.7"),
            "$ nmap 8.8.8.8",
        ):
            for missao in (1, 4):
                j = jogo(missao)
                c = conferir(j, texto)
                self.assertTrue(c.outro_alvo, texto)
                self.assertEqual(c.cumpridas, [])
                self.assertEqual(
                    c.aviso, "Este resultado é de outro endereço. O alvo do laboratório é 192.0.2.5."
                )
                self.assertEqual(j.atual, missao - 1)

    def test_texto_hostil(self):
        textos = (
            "<span foreground='red'>x</span> {alvo} %s \x1b[31m\x00",
            "a" * 3_000_000,
            "22/tcp open ssh\n" * 30_000,
            " " * 200_000 + "Server: x",
            "$ nmap -p " + "9" * 5000 + " 192.0.2.5\n" + TOPO + DUAS,
            "$ nmap -p ,,,-,- 192.0.2.5\n" + TOPO + DUAS,
            "Not shown: " + "9" * 3000 + " closed\n" + TOPO + DUAS,
            "* Connected to " * 20_000,
        )
        for texto in textos:
            for missao in (1, 2, 3, 4):
                r, j = base.explicar(texto), jogo(missao)
                comeco = time.monotonic()
                c = j.conferir(texto, r)
                self.assertLess(time.monotonic() - comeco, 2, texto[:40])
                self.assertIsInstance(c.aviso, str)


class Revisao(unittest.TestCase):
    """O que a revisão com comandos de verdade achou."""

    def test_curl_que_despeja_os_cabecalhos(self):
        c = conferir(jogo(4), f"$ curl -D - http://192.0.2.5 -o /dev/null\n{CABECALHOS}")
        self.assertEqual((c.outro_alvo, len(c.cumpridas)), (False, 1))

    def test_masscan_que_falhou_nao_testou_nada(self):
        texto = "$ masscan 192.0.2.5 -p1-10000\nFAIL: could not determine default interface"
        self.assertEqual(conferir(jogo(3), texto).aviso, laboratorio.SEM_MASSCAN)

    def test_porta_que_recusou(self):
        falha = "curl: (7) Failed to connect to 192.0.2.5 port 443 after 0 ms: Could not connect to server"
        c = conferir(jogo(4), f"$ curl -I https://192.0.2.5\n{falha}")
        self.assertEqual(c.aviso, laboratorio.PORTA_RECUSOU)

    def test_a_porta_80_e_a_padrao(self):
        self.assertTrue(laboratorio._igual("curl -I http://192.0.2.5:80/", "curl -I http://192.0.2.5"))
        self.assertFalse(laboratorio._igual("curl -I http://192.0.2.5:8080", "curl -I http://192.0.2.5"))


class FasesNovas(unittest.TestCase):
    """As fases mais difíceis, com o que a máquina de cada uma responde."""

    def pagina(self, j, caminho, *partes):
        """O texto que o curl mostra ao pedir a página."""
        site = next(s for s in j.maquina["servicos"] if s["nome"] == "site")
        url = f"http://{j.endereco}:{site['porta']}{caminho}"
        return f"aluno@laboratorio:~$ curl {url}\n" + (site["paginas"][caminho] if not partes else partes[0])

    def scan(self, j, comando, *linhas):
        topo = f"Nmap scan report for {j.endereco}\nHost is up.\nPORT STATE SERVICE VERSION\n"
        return f"$ {comando} {j.endereco}\n{topo}" + "\n".join(linhas)

    def test_site_esquecido(self):
        for semente in range(30):
            m = laboratorio.sortear(random.Random(semente), 1)
            j, s = laboratorio.Jogo(m), m["segredos"]
            nada = conferir(j, self.scan(j, "nmap", f"{j._portas['site']}/tcp open unknown"))
            self.assertIn("Agora peça a página", nada.aviso)
            for n, caminho in enumerate(("/", "/robots.txt", s["pasta"], s["pasta"] + s["arquivo"]), 1):
                self.assertEqual(numeros(conferir(j, self.pagina(j, caminho))), [n], (semente, caminho))
                self.assertTrue(j.resumo()[n - 1]["seu"].endswith(caminho), caminho)
            painel = m["servicos"][2]
            texto = f"$ curl -I http://{j.endereco}:{painel['porta']}/\nHTTP/1.1 200 OK\n"
            self.assertEqual(numeros(conferir(j, texto + f"Server: {painel['servidor']}")), [5])
            self.assertTrue(j.terminou)

    def test_pagina_de_outro_endereco_nao_vale(self):
        j = laboratorio.Jogo(laboratorio.sortear(random.Random(1), 1))
        c = conferir(j, self.pagina(j, "/").replace(j.endereco, "10.0.0.7"))
        self.assertEqual((c.outro_alvo, c.cumpridas), (True, []))

    def test_portas_que_enganam(self):
        m = laboratorio.sortear(random.Random(3), 2)
        j = laboratorio.Jogo(m)
        portas = {s["nome"]: s["porta"] for s in m["servicos"]}
        tcp = [f"{portas[n]}/tcp open unknown" for n in ("ssh", "site", "correio", "escondida")]
        c = conferir(j, self.scan(j, "nmap", *tcp[:2]))
        self.assertIn("Você já achou 2 de 4. Faltam 2 portas.", c.aviso)
        self.assertEqual(numeros(conferir(j, self.scan(j, "nmap -p-", *tcp))), [1])
        self.assertIn("Peça a versão", conferir(j, self.scan(j, "nmap -p-", *tcp)).aviso)
        ssh = m["servicos"][0]["versao"].replace("_", " ")
        c = conferir(j, self.scan(j, "nmap -sV", f"{portas['ssh']}/tcp open ssh {ssh} (protocol 2.0)"))
        self.assertEqual(numeros(c), [2])
        titulo = m["servicos"][1]["titulo"]
        self.assertEqual(numeros(conferir(j, self.pagina(j, "/", f"<title>{titulo}</title>"))), [3])
        fechada = self.scan(j, "sudo nmap -sU", "53/udp open|filtered domain", "69/udp closed tftp")
        self.assertIn("scan de UDP", conferir(j, fechada).aviso)
        sem_sudo = (
            f"$ nmap -sU {j.endereco}\nYou requested a scan type which requires root privileges.\nQUITTING!"
        )
        self.assertEqual(conferir(j, sem_sudo).aviso, laboratorio.SEM_REDE_UDP)
        self.assertEqual(numeros(conferir(j, self.scan(j, "sudo nmap -sU", "53/udp open domain"))), [4])
        self.assertIn(
            "falta a versão", conferir(j, self.scan(j, "sudo nmap -sU", "53/udp open domain")).aviso
        )
        bind = m["servicos"][4]["versao"]
        texto = self.scan(j, "sudo nmap -sU -sV", f"53/udp open domain ISC BIND {bind}")
        self.assertEqual(numeros(conferir(j, texto)), [5])

    def test_caso_completo(self):
        m = laboratorio.sortear(random.Random(5), 3)
        j, s = laboratorio.Jogo(m), m["segredos"]
        self.assertTrue(j.missao()["dica_depois"])
        j.aceitar()
        ssh, _, site, painel = m["servicos"][:4]
        linha = f"{ssh['porta']}/tcp open ssh {ssh['versao'].replace('_', ' ')}"
        dois = sorted((site["porta"], painel["porta"]))
        aviso = conferir(j, self.scan(j, "nmap -sV", linha)).aviso
        self.assertEqual(aviso, f"Faltam as versões das portas {dois[0]} e {dois[1]}.")
        j.aceitar()
        self.assertEqual(numeros(conferir(j, f"X-Powered-By: PHP/{site['php']}")), [3])
        self.assertIn("abra essa pasta", conferir(j, self.pagina(j, "/robots.txt")).aviso)
        self.assertEqual(numeros(conferir(j, self.pagina(j, s["pasta"]))), [4])
        self.assertEqual(numeros(conferir(j, self.scan(j, "sudo nmap -sU", "53/udp open domain"))), [5])
        self.assertEqual(numeros(conferir(j, self.pagina(j, "/.well-known/security.txt"))), [6])
        self.assertTrue(j.terminou)

    def test_site_da_escola(self):
        for n in range(len(laboratorio.FASES)):
            for semente in range(12):
                m = laboratorio.sortear(random.Random(semente), n)
                site = next(s for s in m["servicos"] if s["nome"] == "site")
                paginas = site["paginas"]
                self.assertIn(f"<title>{site['titulo']}</title>", paginas["/"])
                for caminho, conteudo in paginas.items():
                    self.assertNotRegex(conteudo, r"\[(titulo|pasta|arquivo)\]", caminho)
                    self.assertNotIn("http", conteudo.replace("http://www.w3.org/2000/svg", ""), caminho)
                    for alvo in re.findall(r'(?:href|src)="(/[^"]*)"', conteudo):
                        self.assertIn(alvo, paginas, caminho)
                comuns = " ".join(v for c, v in paginas.items() if c.endswith((".html", ".css", ".svg")))
                for resposta in [site["titulo"], *m["segredos"].values()]:
                    self.assertNotIn(resposta.lower(), comuns.lower(), "a resposta apareceu sem procurar")
                self.assertLess(len(paginas["/"].splitlines()), 50)

    def test_textos_de_todas_as_fases(self):
        for n, fase in enumerate(laboratorio.FASES):
            m = laboratorio.sortear(random.Random(n), n)
            j = laboratorio.Jogo(m)
            self.assertEqual(j.total, len(fase["missoes"]))
            self.assertIn(f"{j.total} missões", fase["resumo"])
            descobertas = set()
            for bruta in fase["missoes"]:
                missao = j.missao()
                self.assertIn(missao["comando"], missao["dicas"][2])
                self.assertNotRegex(" ".join([missao["texto"], *missao["dicas"]]), r"[{}]")
                antes = " ".join([missao["titulo"], missao["texto"], *missao["dicas"][:2]])
                for nome in ("titulo", "pasta", "arquivo", "contato", "bind"):
                    palavra = j._palavras.get(nome)
                    if nome in bruta["pede"] and palavra:
                        self.assertNotIn(palavra, antes + missao["comando"], (n, nome))
                descobertas |= set(bruta["pede"])
                j.aceitar()
            self.assertTrue(descobertas)
            for linha in j.resumo():
                self.assertNotRegex(linha["outro"], r"[{}]")


class DicasEResumo(unittest.TestCase):
    """Textos da missão, o botão de aceitar e a tela final."""

    def test_missoes_com_endereco_e_portas(self):
        sorteadas = (laboratorio.sortear(random.Random(n)) for n in range(50))
        maquina = next(m for m in sorteadas if m["servicos"][1]["porta"] != 80)  # a 80 não aparece na URL
        ssh, site, escondida = (s["porta"] for s in maquina["servicos"])
        j = laboratorio.Jogo(maquina)
        for n in range(4):
            m = j.missao()
            self.assertEqual(len(m["dicas"]), 3)
            self.assertIn(m["comando"], m["dicas"][2])
            tudo = " ".join([m["titulo"], m["texto"], m["importa"], m["comando"], *m["dicas"]])
            self.assertNotRegex(tudo, r"[{}]")
            self.assertNotIn(str(escondida), tudo)
            self.assertIn("192.0.2.5", m["comando"])
            if n in (1, 3):
                self.assertTrue(re.search(rf"\b{site}\b", m["comando"]))
            j.aceitar()
        self.assertEqual(j.missao()["titulo"], "O que o site conta?")

    def test_aceitar(self):
        j = jogo()
        texto = "$ nmap -p 22 192.0.2.5\n22/tcp open ssh"
        j.aceitar(texto, base.explicar(texto))
        j.aceitar()
        self.assertEqual(j.atual, 2)
        um, dois = j.resumo()[:2]
        self.assertEqual((um["seu"], um["marcada"]), ("nmap -p 22 192.0.2.5", True))
        self.assertEqual((dois["seu"], dois["marcada"]), ("", True))
        for _ in range(9):
            j.aceitar()
        self.assertEqual(j.atual, 4)

    def test_resumo_mostra_outro_jeito(self):
        j = jogo()
        conferir(j, SIMPLES)
        conferir(j, f"$ sudo nmap -p80,22 -sV 192.0.2.5\n{TOPO}{VERSOES}{FIM}")
        linhas = j.resumo()
        self.assertEqual(len(linhas), 4)
        self.assertEqual(linhas[0]["outro"], "nmap -sT --open 192.0.2.5")
        self.assertEqual(linhas[1]["outro"], "nmap -A -p 22,80 192.0.2.5")
        self.assertEqual((linhas[2]["seu"], linhas[2]["marcada"]), ("", False))
        self.assertEqual(linhas[2]["outro"], "nmap -p- 192.0.2.5")
        self.assertEqual(len(j.aprendeu), 4)


if __name__ == "__main__":
    unittest.main()
