"""Testes da versão 0.13: rustscan, masscan, httpx e amass, com saídas reais das ferramentas."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from base import ver

import manual  # isort: skip
import scan_salvo  # isort: skip

RUSTSCAN = """[~] The config file is expected to be at "/home/kali/.rustscan.toml"
Open 192.168.56.101:22
Open 192.168.56.101:80
[~] Starting Script(s)
[~] Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-25 13:47 +0000
Nmap scan report for 192.168.56.101
Host is up, received arp-response (0.000038s latency).
Scanned at 2026-12-25 13:47:44 UTC for 0s

PORT   STATE SERVICE REASON
22/tcp open  ssh     syn-ack ttl 64
80/tcp open  http    syn-ack ttl 64
Nmap done: 1 IP address (1 host up) scanned in 0.13 seconds"""
MASSCAN = {
    "tela": """Starting masscan 1.3.2 (http://bit.ly/14GZzcT) at 2026-12-25 13:49:34 GMT
Initiating SYN Stealth Scan
Scanning 1 hosts [3 ports/host]
Discovered open port 80/tcp on 192.168.56.101
Discovered open port 22/tcp on 192.168.56.101
rate:  0.00-kpps, 100.00% done, waiting 3-secs, found=2""",
    "-oL": """#masscan
open tcp 80 192.168.56.101 1798207348
open tcp 22 192.168.56.101 1798207349
# end""",
    "-oG": """# Masscan 1.3.2 scan initiated Fri Dec 25 14:02:28 2026
Timestamp: 1798207348\tHost: 192.168.56.101 ()\tPorts: 80/open/tcp//http//
Timestamp: 1798207349\tHost: 192.168.56.101 ()\tPorts: 22/open/tcp//ssh//
# Masscan done at Fri Dec 25 14:02:34 2026""",
    "-oJ": """[
{   "ip": "192.168.56.101",   "timestamp": "1", "ports": [ {"port": 80, "proto": "tcp", "status": "open"} ] }
,
{   "ip": "192.168.56.101",   "timestamp": "1", "ports": [ {"port": 22, "proto": "tcp", "status": "open"} ] }
]""",
    "-oX": """<?xml version="1.0"?>
<nmaprun scanner="masscan" start="1798207354" version="1.0-BETA"  xmloutputversion="1.03">
<host endtime="1"><address addr="192.168.56.101" addrtype="ipv4"/><ports><port protocol="tcp" portid="80">"""
    """<state state="open" reason="syn-ack" reason_ttl="64"/></port></ports></host>
<host endtime="1"><address addr="192.168.56.101" addrtype="ipv4"/><ports><port protocol="tcp" portid="22">"""
    """<state state="open" reason="syn-ack" reason_ttl="64"/></port></ports></host>
</nmaprun>""",
}
LETREIRO = """    __    __  __       _  __
   / /_  / /_/ /_____ | |/ /
             /_/

\t\tprojectdiscovery.io

[WRN] UI Dashboard is disabled, Use -dashboard option to enable
"""


class Comandos(unittest.TestCase):
    """Níveis, erros comuns e comandos corrigidos."""

    def test_niveis(self):
        for cmd, nivel in {
            "rustscan -a 192.168.56.101": "ativo",
            "sudo masscan 192.168.56.0/24 -p80,443 --rate 1000": "ativo",
            "httpx-toolkit -u http://192.168.56.101 -sc -title -td": "leve",
            "httpx-toolkit -u http://192.168.56.101 -path /admin": "ativo",
            "amass enum -d example.com": "leve",
            "amass enum -active -d example.com": "ativo",
            "amass subs -names -d example.com": "passivo",
        }.items():
            with self.subTest(cmd):
                r, t = ver(cmd)
                self.assertEqual(r["nivel"], nivel)
                self.assertNotIn("erro:", t)
                self.assertTrue(r["defesa"])

    def test_erros_comuns_viram_comando_certo(self):
        for errado, certo in {
            "rustscan 192.168.56.101": "rustscan -a 192.168.56.101",
            "rustscan -a 192.168.56.101 -p 1-1000": "rustscan -a 192.168.56.101 -r 1-1000",
            "rustscan -a 192.168.56.101 -sV": "rustscan -a 192.168.56.101 -- -sV",
            "rustscan -a 192.168.56.101 -- -sv": "rustscan -a 192.168.56.101 -- -sV",
            "sudo masscan 192.168.56.1-50 -p80 -sV": "sudo masscan 192.168.56.1-192.168.56.50 -p80",
            "httpx-toolkit example.com -sc": "httpx-toolkit -u example.com -sc",
            "httpx example.com": "httpx-toolkit -u example.com",
            "amass -d example.com": "amass enum -d example.com",
            "amass enum example.com": "amass enum -d example.com",
            "amass subs -d example.com": "amass subs -names -d example.com",
        }.items():
            with self.subTest(errado):
                r, t = ver(errado)
                self.assertIn("erro:", t)
                self.assertEqual(r["corrigido"]["comando"], certo)
                self.assertNotIn("erro:", ver(certo)[1])

    def test_erros_sem_conserto_automatico(self):
        for cmd, titulo in {
            "masscan 192.168.56.101": "Faltaram as portas",
            "sudo masscan example.com -p80": "O masscan não aceita nomes",
            "amass intel -d example.com": "intel não existe mais",
            "amass enum -d example.com -o saida.txt": "-o não existe no amass enum",
            "amass": "Faltou dizer o que fazer",
            "rustscan": "Faltou o alvo",
        }.items():
            with self.subTest(cmd):
                r, t = ver(cmd)
                self.assertIn(f"erro:{titulo}", t)
                self.assertIsNone(r["corrigido"])

    def test_masscan_ignora_opcao_que_nao_existe(self):
        self.assertIn(
            "aviso:--naoexiste pode não fazer nada", ver("sudo masscan 10.0.0.1 -p80 --naoexiste")[1]
        )

    def test_nome_do_httpx_no_kali(self):
        r, t = ver("httpx -u http://192.168.56.101 -sc")
        self.assertIn("info:No Kali, o nome é httpx-toolkit", t)
        self.assertIn("httpx-toolkit -u http://192.168.56.101 -sc", [b.get("comando") for b in r["blocos"]])
        self.assertNotIn("No Kali, o nome", ver("httpx-toolkit -u http://192.168.56.101")[1])
        # em uma linha com |, o comando sugerido não pode perder a primeira metade
        r, _ = ver("subfinder -d example.com -silent | httpx -title")
        aviso = next(b for b in r["blocos"] if b["titulo"].startswith("No Kali"))
        self.assertNotIn("comando", aviso)
        self.assertIn(
            "httpx tem outro nome no Kali", ver("httpx -u a.com\nbash: httpx: command not found")[1]
        )

    def test_opcoes_do_nmap_depois_dos_dois_tracos(self):
        r, t = ver("rustscan -a 192.168.56.101 -b 500 -- -A")
        self.assertIn("parte:-- // parte:-A", t)
        self.assertNotIn("Abre milhares de conexões", t)  # a pessoa já escolheu um -b
        self.assertEqual(r["trilha"]["atual"], 5)

    def test_tempo_do_masscan(self):
        r, _ = ver("sudo masscan 192.168.56.0/24 -p-")
        aviso = next(b for b in r["blocos"] if b["titulo"] == "Este comando pode demorar")
        self.assertIn("16.776.960 testes, a 100 por segundo: cerca de 2 dias", aviso["texto"])
        self.assertEqual(r["leve"]["comando"], "sudo masscan --rate 1000 -p1-1000 192.168.56.0/24")
        self.assertIsNone(ver(r["leve"]["comando"])[0]["leve"])
        self.assertIn("pode errar resultados", ver("sudo masscan 10.0.0.1 -p80 --rate 50000")[1])
        self.assertNotIn("pode demorar", ver("sudo masscan 192.168.56.1-192.168.56.50 -p80")[1])

    def test_proxy(self):
        self.assertIn(
            "O httpx pode não passar pelo proxy", ver("proxychains httpx-toolkit -u http://a.com")[1]
        )
        r, _ = ver("proxychains subfinder -d a.com\nwww.a.com\nvpn.a.com")
        self.assertFalse([p for p in r["proximos"] if "httpx" in p[1]])

    def test_amass_nunca_e_executado(self):
        """O amass baixa arquivos ao abrir, então nem a ajuda dele pode ser pedida."""
        with mock.patch("manual.subprocess.run") as rodar, mock.patch.dict(manual._textos, clear=True):
            self.assertEqual(manual.texto("amass"), "")
            rodar.assert_not_called()


class Portas(unittest.TestCase):
    """rustscan e masscan viram o formato do nmap."""

    def test_rustscan_com_nmap(self):
        for texto in (RUSTSCAN, "rustscan -a 192.168.56.101\n" + RUSTSCAN):
            r, _ = ver(texto)
            self.assertEqual((r["ferramenta"], r["resumo"]), ("rustscan", "2 portas abertas (22, 80)."))
            self.assertEqual(r["desconhecidas"], [])
            self.assertEqual(r["proximos"][0][1], "nmap -sV -p 22,80 192.168.56.101")

    def test_rustscan_so_portas(self):
        for texto in (
            "192.168.56.101 -> [22,80]",
            "Open 192.168.56.101:22\nOpen 192.168.56.101:80",
        ):
            r, _ = ver(texto)
            self.assertEqual(r["resumo"], "2 portas abertas (22, 80).")
            self.assertEqual(r["alvo"] or "192.168.56.101", "192.168.56.101")

    def test_masscan_em_todos_os_formatos(self):
        for formato, texto in MASSCAN.items():
            with self.subTest(formato):
                r, _ = ver(texto)
                self.assertEqual((r["ferramenta"], r["resumo"]), ("masscan", "2 portas abertas (22, 80)."))
                self.assertEqual(r["desconhecidas"], [])
                self.assertEqual(r["proximos"][0][1], "nmap -sV -p 22,80 192.168.56.101")

    def test_nao_pede_a_linha_que_ja_esta_la(self):
        for texto in (*MASSCAN.values(), RUSTSCAN, "Open 10.0.0.1:80\n[!] Error Exit code = 1"):
            self.assertNotIn("Seleção incompleta", ver(texto)[1])
        self.assertIn(
            "dica:O nmap do final não terminou", ver("Open 10.0.0.1:80\n[!] Error Exit code = 1")[1]
        )
        parado = MASSCAN["tela"].replace("waiting 3-secs", "waiting -9-secs")
        self.assertIn("A varredura já terminou", ver(parado)[1])

    def test_varias_maquinas_e_ipv6(self):
        r, _ = ver("Open 10.0.0.1:22\nOpen 10.0.0.2:22\nOpen [fe80::1]:80")
        self.assertIn("em 3 máquinas", r["resumo"])

    def test_nmap_detalhado_continua_sendo_nmap(self):
        texto = "Starting Nmap 7.99\nDiscovered open port 22/tcp on 10.0.0.1\nNmap scan report for 10.0.0.1\n"
        self.assertEqual(ver(texto + "22/tcp open ssh")[0]["ferramenta"], "nmap")

    def test_scan_salvo_do_masscan(self):
        with tempfile.TemporaryDirectory() as pasta:
            for formato in ("-oL", "-oG", "-oJ", "-oX"):
                arquivo = Path(pasta) / "scan"
                arquivo.write_text(MASSCAN[formato])
                self.assertEqual(ver(scan_salvo.abrir(arquivo))[0]["resumo"], "2 portas abertas (22, 80).")

    def test_mensagens(self):
        for texto, resumo in {
            "[!] Looks like I didn't find any open ports for 10.0.0.1. This is usually caused by a high batch"
            " size.": "Nenhuma porta aberta encontrada.",
            "error: unexpected argument '10.0.0.1' found\n\nUsage: rustscan [OPTIONS] [-- <COMMAND>...]": (
                "O comando tem uma opção que o rustscan não aceita."
            ),
            "Starting masscan 1.3.2\nrate:  0.00-kpps, 100.00% done, waiting -8-secs, found=0": (
                "Nenhuma porta aberta encontrada."
            ),
            "[-] FAIL: permission denied\n    [hint] need to sudo or run as root or something": (
                "Faltou permissão de administrador."
            ),
        }.items():
            with self.subTest(resumo):
                r, _ = ver(texto)
                self.assertEqual((r["resumo"], r["desconhecidas"]), (resumo, []))


class Sites(unittest.TestCase):
    """Resultado do httpx."""

    def test_campos_reconhecidos_pela_forma(self):
        r, t = ver(
            LETREIRO
            + "https://loja.example.com [301,200] [Loja, a melhor] [nginx/1.18.0] [Nginx:1.18.0,PHP:7.4.3]"
        )
        self.assertEqual((r["ferramenta"], r["desconhecidas"]), ("httpx", []))
        self.assertIn("mensagem:1 site respondeu", t)
        site = r["blocos"][0]["texto"]
        self.assertIn("301 → 200 Loja, a melhor", site)
        self.assertIn("servidor: nginx/1.18.0", site)
        self.assertIn("PHP 7.4.3: linguagem usada no site", str(r["blocos"]))
        self.assertEqual({v["nome"] for v in r["versoes"]}, {"nginx", "PHP"})
        self.assertIn("sslscan loja.example.com", [p[1] for p in r["proximos"]])

    def test_sem_resposta(self):
        self.assertIn("rode de novo com -probe", str(ver(LETREIRO)[0]["blocos"]))
        r, _ = ver("http://a.com [FAILED]\nhttp://b.com [SUCCESS] [200]")
        self.assertIn("Não respondeu", str(r["blocos"]))
        self.assertEqual(r["proximos"][0][1], "whatweb http://b.com")

    def test_json(self):
        linha = (
            '{"timestamp":"2026-12-25T13:47:58Z","port":"80","url":"http://10.0.0.5","title":"Loja","webserver":'
            '"Apache/2.4.41","host_ip":"10.0.0.5","tech":["PHP:7.4.3"],"status_code":200}'
        )
        r, _ = ver(linha)
        self.assertEqual(r["ferramenta"], "httpx")
        self.assertIn("200 Loja", r["blocos"][0]["texto"])

    def test_whatweb_continua_sendo_whatweb(self):
        self.assertEqual(
            ver("http://10.0.0.5 [200 OK] Apache[2.4.41], Title[Loja]")[0]["ferramenta"], "whatweb"
        )

    def test_o_outro_httpx(self):
        r, _ = ver("httpx -u http://10.0.0.5\nUsage: httpx [OPTIONS] URL\n\nError: No such option: -u")
        self.assertIn("Este é o outro httpx", str(r["blocos"]))


class Nomes(unittest.TestCase):
    """Resultado do amass 5."""

    def test_nomes(self):
        r, _ = ver(
            "amass subs -names -ip -d example.com\nwww.example.com 1.1.1.1,2606::1\nvpn.example.com 1.1.1.2"
        )
        self.assertEqual((r["ferramenta"], r["desconhecidas"]), ("amass", []))
        self.assertIn("www.example.com: 1.1.1.1, 2606::1", str(r["blocos"]))
        self.assertIn(
            "httpx-toolkit -u www.example.com,vpn.example.com -sc -title", [p[1] for p in r["proximos"]]
        )

    def test_fim_da_busca(self):
        r, _ = ver("amass enum -d example.com\n\nSession Scope\n\nFQDN:\n\nexample.com")
        self.assertEqual(r["resumo"], "A busca terminou, e os nomes ficaram guardados.")
        self.assertEqual([p[1] for p in r["proximos"]], ["amass subs -names -d example.com"])

    def test_resumo_das_redes(self):
        r, _ = ver(
            "OWASP Amass Project v5.1.3   https://github.com/owasp-amass/amass\n12 names discovered\n"
            "ASN: 13335 - CLOUDFLARENET\n\t104.16.0.0/12     \t3    Subdomain Name(s)"
        )
        self.assertIn("CLOUDFLARENET (AS13335)", str(r["blocos"]))

    def test_mensagens(self):
        for texto, titulo in {
            "No names were discovered": "Nenhum nome guardado",
            "Usage: amass [enum]\n\nsubcommand provided but not defined: intel": "intel não existe neste amass",
            "The Amass engine did not respond: timeout": "O motor do amass não respondeu",
            "Usage: amass subs [options]\n\nUse the -h or --help flag": "O amass só mostrou a ajuda",
        }.items():
            with self.subTest(titulo):
                self.assertIn(titulo, ver(texto)[1])


class Estranhos(unittest.TestCase):
    """Textos preparados para travar ou enganar."""

    def test_nada_perigoso_vira_comando(self):
        for texto in (
            "http://a.com;reboot [200]\nhttp://b.com`id` [200]",
            "https://$(id).com [200] [x]",
            '{"timestamp":"1","url":"http://a.com;id","status_code":200}',
            "Open 1.1.1.1;id:22",
            "amass enum -d a.com;id\nSession Scope",
        ):
            for _, comando, _ in ver(texto)[0]["proximos"]:
                self.assertRegex(comando, r"^[\w .:/,-]+$")

    def test_texto_enorme(self):
        for texto in ("http://a.com " + "[a" * 1900, "Open 1.1.1.1:99999\n" * 5000, '{"ip": "1' * 9000):
            ver(texto)

    def test_porta_impossivel(self):
        self.assertEqual(ver("Open 1.1.1.1:99999")[0]["proximos"], [])
