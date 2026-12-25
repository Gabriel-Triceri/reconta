"""Testes da versão 0.10: chaves de API, serviços não identificados e o que vem antes do comando."""

import unittest

from base import ver

ERRO_YAML = """Traceback (most recent call last):
  File "/usr/lib/python3/dist-packages/theHarvester/lib/core.py", line 307, in api_keys
yaml.scanner.ScannerError: mapping values are not allowed here
  in "<unicode string>", line 43, column 8:"""
FONTES = """[INF] Current list of available sources. [4]
[INF] Sources marked with an * require key(s) or token(s) to work.
[INF] You can modify /home/kali/.config/subfinder/provider-config.yaml to configure your keys/tokens.

anubis
crtsh
shodan *
hackertarget ~"""
COM_VERSAO = "Nmap scan report for 192.168.56.5\nPORT STATE SERVICE VERSION\n"


def texto(r, titulo):
    """Texto do primeiro bloco com o título, ou vazio."""
    return next((b["texto"] for b in r["blocos"] if b["titulo"] == titulo), "")


class Chaves(unittest.TestCase):
    """Avisos de chave de API do theHarvester e do subfinder."""

    def test_harvester_sem_chave(self):
        r, _ = ver(
            "Read api-keys.yaml from /etc/theHarvester/api-keys.yaml\n[*] Target: example.com\n"
            "[!] Missing API key for Security Trails. \n[!] Missing CSE id. "
        )
        self.assertIn("Security Trails, Google", texto(r, "Fontes puladas"))
        self.assertIn("Neste Kali, é /etc/theHarvester/api-keys.yaml.", texto(r, "Como cadastrar uma chave"))
        self.assertTrue(r["proximos"][0][1].startswith("theHarvester -d example.com -b crtsh"))

    def test_subfinder_sem_chave(self):
        linha = "[DBG] Cannot use the shodan source because there was no API key/secret defined for it."
        r, _ = ver(linha)
        self.assertEqual(r["ferramenta"], "subfinder")
        self.assertIn("shodan", texto(r, "Fontes puladas"))
        self.assertIn("  - SUA_CHAVE", texto(r, "Como cadastrar uma chave"))

    def test_arquivo_mal_escrito(self):
        r, _ = ver(ERRO_YAML)
        self.assertEqual(r["ferramenta"], "theHarvester")
        self.assertIn("linha 43", texto(r, "O arquivo de chaves está mal escrito"))
        self.assertEqual(r["proximos"], [])  # yaml.scanner não é um site
        r, _ = ver("[ERR] Could not read providers from /x/provider-config.yaml: yaml: line 5: bad")
        self.assertIn("linha 5", texto(r, "O arquivo de chaves está mal escrito"))

    def test_lista_de_fontes(self):
        r, _ = ver(FONTES)
        lista = texto(r, "4 fontes disponíveis")
        self.assertIn("Sem chave: 2. Só com chave (*): 1. Chave opcional (~): 1.", lista)
        self.assertEqual(r["desconhecidas"], [])


class Servicos(unittest.TestCase):
    """Portas em que o nmap não identificou o programa."""

    def test_nao_manda_repetir_o_sv(self):
        for servico in ("tcpwrapped", "http?", "unknown", "http"):
            with self.subTest(servico):
                r, _ = ver(f"{COM_VERSAO}9999/tcp open {servico}")
                porta = texto(r, "9999/tcp  open")
                self.assertNotIn("Descubra o programa e a versão com -sV", porta)
                self.assertEqual("palpite" in porta, servico == "http?")
                self.assertEqual(r["trilha"]["atual"], 5)

    def test_sem_sv_continua_sugerindo(self):
        r, _ = ver("Nmap scan report for 192.168.56.5\nPORT STATE SERVICE\n9999/tcp open unknown")
        self.assertIn("com -sV", texto(r, "9999/tcp  open"))
        self.assertEqual(r["proximos"][0][1], "nmap -sV -p 9999 192.168.56.5")

    def test_insiste_so_no_que_vale_a_pena(self):
        r, _ = ver(f"{COM_VERSAO}25/tcp open tcpwrapped\n81/tcp open abc?\n82/tcp open unknown")
        self.assertEqual([p[1] for p in r["proximos"]], ["nmap -sV --version-all -p 81,82 192.168.56.5"])

    def test_muitas_tcpwrapped(self):
        portas = [f"{p}/tcp open tcpwrapped" for p in range(20, 24)]
        titulo = "Quase tudo aparece como tcpwrapped"
        self.assertTrue(texto(ver(COM_VERSAO + "\n".join(portas))[0], titulo))
        self.assertFalse(texto(ver(COM_VERSAO + "\n".join(portas[:3]))[0], titulo))

    def test_duvida_sobre_servico(self):
        for pergunta in ("o que é tcpwrapped", "O que é tcpwrapped?", "o que significa tcpwrapped"):
            self.assertIn("firewall", texto(ver(pergunta)[0], "tcpwrapped"))
        self.assertIn("DNS, que", texto(ver("o que é domain")[0], "domain"))


class Prefixos(unittest.TestCase):
    """O que vem antes da ferramenta: sudo, time, timeout e proxychains."""

    def test_explica_cada_prefixo(self):
        r, t = ver("time sudo -u root proxychains4 -q nmap -sT -Pn 192.168.56.5")
        for parte in ("time", "sudo -u root", "proxychains4 -q", "nmap"):
            self.assertIn(f"parte:{parte}", t)
        self.assertNotIn("pode não passar pelo proxy", t)
        self.assertEqual(r["alvo"], "192.168.56.5")
        self.assertIn("5 minutos", texto(ver("timeout -k 5 5m dig a.com")[0], "timeout -k 5 5m"))
        self.assertIn("de 1 hora.", texto(ver("timeout 1h dig a.com")[0], "timeout 1h"))

    def test_variavel_antes_do_comando(self):
        r, t = ver("LANG=C TOKEN=[escondido] sudo nmap -sV 192.168.56.5")
        self.assertEqual((r["ferramenta"], r["alvo"]), ("nmap", "192.168.56.5"))
        self.assertIn("parte:sudo", t)
        self.assertEqual(ver("a=b")[0]["ferramenta"], None)

    def test_corrige_sem_perder_o_prefixo(self):
        r, _ = ver("timeout 60 nmap -sv 192.168.56.5")
        self.assertEqual(r["corrigido"]["comando"], "timeout 60 nmap -sV 192.168.56.5")

    def test_avisa_o_que_nao_passa_pelo_proxy(self):
        for comando in ("nmap -sS 1.1.1.1", "nmap -sT 1.1.1.1", "dig a.com", "subfinder -d a.com"):
            self.assertIn("pode não passar pelo proxy", ver(f"proxychains {comando}")[1], comando)
        self.assertNotIn("proxy", ver("proxychains nmap --help")[1].replace("proxychains", ""))

    def test_sugestoes_continuam_no_proxy(self):
        r, _ = ver(
            "$ proxychains nmap -sT -Pn 192.168.56.5\n"
            + COM_VERSAO.replace(" VERSION", "")
            + "80/tcp open http"
        )
        self.assertEqual(r["proximos"][0][1], "proxychains -q nmap -sT -Pn -n -sV -p 80 192.168.56.5")
        for _, comando, _ in r["proximos"]:
            self.assertTrue(comando.startswith("proxychains -q "), comando)

    def test_ignora_linhas_do_time_e_do_proxychains(self):
        ruido = [
            "real\t0m3.210s",
            "user\t0m0.100s",
            "nmap 192.168.56.5  0.05s user 0.02s system 2% cpu 3.105 total",
            "[proxychains] Strict chain  ...  127.0.0.1:9050  ...  192.168.56.5:22  ...  OK",
        ]
        r, t = ver("$ nmap 192.168.56.5\n22/tcp open ssh\n" + "\n".join(ruido))
        self.assertEqual(r["desconhecidas"], [])
        self.assertEqual(t.count("secao:"), 1)


if __name__ == "__main__":
    unittest.main()
