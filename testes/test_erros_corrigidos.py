"""Erros confirmados e corrigidos. Cada teste falhava antes da correção."""

import unittest
from unittest import mock

import manual
import motor
from base import ver


class ComandosQueONmapRecusa(unittest.TestCase):
    """Comandos que o nmap de verdade recusa e que apareciam como certos."""

    def test_recusados(self):
        for cmd, erro in {
            "nmap -p 99999 192.168.56.101": "Porta inválida",
            "nmap -p 100-50 192.168.56.101": "Porta inválida",
            "nmap -p 80 -p 443 192.168.56.101": "Só pode haver um -p",
            "nmap -F -p 80 192.168.56.101": "-F não combina com -p",
            "nmap -p- -F 192.168.56.101": "-F não combina com -p-",
            "nmap -sS -sT 192.168.56.101": "Escolha um só tipo de varredura TCP",
            "nmap -T 9 192.168.56.101": "Valor errado em -T",
            "nmap -T9 192.168.56.101": "Valor errado em -T",
            "nmap --version-intensity 12 -sV 192.168.56.101": "Valor errado em --version-intensity",
            "nmap --top-ports abc 192.168.56.101": "Valor errado em --top-ports",
            "nmap 192.168.56.300-400": "Esta faixa está escrita errada",
            "nmap 192.168.56.5-2": "Esta faixa está escrita errada",
            "nmap fe80::1": "Faltou -6",
            "nmap -6 192.168.56.101": "-6 não combina com este alvo",
            "nmap -6 192.168.56.1-9": "-6 não combina com este alvo",
            "nmap -sn -sT 192.168.56.101": "-sn não combina com -sT",
            "nmap -sO -sU 192.168.56.101": "-sO deve ser usada sozinha",
        }.items():
            with self.subTest(cmd):
                self.assertIn(f"erro:{erro}", ver(cmd)[1])

    def test_aceitos(self):
        for cmd in (
            "nmap -T aggressive 192.168.56.101",
            "nmap -T4 -T2 192.168.56.101",
            "nmap -sU -sT 192.168.56.101",
            "nmap -sSU -p U:53,T:80 192.168.56.101",
            "nmap -p 0,http,1-100,60000- 192.168.56.101",
            "nmap --top-ports 5 -p 80 192.168.56.101",
            "nmap -6 fe80::1%eth0",
            "nmap 192.168.056.001",
            "nmap 192.168.56.1,5-9,*",
            "nmap -sP 192.168.56.101",
            "nmap -P0 192.168.56.101",
            "nmap -PN 192.168.56.101",
        ):
            with self.subTest(cmd):
                t = ver(cmd)[1]
                self.assertNotIn("erro:", t)
                self.assertIn("ok:", t)

    def test_valor_de_opcao_so_do_manual(self):
        ajuda = (
            "  -g/--source-port <portnum>: Use given port number\n  --ttl <val>: Set IP time-to-live field\n"
        )
        with (
            mock.patch.dict(manual._textos, {"nmap": ajuda}),
            mock.patch.dict(manual._opcoes, clear=True),
        ):
            for cmd in ("nmap -g 53 192.168.56.101", "nmap --ttl 9 192.168.56.101"):
                self.assertNotIn("erro:", ver(cmd)[1])

    def test_nomes_antigos_e_ritmo_por_nome(self):
        self.assertNotIn("Este comando pode", ver("nmap -sP 192.168.56.0/24")[1])
        self.assertIn("Este comando pode demorar", ver("nmap -T paranoid 192.168.56.101")[1])


class ExplicacoesErradas(unittest.TestCase):
    """Avisos e textos que não correspondiam ao comando."""

    def test_nmap(self):
        t = ver("nmap --script 'default and not intrusive' 192.168.56.101")[1]
        self.assertNotIn("passa do reconhecimento", t)
        self.assertIn("passa do reconhecimento", ver("nmap --script 'not safe and vuln' 192.168.56.1")[1])
        self.assertIn("Alvo de treino", ver("nmap SCANME.nmap.org")[1])
        self.assertIn("uma única máquina", str(ver("nmap 192.168.056.001")[0]["blocos"]))
        self.assertNotIn("teste", ver("nmap 192.168.56.101 # teste")[1])
        self.assertEqual(ver("nmap a.com b.com")[1].count("Este alvo é seu?"), 1)

    def test_sudo_com_usuario(self):
        r, t = ver("sudo -u root -E nmap -sS 192.168.56.101")
        self.assertEqual(r["nivel"], "ativo")
        self.assertNotIn("Pode pedir administrador", t)

    def test_outras_ferramentas(self):
        self.assertNotIn("Consulta de IP", ver("dig -x 8.8.8.8")[1])
        self.assertIn("Consulta de IP", ver("dig 8.8.8.8")[1])
        for tipo in ("HTTPS", "TYPE65", "tlsa"):
            r = ver(f"dig example.com {tipo}")[0]
            self.assertNotIn(
                "O que você quer consultar", str([b for b in r["blocos"] if b["titulo"] == tipo])
            )
        r = ver("dnsrecon -d a.com -t std,axfr")[0]
        self.assertEqual(r["nivel"], "ativo")
        self.assertNotIn("Este valor não existe", str(r["blocos"]))
        self.assertIn("parte:192.168.56.1-192.168.56.20", ver("sudo arp-scan 192.168.56.1-192.168.56.20")[1])

    def test_opcao_de_outro_programa(self):
        self.assertNotIn("nmap", ver("ls -la")[1])
        self.assertIn("parte:-sV", ver("explica -sV")[1])

    def test_programa_nao_instalado(self):
        for linha, nome in {
            "zsh: command not found: dnsrecon": "dnsrecon",
            "bash: whois: command not found": "whois",
            "nmap: command not found": "nmap",
        }.items():
            with self.subTest(linha):
                r, t = ver(linha)
                self.assertIn(f"{nome} não está instalado", t)
                self.assertIn("sudo apt install", str(r["blocos"]))


class ResultadosGrandes(unittest.TestCase):
    """Textos grandes eram cortados sem aviso, e a resposta saía errada."""

    def test_muitas_maquinas(self):
        maquina = "Nmap scan report for 192.168.56.{}\nHost is up.\nNot shown: 997 closed tcp ports (reset)\n"
        maquina += (
            "22/tcp open ssh\n80/tcp open http\n443/tcp open https\nMAC Address: 08:00:27:00:00:01 (X)\n"
        )
        r, _ = ver("\n".join(maquina.format(i) for i in range(1, 201)))
        self.assertEqual(r["resumo"], "600 portas abertas em 200 máquinas (22, 80, 443).")
        self.assertEqual(r["desconhecidas"], [])

    def test_muitos_comandos(self):
        r, t = ver("$ whois a.com\n$ dig a.com\n$ host a.com\n$ subfinder -d a.com\n$ nmap -A 8.8.8.8")
        self.assertEqual(r["nivel"], "ativo")
        self.assertIn("Este IP é da internet", t)

    def test_avisa_quando_corta(self):
        r, t = ver("80/tcp open http\n" * 20000)
        self.assertIn("aviso:Texto grande demais", t)

    def test_corte_em_quebra_de_linha_tambem_avisa(self):
        texto = ("22/tcp open ssh\n" * 20_000)[: motor.MAX_LETRAS] + "\n"
        titulos = [b["titulo"] for b in motor.explicar(texto)["blocos"]]
        self.assertIn("Texto grande demais", titulos)

    def test_linhas_normais_do_nmap(self):
        r, _ = ver(
            "Nmap scan report for 10.0.0.1\nHost is up.\n80/tcp open http\nTRACEROUTE\nHOP RTT     ADDRESS\n"
            "1   0.30 ms 10.0.0.1\n2   ...\nOS and Service detection performed. Please report\n"
            "No exact OS matches for host (test conditions non-ideal).\nRTTVAR has grown to over 2.3 seconds\n"
            "Stats: 0:00:10 elapsed; 0 hosts completed"
        )
        self.assertEqual(r["desconhecidas"], [])

    def test_ipv6(self):
        r, _ = ver("Nmap scan report for fe80::1\nHost is up.\n80/tcp open http")
        self.assertEqual([p[1] for p in r["proximos"]], ["nmap -6 -sV -p 80 fe80::1"])

    def test_ponto_repetido_no_dns(self):
        r, _ = ver("www.a.com. 300 IN CNAME a.com.\na.com. 300 IN A 1.1.1.1")
        self.assertEqual(r["resumo"], "www.a.com aponta para a.com, 1.1.1.1.")


class Preferencias(unittest.TestCase):
    """Um arquivo de preferências estragado não pode impedir o programa de abrir."""

    def test_tema_estranho(self):
        try:
            import estilo
        except (ImportError, ValueError):
            self.skipTest("sem GTK neste Python")
        for valor in ([], {}, 3, "roxo"):
            with mock.patch("estilo.ler_cfg", return_value={"tema": valor}):
                self.assertEqual(estilo.tema(), "claro")
