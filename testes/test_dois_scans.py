"""Comparar dois scans (0.22): o que dá para concluir, o que fica incerto, os comandos e o relatório."""

import contextlib
import datetime
import io
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import base  # noqa: F401  (prepara o caminho do código)
import comando_nmap
import dois_scans as ds
import falhas
import investigacao as inv_
import linha
import relatorio_arquivo as arq
import reteste
from dois_scans import ABRIU, FECHOU, INCERTA, NOVA, SUMIU, VERSAO, Mudanca
from scan_salvo import FalhaArquivo
from sugestoes import COMANDO
from test_relatorio_arquivo import TEM_PDF, com

AMOSTRAS = Path(__file__).parent / "amostras"
FORMATOS = ("xml", "nmap", "gnmap")
IP = "192.168.56.101"
SV = "nmap -sV 192.168.56.0/24"
SSH = "22/tcp open ssh OpenSSH 9.6p1"


def amostra(nome, formato="xml"):
    """Um scan de verdade, feito em um laboratório isolado."""
    return ds.abrir(AMOSTRAS / f"scan_{nome}.{formato}")


def ler(texto, nome="a.nmap"):
    """Scan de um texto, gravado em um arquivo que some depois."""
    with tempfile.TemporaryDirectory() as pasta:
        caminho = Path(pasta) / nome
        caminho.write_text(texto, "utf-8")
        return ds.abrir(caminho)


def host(*portas, ip=IP, nome="", ocultas="Not shown: 990 closed tcp ports (reset)"):
    """Uma máquina, como o -oN escreve."""
    alvo = f"{nome} ({ip})" if nome else ip
    linhas = [f"Nmap scan report for {alvo}", "Host is up (0.0010s latency).", *filter(None, [ocultas])]
    return "\n".join([*linhas, *(["PORT STATE SERVICE VERSION"] if portas else []), *portas, "", ""])


def scan(comando, *maquinas, dia=20, fim=True):
    """Scan do -oN. Sem comando, vira um resultado copiado da tela."""
    comeco = f"# Nmap 7.94 scan initiated Sun Dec {dia} 10:00:00 2026 as: {comando}\n"
    if not comando:
        comeco = f"Starting Nmap 7.94 ( https://nmap.org ) at 2026-12-{dia} 10:00 -03\n"
    final = (
        f"# Nmap done at Sun Dec {dia} 10:01:00 2026 -- 256 IP addresses (1 host up) scanned in 9 seconds\n"
    )
    return ler(comeco + "".join(maquinas) + (final if fim else ""))


def mudou(antes, depois):
    """(tipos e portas, comparação) de dois scans."""
    c = ds.comparar(antes, depois)
    return [(m.tipo, m.porta or m.maquina) for m in c.mudancas], c


class ScansDeVerdade(unittest.TestCase):
    """Arquivos gravados pelo nmap no Kali, nos três formatos."""

    def comparar(self, antes, depois):
        """Compara nos nove pares de formatos e confere que o resultado é o mesmo."""
        respostas = []
        for um in FORMATOS:
            for outro in FORMATOS:
                c = ds.comparar(amostra(antes, um), amostra(depois, outro))
                # o laboratório foi refeito entre os scans, e o -oG não grava o MAC
                mac = [m for m in c.mudancas if m.texto == ds.OUTRO_APARELHO]
                self.assertTrue("gnmap" not in (um, outro) or not mac)
                respostas.append(([m for m in c.mudancas if m not in mac], c.avisos, c.refazer))
        for r in respostas[1:]:
            self.assertEqual(r, respostas[0])
        return respostas[0]

    def test_o_que_mudou(self):
        mudancas, avisos, refazer = self.comparar("antes", "depois")
        self.assertEqual(
            [(m.tipo, m.maquina, m.porta, m.antes, m.depois) for m in mudancas],
            [
                (NOVA, "172.30.0.40", "", "não apareceu", "445/tcp SMB"),
                (ABRIU, "172.30.0.11", "3306/tcp", "fechada", "aberta"),
                (SUMIU, "172.30.0.13", "", "80/tcp site", "não respondeu"),
                (FECHOU, "172.30.0.12", "21/tcp", "vsftpd 3.0.3", "fechada"),
                (VERSAO, "172.30.0.11", "80/tcp", "Apache 2.4.49", "Apache 2.4.62"),
            ],
        )
        self.assertEqual(mudancas[1].texto, "Porta 3306, do MySQL")
        self.assertEqual((avisos, refazer), ([], "nmap -sV 172.30.0.1-60"))

    def test_menos_portas(self):
        mudancas, avisos, _ = self.comparar("antes", "depois_rapido")
        self.assertEqual(len(avisos), 1)
        self.assertIn("O primeiro testou 1.000 portas. O segundo testou só 100 portas.", avisos[0])
        # a 21 está entre as 100 mais comuns: foi testada de novo e fechou de verdade
        self.assertIn((FECHOU, "21/tcp"), [(m.tipo, m.porta) for m in mudancas])

    def test_so_maquinas_ligadas(self):
        mudancas, avisos, _ = self.comparar("antes", "depois_sn")
        self.assertEqual(avisos, ["O primeiro testou portas TCP. O segundo não testou portas."])
        self.assertEqual([m.tipo for m in mudancas], [NOVA, SUMIU, *[INCERTA] * 4])

    def test_sem_versao(self):
        mudancas, avisos, _ = self.comparar("antes", "depois_semv")
        self.assertEqual(avisos, ["Só o primeiro scan procurou versões. Não comparei versões."])
        self.assertNotIn(VERSAO, [m.tipo for m in mudancas])

    def test_mesmo_arquivo(self):
        for nome in ("antes", "depois", "depois_sn"):
            with self.subTest(nome):
                self.assertEqual(self.comparar(nome, nome)[:2], ([], []))

    def test_data_comando_e_nome(self):
        for formato in FORMATOS:
            s = amostra("antes", formato)
            self.assertEqual((s.arquivo, len(s.maquinas), s.terminou), (f"scan_antes.{formato}", 4, True))
            self.assertEqual(s.comando, "/usr/lib/nmap/nmap -sV -oA /o/antes 172.30.0.1-60")
            self.assertIsNone(s.data.tzinfo)
        self.assertEqual(amostra("antes", "nmap").data, datetime.datetime(2026, 12, 25, 19, 17, 38))

    def test_ordem_pela_data(self):
        c = ds.comparar(amostra("depois"), amostra("antes"))
        self.assertEqual((c.antes.arquivo, c.depois.arquivo), ("scan_antes.xml", "scan_depois.xml"))


class Portas(unittest.TestCase):
    """Uma porta só fechou se foi testada de novo."""

    def test_fora_do_segundo(self):
        alto = "12345/tcp open unknown"
        for comando, tipo in {
            "nmap -p- 192.168.56.101": FECHOU,
            "nmap -p 1-20000 192.168.56.101": FECHOU,
            "nmap -p T:12345 192.168.56.101": FECHOU,
            "nmap -p U:53,12345 -sS -sU 192.168.56.101": INCERTA,
            "nmap -p 80 192.168.56.101": INCERTA,
            "nmap 192.168.56.101": INCERTA,
            "nmap -F 192.168.56.101": INCERTA,
            "nmap --top-ports 200 192.168.56.101": INCERTA,
            "nmap -p- --exclude-ports 12000-13000 192.168.56.101": INCERTA,
            "nmap -p http* 192.168.56.101": INCERTA,
            "nmap -sU 192.168.56.101": INCERTA,
            "": INCERTA,
        }.items():
            with self.subTest(comando):
                antes = scan("nmap -p- 192.168.56.101", host(SSH, alto))
                tipos, _ = mudou(antes, scan(comando, host(SSH), dia=21))
                self.assertEqual(tipos, [(tipo, "12345/tcp")])

    def test_porta_nova_so_se_foi_testada_antes(self):
        depois = scan("nmap -p- 192.168.56.101", host(SSH, "12345/tcp open unknown"), dia=21)
        for comando, tipo in (("nmap -F 192.168.56.101", INCERTA), ("nmap -p- 192.168.56.101", ABRIU)):
            self.assertEqual(mudou(scan(comando, host(SSH)), depois)[0], [(tipo, "12345/tcp")])

    def test_mais_portas_no_segundo(self):
        """Uma porta das 1.000 mais comuns continua testada quando o segundo scan olha mais portas."""
        antes = scan("nmap 192.168.56.101", host(SSH, "9091/tcp open x"))
        depois = scan("nmap --top-ports 2000 192.168.56.101", host(SSH), dia=21)
        self.assertEqual(mudou(antes, depois)[0], [(FECHOU, "9091/tcp")])

    def test_situacoes_mostradas(self):
        antes = scan(SV, host("80/tcp open http"))
        for estado, tipo, depois in (
            ("closed", FECHOU, "fechada"),
            ("filtered", FECHOU, "sem resposta"),
            ("open|filtered", INCERTA, "sem certeza"),
            ("unfiltered", INCERTA, "sem certeza"),
        ):
            with self.subTest(estado):
                # uma porta mostrada vale mesmo se o comando não for conhecido
                _, c = mudou(antes, scan("", host(f"80/tcp {estado} http"), dia=21))
                self.assertEqual([(m.tipo, m.depois) for m in c.mudancas], [(tipo, depois)])
        _, c = mudou(antes, scan(SV, host("80/tcp filtered http"), dia=21))
        self.assertEqual(c.mudancas[0].texto, "Porta 80, de site, sem resposta agora")
        self.assertEqual(ds.nome_do_tipo(c.mudancas[0]), "sem resposta")
        self.assertEqual(ds.explicar(c.mudancas)[0][2], None)

    def test_escondidas_dizem_a_situacao(self):
        antes = scan(SV, host("80/tcp open http"))
        for ocultas, tipo, depois in (
            ("Not shown: 1000 filtered tcp ports (no-response)", FECHOU, "sem resposta"),
            (
                "Not shown: 900 filtered tcp ports (x), 100 closed tcp ports (y)",
                FECHOU,
                "fechada ou sem resposta",
            ),
            ("Not shown: 1000 closed ports", FECHOU, "fechada"),
            (
                "All 1000 scanned ports on 192.168.56.101 are filtered (999) or closed (1)",
                FECHOU,
                "fechada ou sem resposta",
            ),
            ("Not shown: 1000 open|filtered tcp ports (no-response)", INCERTA, "sem certeza"),
            ("", INCERTA, "não testada"),  # o tempo da máquina acabou: nada foi testado
        ):
            with self.subTest(ocultas):
                _, c = mudou(antes, scan(SV, host(ocultas=ocultas), dia=21))
                self.assertEqual([(m.tipo, m.depois) for m in c.mudancas], [(tipo, depois)])

    def test_o_gnmap_so_conta_um_estado(self):
        def g(portas, n, dia):
            return ler(
                f"# Nmap 7.94 scan initiated Sun Dec {dia} 10:00:00 2026 as: nmap {IP}\n"
                f"Host: {IP} ()\tStatus: Up\nHost: {IP} ()\tPorts: {portas}\tIgnored State: closed ({n})\n"
                "# Nmap done at Sun Dec 20 10:01:00 2026 -- 1 IP address (1 host up) scanned in 9 seconds\n",
                "a.gnmap",
            )

        antes = g("80/open/tcp//http///", 999, 20)
        self.assertEqual(ds.comparar(antes, g("", 1000, 21)).mudancas[0].depois, "fechada")
        self.assertEqual(ds.comparar(antes, g("", 700, 21)).mudancas[0].depois, "fechada ou sem resposta")

    def test_udp_nao_se_mistura_com_tcp(self):
        antes = scan("nmap -sU 192.168.56.101", host("53/udp open domain"))
        depois = scan("nmap 192.168.56.101", host("53/tcp open domain"), dia=21)
        tipos, c = mudou(antes, depois)
        self.assertEqual(tipos, [(INCERTA, "53/tcp"), (INCERTA, "53/udp")])
        self.assertEqual(c.avisos, ["O primeiro testou portas UDP. O segundo testou portas TCP."])
        self.assertIn("Porta 53 UDP, do DNS", c.mudancas[1].texto)

    def test_fechada_que_vira_filtrada_nao_interessa(self):
        antes = scan(SV, host("80/tcp closed http"))
        self.assertEqual(mudou(antes, scan(SV, host("80/tcp filtered http"), dia=21))[0], [])


class Maquinas(unittest.TestCase):
    """Uma máquina só some se o segundo scan olhou o endereço dela."""

    def test_alvos(self):
        antes = scan(SV, host(SSH))
        for alvo, tipo in {
            "192.168.56.0/24": SUMIU,
            "192.168.0.0/16": SUMIU,
            "192.168.56.1-150": SUMIU,
            "192.168.50-60.*": SUMIU,
            "192.168.56.100,101,102": SUMIU,
            "192.168.56.101": SUMIU,
            "10.0.0.1 192.168.56.101": SUMIU,
            "192.168.56.1-50": INCERTA,
            "192.168.57.0/24": INCERTA,
            "192.168.56.0/26": INCERTA,
            "192.168.56.0/24 --exclude 192.168.56.90-110": INCERTA,
            "192.168.56.0/24 --excludefile fora.txt": INCERTA,
            "-iL alvos.txt": INCERTA,
            "servidor.lab": INCERTA,
        }.items():
            with self.subTest(alvo):
                tipos, c = mudou(antes, scan(f"nmap -sV {alvo}", dia=21))
                self.assertEqual(tipos, [(tipo, IP)])
                self.assertEqual(len(c.avisos), alvo != "192.168.56.0/24")
        self.assertIn(
            "desligada, bloqueada ou com outro endereço", mudou(antes, scan(SV, dia=21))[1].mudancas[0].texto
        )

    def test_nova_so_se_o_primeiro_olhou(self):
        depois = scan(SV, host(SSH), dia=21)
        self.assertEqual(mudou(scan(SV), depois)[0], [(NOVA, IP)])
        for comando in ("nmap -sV 192.168.56.1-50", ""):
            tipos, c = mudou(scan(comando), depois)
            self.assertEqual(tipos, [(INCERTA, IP)])
            self.assertEqual(ds.titulo(c), "Nenhuma mudança confirmada")

    def test_scan_interrompido(self):
        antes = scan(SV, host(SSH, "80/tcp open http"), host(SSH, ip="192.168.56.120"))
        tipos, c = mudou(antes, scan(SV, host(SSH), dia=21, fim=False))
        self.assertEqual(tipos, [(INCERTA, "80/tcp"), (INCERTA, "192.168.56.120")])
        self.assertEqual(len(c.avisos), 1)
        self.assertIn("O segundo scan não terminou", c.avisos[0])

    def test_arquivo_cortado_no_meio(self):
        for formato in FORMATOS:
            texto = (AMOSTRAS / f"scan_depois.{formato}").read_text("utf-8")
            corte = texto.index("2.4.62") + 5  # sobra só "2.4.6", que parece outra versão
            with self.subTest(formato):
                s = ler(texto[:corte], f"a.{formato}")
                self.assertFalse(s.terminou)
                c = ds.comparar(amostra("antes", formato), s)
                self.assertEqual({m.tipo for m in c.mudancas}, {INCERTA})

    def test_nome_e_ip_sao_a_mesma(self):
        antes = scan("nmap -sV servidor.lab", host(SSH, nome="servidor.lab"))
        tipos, c = mudou(antes, scan(f"nmap -sV {IP}", host(SSH), dia=21))
        self.assertEqual((tipos, c.avisos), ([], []))

    def test_nome_que_mudou_de_endereco(self):
        antes = scan("nmap -sV servidor.lab", host(SSH, nome="servidor.lab"))
        tipos, c = mudou(
            antes, scan("nmap -sV servidor.lab", host(SSH, ip="192.168.56.7", nome="servidor.lab"), dia=21)
        )
        self.assertEqual({t for t, _ in tipos}, {INCERTA})
        self.assertEqual(c.avisos, ["Um nome usado como alvo agora aponta para outro endereço."])

    def test_a_mesma_rede_escrita_de_dois_jeitos(self):
        for alvo in ("192.168.56.*", "192.168.56.0-255", "192.168.56.9/24", "192.168.056.0/24"):
            tipos, c = mudou(scan(SV, host(SSH)), scan(f"nmap -sV {alvo}", host(SSH), dia=21))
            self.assertEqual((tipos, c.avisos), ([], []), alvo)

    def test_desligada_nao_entra(self):
        fora = "Nmap scan report for 192.168.56.9 [host down, received no-response]\n"
        self.assertEqual(list(scan(SV, fora, host(SSH)).maquinas), [IP])

    def test_so_portas_abertas(self):
        """Com --open, uma máquina sem porta aberta não aparece, mesmo ligada."""
        depois = scan("nmap -sV --open 192.168.56.0/24", dia=21)
        self.assertEqual(mudou(scan(SV, host(SSH)), depois)[0], [(INCERTA, IP)])

    def test_sem_o_teste_inicial(self):
        """Com -Pn, toda máquina parece ligada."""
        muda = host(ip="192.168.56.9", ocultas="Not shown: 1000 filtered tcp ports (no-response)")
        depois = scan("nmap -sV -Pn 192.168.56.0/24", muda, host(SSH), dia=21)
        self.assertEqual(mudou(scan(SV), depois)[0], [(INCERTA, IP)])
        self.assertEqual(mudou(depois, scan(SV, host(SSH), dia=22))[0], [])

    def test_ipv6(self):
        antes = scan("nmap -6 fe80::/120", host(SSH, ip="fe80::0001"), host(SSH, ip="fe80::2%eth0"))
        depois = scan("nmap -6 fe80::/120", host(SSH, ip="fe80::1"), dia=21)
        tipos, c = mudou(antes, depois)
        self.assertEqual(tipos, [(SUMIU, "fe80::2")])
        self.assertEqual(ds.proximo(c.mudancas)[1], "nmap -6 -sn fe80::2")


class Avisos(unittest.TestCase):
    """Uma frase para cada diferença entre os scans, sem repetir."""

    def avisos(self, um, outro):
        """Avisos de dois comandos com o mesmo resultado."""
        maquina = host("22/tcp open ssh")
        return mudou(scan(um, maquina), scan(outro, maquina, dia=21))[1].avisos

    def test_iguais(self):
        for um, outro in (
            (SV, SV + " -oX a.xml -T4 -v"),
            ("nmap -sS -sV 192.168.56.0/24", "nmap -sTV 192.168.56.0/24"),
            ("nmap -p 80,443 10.0.0.1", "nmap -p80,443 10.0.0.1"),
            ("nmap 10.0.0.1", "nmap --top-ports 1000 10.0.0.1"),
            ("nmap 10.0.0.1 10.0.0.2", "/usr/bin/nmap --reason 10.0.0.2 10.0.0.1"),
        ):
            self.assertEqual(self.avisos(um, outro), [], outro)

    def test_diferentes(self):
        for um, outro, trecho in (
            (
                "nmap -p 80 10.0.0.1",
                "nmap -p 80-89 10.0.0.1",
                "O primeiro testou 1 porta. O segundo testou 10 portas.",
            ),
            ("nmap -p 80 10.0.0.1", "nmap -p 81 10.0.0.1", "não testaram as mesmas portas"),
            ("nmap 10.0.0.1", "nmap -sA 10.0.0.1", "testou portas TCP com -sA"),
            ("nmap 10.0.0.0/24", "nmap 10.0.0.1", "O primeiro olhou 10.0.0.0/24. O segundo olhou 10.0.0.1."),
            ("nmap 10.0.0.0/24", "nmap 10.0.0.0/24 --exclude 10.0.0.9", "deixaram de fora"),
            ("nmap 10.0.0.1", "", "O segundo arquivo não diz qual comando foi usado"),
            ("", "", "O primeiro e o segundo arquivo não dizem"),
            ("nmap 10.0.0.1", "nmap -iL x", "não mostra todos os alvos"),
        ):
            with self.subTest(outro):
                avisos = self.avisos(um, outro)
                self.assertEqual(len(avisos), 1)
                self.assertIn(trecho, avisos[0])

    def test_sem_data(self):
        texto = "Nmap scan report for 10.0.0.1\nHost is up.\nNmap done: 1 IP address (1 host up)"
        c = ds.comparar(amostra("depois"), ler(texto))
        self.assertEqual(c.antes.arquivo, "scan_depois.xml")
        self.assertIn("Falta a data em um arquivo", c.avisos[-1])
        self.assertIn("sem data", ds.resumo(c))


class Refazer(unittest.TestCase):
    """O comando repetido só aparece quando é seguro copiar."""

    def refazer(self, comando, *maquinas):
        """Comando sugerido para repetir este, em um scan que achou estas máquinas."""
        maquinas = maquinas or (host(SSH, ip="10.0.0.1"),)
        return ds.comparar(scan(comando, *maquinas), scan(SV, dia=21)).refazer

    def test_tira_as_saidas(self):
        for comando, limpo in {
            "/usr/lib/nmap/nmap -sV -oA /o/antes 10.0.0.1-60": "nmap -sV 10.0.0.1-60",
            'nmap -oN "a b.txt" -oX - -oGx.g -p 22,80 -T4 10.0.0.1': "nmap -p 22,80 -T4 10.0.0.1",
            "nmap -sTV -Pn -p- --min-rate 1000 --open 10.0.0.0/24": "nmap -sTV -Pn -p- --min-rate 1000 --open 10.0.0.0/24",
            "nmap -v --stylesheet x --webxml 10.0.0.*": "nmap -v 10.0.0.0-255",
            "nmap --privileged --stats-every 5s --unprivileged 10.0.0.1": "nmap 10.0.0.1",
            "nmap -PN --max-retries=2 --min-rate=100 --top 20 10.0.0.1": "nmap -Pn --max-retries 2 --min-rate 100 --top-ports 20 10.0.0.1",
            "nmap -nFsV 10.0.0.1": "nmap -n -F -sV 10.0.0.1",
        }.items():
            self.assertEqual(self.refazer(comando), limpo)

    def test_administrador(self):
        for opcao in ("-sU", "-sS", "-sSV", "-O"):
            self.assertEqual(self.refazer(f"nmap {opcao} 10.0.0.1"), f"sudo nmap {opcao} 10.0.0.1")
        for opcao in ("-sT", "-sV", "-sn", "-A"):
            self.assertEqual(self.refazer(f"nmap {opcao} 10.0.0.1"), f"nmap {opcao} 10.0.0.1")

    def test_recusa(self):
        for comando in (
            "",
            "nmap",
            "nmap -sV",
            "ncat -e /bin/sh 10.0.0.1",
            "nmap 10.0.0.1; rm -rf x",
            "nmap 10.0.0.1 && id",
            "nmap $(id) 10.0.0.1",
            "nmap `id` 10.0.0.1",
            "nmap 10.0.0.1 | sh",
            "nmap 10.0.0.1 > .zshrc",
            "nmap '10.0.0.1\n' id",
            "nmap --script exploit 10.0.0.1",
            "nmap --script=/tmp/x.nse 10.0.0.1",
            "nmap --datadir /tmp/x 10.0.0.1",
            "nmap -D RND:10 10.0.0.1",
            "nmap -S 10.0.0.2 10.0.0.1",
            "nmap -f 10.0.0.1",
            "nmap -iL /etc/passwd",
            "nmap -iR 1000",
            "nmap --resume x",
            "nmap -T4x 10.0.0.1",
            "nmap -p 80;id 10.0.0.1",
            "nmap -oA meu scan.dois 10.0.0.1",  # nome com espaço, sem aspas
            "nmap 10.0.0.0/8",
            "nmap 0.0.0.0/0",
            "nmap " + "10.0.0.1 " * 300,
        ):
            with self.subTest(comando[:60]):
                self.assertEqual(self.refazer(comando), "")

    def test_so_alvos_do_scan(self):
        """Um arquivo alterado não pode mandar a pessoa testar o endereço de outro."""
        site = host(SSH, ip="8.8.8.8", nome="site.exemplo.com")
        for comando, maquina, vale in (
            ("nmap 10.0.0.9", None, False),
            ("nmap 10.0.0.1 10.0.0.9", None, True),
            ("nmap 10.0.0.1 8.8.8.8", None, False),
            ("nmap alvo", None, False),
            ("nmap alvo", host(SSH, nome="alvo"), True),
            ("nmap site.exemplo.com", site, True),
            ("nmap 8.8.8.0/24", site, True),
            ("nmap 8.8.8.0/23", site, False),
            ("nmap 8.8.8.0/24 8.8.8.8", site, False),
            ("nmap 10.0.0.0/16", None, True),
            ("nmap 9.0.0-255.8", None, False),
            ("nmap -6 fe80::/120", host(SSH, ip="fe80::1"), True),
            ("nmap -6 2001:4860::/32", host(SSH, ip="2001:4860::1"), False),
        ):
            with self.subTest(comando):
                pronto = self.refazer(comando, *([maquina] if maquina else []))
                self.assertEqual(pronto, comando if vale else "")


class ComandoInteiro(unittest.TestCase):
    """O que o app não entende no comando nunca vira certeza."""

    def ler(self, resto):
        """O comando separado em partes."""
        return comando_nmap.ler(f"nmap {resto}")

    def test_como_o_nmap_le(self):
        for resto, opcoes, alvos in (
            ("-nF 10.0.0.1", {"-n": "", "-F": ""}, ["10.0.0.1"]),
            ("-Fnp80 10.0.0.1", {"-F": "", "-n": "", "-p": "80"}, ["10.0.0.1"]),
            ("-np 80 10.0.0.1", {"-n": "", "-p": "80"}, ["10.0.0.1"]),
            ("--top 100 10.0.0.1", {"--top-ports": "100"}, ["10.0.0.1"]),
            ("-top_ports=100 10.0.0.1", {"--top-ports": "100"}, ["10.0.0.1"]),
            ("--ope -vvv -d2 10.0.0.1", {"--open": "", "-v": "vv", "-d": "2"}, ["10.0.0.1"]),
            (
                "-T aggressive -oNa.txt -e eth0 10.0.0.1",
                {"-T": "aggressive", "-oN": "a.txt", "-e": "eth0"},
                ["10.0.0.1"],
            ),
        ):
            with self.subTest(resto):
                c = self.ler(resto)
                self.assertEqual((c.opcoes, c.alvos, c.certo), (opcoes, alvos, True))
        self.assertEqual(self.ler("-nPn 10.0.0.1").descoberta, {"-Pn"})
        self.assertEqual(self.ler("-sSVC -sU 10.0.0.1").letras, set("SVCU"))

    def test_desconhecido(self):
        for resto in ("--novidade 10.0.0.1", "--max 3 10.0.0.1", "-k 10.0.0.1", "-PnF 10.0.0.1", "--open=1 10.0.0.1",
                      "-sQ 10.0.0.1", "10.0.0.1 -p", "'10.0.0.1", "10.0.0.1 $x", "-oN meu -F.txt 10.0.0.1"):  # fmt: skip
            with self.subTest(resto):
                self.assertFalse(self.ler(resto).certo)

    def test_nao_afirma_nada(self):
        antes = scan("nmap 192.168.56.0/24", host(SSH, "80/tcp open http"), host(SSH, ip="192.168.56.7"))
        depois = scan("nmap --novidade 192.168.56.0/24", host(SSH), host(SSH, ip="192.168.56.8"), dia=21)
        for a, d in ((antes, depois), (depois, antes)):
            a.data, d.data = None, None
            tipos, c = mudou(a, d)
            self.assertEqual({t for t, _ in tipos}, {INCERTA})
            self.assertEqual(len(tipos), 3)
            self.assertIn("Não entendi todo o comando do", c.avisos[0])
            self.assertEqual(ds.titulo(c), "Nenhuma mudança confirmada")

    def test_opcoes_juntas_mudam_as_portas(self):
        alta = "5985/tcp open wsman"  # fora das 100 mais comuns
        antes = scan("nmap 192.168.56.101", host(SSH, alta))
        for opcoes in ("-nF", "-Fn", "--top 100"):
            tipos, c = mudou(antes, scan(f"nmap {opcoes} 192.168.56.101", host(SSH), dia=21))
            self.assertEqual(tipos, [(INCERTA, "5985/tcp")], opcoes)
            self.assertEqual(len(c.avisos), 1)

    def test_senhas_do_comando(self):
        for opcao in (
            "--script-args smbuser=ana,smbpass=Segredo1",
            "--script-args=creds.global=admin:Segredo1",
            "-script-args x=Segredo1",
            "--script_args 'userpass=Segredo1 com espaço'",
            "--script-args user=ana Segredo1",
            "--script-args 'a=\"Segredo1 b\"'",
            "--script-args 'a=\"x Segredo1",
            "--script-a x=Segredo1",
            "--script-args-file /home/ana/Segredo1",
            "--proxies http://u:Segredo1@p:80",
            "--prox http://u:Segredo1@p:80",
            "--proxy=socks4://Segredo1",
            "-b ana:Segredo1@10.0.0.2",
            "-nbana:Segredo1@10.0.0.2",
        ):
            with self.subTest(opcao):
                s = scan(f"nmap -sV {opcao} 10.0.0.1", host(SSH, ip="10.0.0.1"))
                self.assertNotIn("Segredo1", s.comando)
                self.assertIn("[escondido]", s.comando)
                self.assertTrue(s.comando.startswith("nmap -sV "))
        s = scan("nmap --script-args a=b -oN 'x y' 10.0.0.1", host(SSH, ip="10.0.0.1"))
        self.assertEqual(s.comando, "nmap --script-args [escondido] -oN 'x y' 10.0.0.1")
        self.assertTrue(comando_nmap.ler(s.comando).certo)


class JeitosDiferentes(unittest.TestCase):
    """Mudanças que parecem certas, mas vêm do jeito de fazer o scan ou de olhar o resultado."""

    def test_descoberta(self):
        antes = scan("nmap -PS22,3389 192.168.56.0/24", host(SSH))
        for opcoes, tipo, n in (
            ("-PS22,3389", SUMIU, 0),
            ("-PE", INCERTA, 1),
            ("", INCERTA, 1),
            ("--disable-arp-ping", INCERTA, 1),
        ):
            tipos, c = mudou(antes, scan(f"nmap {opcoes} 192.168.56.0/24", dia=21))
            self.assertEqual((tipos, len(c.avisos)), ([(tipo, IP)], n), opcoes)
        self.assertIn("do mesmo jeito", c.mudancas[0].texto)

    def test_exclude_com_nome(self):
        antes = scan(SV, host(SSH))
        tipos, c = mudou(antes, scan(f"{SV} --exclude casa.lan", dia=21))
        self.assertEqual(tipos, [(INCERTA, IP)])
        self.assertIn("não sei se", c.mudancas[0].texto)
        com_nome = scan(SV, host(SSH), host(SSH, ip="192.168.56.7", nome="casa.lan"))
        c = ds.comparar(com_nome, scan(f"{SV} --exclude casa.lan", dia=21))
        self.assertEqual([(m.tipo, m.maquina) for m in c.mudancas], [(SUMIU, IP), (INCERTA, "192.168.56.7")])

    def test_calada_com_pn(self):
        def pn(estado, dia):
            return scan(
                "nmap -Pn 192.168.56.101", host(ocultas=f"Not shown: 1000 {estado} tcp ports (x)"), dia=dia
            )

        for antes, depois, n in (
            ("closed", "filtered", 1),
            ("filtered", "closed", 1),
            ("filtered", "filtered", 0),
        ):
            tipos, _ = mudou(pn(antes, 20), pn(depois, 21))
            self.assertEqual(tipos, [(INCERTA, IP)] * n)

    def test_servico(self):
        for antes, depois, tipo in (
            ("http Apache httpd 2.4.49", "ssh", VERSAO),
            ("http Apache httpd 2.4.49", "ssh OpenSSH 9.6p1", VERSAO),
            ("http nginx 1.24.0", "ssl/http nginx 1.24.0", VERSAO),
            ("http", "ssh", VERSAO),
            ("tcpwrapped", "http Apache httpd 2.4.49", INCERTA),
            ("http Apache httpd 2.4.49", "http", INCERTA),
            ("http nginx", "http nginx 1.24.0", INCERTA),
            ("http?", "ssh", INCERTA),
            ("mysql?", "mysql?", None),
            ("mysql?", "mysql", None),
            ("http", "http", None),
        ):
            with self.subTest(f"{antes} {depois}"):
                um = scan(SV, host(f"80/tcp open {antes}", SSH))
                tipos, c = mudou(um, scan(SV, host(f"80/tcp open {depois}", SSH), dia=21))
                self.assertEqual(tipos, [(tipo, "80/tcp")] if tipo else [])
                for m in c.mudancas:
                    self.assertNotEqual(m.antes, m.depois)
                    self.assertTrue(m.antes and m.depois)
        self.assertEqual(mudou(scan("nmap 192.168.56.101", host("80/tcp open http")),
                               scan("nmap 192.168.56.101", host("80/tcp open ssh"), dia=21))[0], [])  # fmt: skip

    def test_palpite_igual_nos_formatos(self):
        """Com -sV, o nmap põe ? no serviço que só supôs. O XML guarda isso de outro jeito."""

        def xml(args):
            porta = '<port protocol="tcp" portid="3306"><state state="open"/><service name="mysql" method="table"/></port>'
            maquina = f'<host><status state="up"/><address addr="{IP}" addrtype="ipv4"/><ports>{porta}</ports></host>'
            return (
                ler(f'<nmaprun args="{args}">{maquina}</nmaprun>\n', "a.xml")
                .maquinas[IP]
                .portas["3306/tcp"][1]
            )

        self.assertEqual((xml("nmap -sV 1.1.1.1"), xml("nmap 1.1.1.1")), ("mysql?", "mysql"))

    def test_mac(self):
        def com_mac(mac, dia):
            return scan(SV, host(SSH).rstrip() + f"\nMAC Address: {mac} (Dell)\n\n", dia=dia)

        antes = com_mac("08:00:27:00:00:01", 20)
        self.assertEqual(ds.comparar(antes, com_mac("08:00:27:00:00:01", 21)).mudancas, [])
        self.assertEqual(ds.comparar(antes, scan(SV, host(SSH), dia=21)).mudancas, [])
        c = ds.comparar(antes, com_mac("08:00:27:00:00:02", 21))
        self.assertEqual([(m.tipo, m.texto) for m in c.mudancas], [(INCERTA, ds.OUTRO_APARELHO)])
        self.assertEqual([b[0] for b in ds.explicar(c.mudancas)], ["Pode ser outro aparelho"])

    def test_tipo_de_varredura(self):
        """No -sA, uma porta aberta pode aparecer como filtrada."""
        antes = scan("nmap 192.168.56.101", host(SSH))
        depois = scan(
            "nmap -sA 192.168.56.101", host(ocultas="Not shown: 1000 filtered tcp ports (x)"), dia=21
        )
        self.assertEqual(mudou(antes, depois)[0], [(INCERTA, "22/tcp")])

    def test_portas_por_nome(self):
        um, outro = (scan("nmap -p ssh,http 192.168.56.101", host(*p, ocultas="Not shown: 1 closed tcp port (x)"), dia=d)
                     for p, d in (([SSH, "80/tcp open http"], 20), ([SSH], 21)))  # fmt: skip
        tipos, c = mudou(um, outro)
        self.assertEqual((tipos, c.avisos), ([(FECHOU, "80/tcp")], []))

    def test_hora_de_quem_rodou(self):
        """O XML traz a hora local do outro computador, que pode ter outro fuso."""
        xml = '<nmaprun args="nmap 10.0.0.1" start="1" startstr="{}"></nmaprun>'
        self.assertEqual(
            ler(xml.format("Mon Dec 21 14:30:00 2026")).data, datetime.datetime(2026, 12, 21, 14, 30)
        )
        for ruim in ("", "Mon Foo 21 14:30:00 2026", "Mon Dec 41 14:30:00 2026"):
            self.assertEqual(ler(xml.format(ruim)).data, datetime.datetime.fromtimestamp(1))
        self.assertEqual(amostra("antes", "xml").data, amostra("antes", "gnmap").data)

    def test_resumo_separa_as_incertas(self):
        texto = ds.resumo(ds.comparar(amostra("antes"), amostra("depois_sn")))
        certas, incertas = texto.split("Não deu para confirmar:")
        self.assertIn("172.30.0.40, nova", certas.split("O que mudou:")[1])
        self.assertNotIn("não testada", certas)
        self.assertIn("172.30.0.11, não testada", incertas)
        self.assertNotIn(
            "O que mudou:", ds.resumo(ds.comparar(scan(SV, host(SSH)), scan("nmap 10.0.0.1", dia=21)))
        )


class Proximo(unittest.TestCase):
    """O comando para ver melhor uma máquina."""

    def test_cada_tipo(self):
        for mudancas, comando in (
            (
                [Mudanca(ABRIU, IP, "", "3306/tcp"), Mudanca(ABRIU, IP, "", "80/tcp")],
                f"nmap -sV -p 80,3306 {IP}",
            ),
            ([Mudanca(ABRIU, IP, "", "161/udp")], f"sudo nmap -sU -sV -p 161 {IP}"),
            ([Mudanca(NOVA, IP, "", "", "", "22/tcp SSH, 445/tcp SMB")], f"nmap -sV -p 22,445 {IP}"),
            ([Mudanca(NOVA, IP, "", "", "", "ligada")], f"nmap {IP}"),
            ([Mudanca(SUMIU, IP, "")], f"nmap -sn {IP}"),
            ([Mudanca(FECHOU, IP, "", "80/tcp", "", "sem resposta")], f"nmap --reason -p 80 {IP}"),
            ([Mudanca(INCERTA, IP, "", "80/tcp")], f"nmap -sV -p 80 {IP}"),
            ([Mudanca(INCERTA, IP, "")], f"nmap -sn {IP}"),
        ):
            self.assertEqual(ds.proximo(mudancas)[1], comando)
            self.assertTrue(COMANDO.fullmatch(comando))

    def test_nada_a_sugerir(self):
        self.assertIsNone(ds.proximo([]))
        self.assertIsNone(ds.proximo([Mudanca(FECHOU, IP, "", "80/tcp", "", "fechada")]))
        self.assertIsNone(ds.proximo([Mudanca(ABRIU, "10.0.0.1;id", "", "80/tcp")]))
        self.assertIsNone(ds.proximo([Mudanca(ABRIU, "--script=x", "", "80/tcp")]))
        self.assertNotIn(";", ds.proximo([Mudanca(ABRIU, IP, "", "80/tcp;id"), Mudanca(SUMIU, IP, "")])[1])


class Explicar(unittest.TestCase):
    """O que cada mudança pode significar."""

    def versao(self, antes, depois):
        """Explicação da troca de um programa."""
        a = scan(SV, host(f"80/tcp open http {antes}"))
        return ds.explicar(ds.comparar(a, scan(SV, host(f"80/tcp open http {depois}"), dia=21)).mudancas)[0]

    def test_versoes(self):
        nova, velha = "Apache httpd 2.4.62 ((Debian))", "Apache httpd 2.4.49 ((Debian))"
        titulo, texto, classe = self.versao(velha, nova)
        self.assertEqual((titulo, classe), ("O Apache foi atualizado", "ok"))
        self.assertNotIn("tem falhas", texto)
        self.assertEqual(self.versao(nova, velha)[2], "aviso")
        self.assertIn("mais antiga", self.versao(nova, velha)[0])
        self.assertIn("agora é nginx", self.versao(nova, "nginx 1.24.0")[1])
        self.assertIsNone(self.versao("Foo 1", "Foo 2")[2])
        self.assertIn("é o mesmo", self.versao(nova, nova.replace("Debian", "Unix"))[1])

    def test_falhas_so_se_ja_consultadas(self):
        chave = ("apache:http_server", "2.4.49")
        falha = {"id": "CVE-2021-41773", "ataques": True, "epss": 0.9, "nota": 9.8}
        velha, nova = "Apache httpd 2.4.49", "Apache httpd 2.4.62"
        with mock.patch.dict(falhas._memoria, {chave: [falha]}):
            self.assertEqual(self.versao(velha, nova)[1], "A versão antiga tem falhas conhecidas.")
            with mock.patch.dict(falhas._memoria, {("apache:http_server", "2.4.62"): [falha]}):
                self.assertEqual(self.versao(velha, nova)[2], "aviso")
        with mock.patch.dict(falhas._memoria, {chave: []}):
            self.assertNotIn("tem falhas", self.versao(velha, nova)[1])

    def test_dicas_por_servico(self):
        for servico, trecho in (
            ("mysql", "banco de dados"),
            ("ms-wbt-server", "de longe"),
            ("telnet", "sem criptografia"),
            ("ftp", "sem criptografia"),
            ("microsoft-ds", "compartilha arquivos"),
            ("algo", "Quem abriu esta porta?"),
        ):
            depois = scan(SV, host(SSH, f"80/tcp open {servico}"), dia=21)
            titulo, texto, classe = ds.explicar(ds.comparar(scan(SV, host(SSH)), depois).mudancas)[0]
            self.assertEqual((titulo, classe), ("Porta nova merece uma pergunta", "aviso"))
            self.assertIn(trecho, texto)
        # o programa é escolhido pelo servidor: não muda a dica
        depois = scan(SV, host(SSH, "80/tcp open http MySQL Telnet"), dia=21)
        self.assertIn("Quem abriu", ds.explicar(ds.comparar(scan(SV, host(SSH)), depois).mudancas)[0][1])

    def test_outras(self):
        classes = {
            t: ds.explicar([Mudanca(t, IP, "", "", "", "fechada")])[0][2]
            for t in (NOVA, SUMIU, FECHOU, INCERTA)
        }
        self.assertEqual(classes, {NOVA: "aviso", SUMIU: None, FECHOU: "ok", INCERTA: None})

    def test_titulo_e_grupos(self):
        c = ds.comparar(amostra("antes"), amostra("depois"))
        self.assertEqual(ds.titulo(c), "5 mudanças em 4 máquinas")
        self.assertEqual([x.rpartition(".")[2] for x in ds.por_maquina(c)], ["40", "11", "13", "12"])
        c.mudancas = c.mudancas[:1]
        self.assertEqual(ds.titulo(c), "1 mudança em 1 máquina")
        self.assertIn("172.30.0.40, nova: Máquina nova", ds.resumo(c))


class ArquivoHostil(unittest.TestCase):
    """O arquivo pode ter sido preparado por alguém."""

    def test_recusados(self):
        cabeca = "# Nmap 7.94 scan initiated Sun Dec 20 10:00:00 2026 as: nmap"
        for texto, trecho in (
            ("qualquer coisa", "Não reconheci"),
            ("Nmap é um programa", "Não achei o resultado"),
            ("Discovered open port 80/tcp on 10.0.0.1", "Só dá para comparar scans do nmap"),
            ("<!DOCTYPE html><html><body>Nmap</body></html>", "Só dá para comparar"),
            (f"{cabeca} -sL 10.0.0.1\nNmap scan report for 10.0.0.1", "só listou"),
            (f"{cabeca} 10.0.0.1\n{cabeca} 10.0.0.2\n", "mais de um scan"),
            ("Starting Nmap 7.94 ( x )\nNmap done: 1\n" * 2, "mais de um scan"),
            ("Nmap scan report for 10.0.0.1\nNmap done: 1\n" * 2, "mais de um scan"),
            ('<nmaprun args="nmap a"></nmaprun>\n<nmaprun args="nmap b"></nmaprun>', "mais de um scan"),
            ('<!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun args="&a;"></nmaprun>', "Não achei o resultado"),
        ):
            with self.subTest(trecho), self.assertRaises(FalhaArquivo) as erro:
                ler(texto)
            self.assertIn(trecho, str(erro.exception))

    def test_so_arquivo_comum(self):
        with tempfile.TemporaryDirectory() as pasta:
            cano = Path(pasta) / "cano.nmap"
            os.mkfifo(cano)
            for caminho in (cano, pasta):
                with self.assertRaisesRegex(FalhaArquivo, "arquivo comum"):
                    ds.abrir(caminho)
            grande = Path(pasta) / "a.nmap"
            grande.write_text("Nmap " * 10)
            with (
                mock.patch("scan_salvo.MAX_ARQUIVO", 20),
                self.assertRaisesRegex(FalhaArquivo, "grande demais"),
            ):
                ds.abrir(grande)

    def test_textos_limpos(self):
        programa = "Apache\u202e\x1b[31m \u200bhttpd password=segredo123"
        s = scan(
            "nmap --script-args password=segredo123 10.0.0.1",
            host(f"80/tcp open ht<b>tp {programa}", nome="a\u202eb"),
        )
        juntos = repr((s.comando, s.maquinas))
        for ruim in ("segredo123", "\\x1b", "\\u202e", "\\u200b"):
            self.assertNotIn(ruim, juntos)
        _, c = mudou(scan(SV, host(SSH)), scan(SV, host(SSH, "80/tcp open <b>x</b>"), dia=21))
        self.assertEqual(c.mudancas[0].texto, "Porta 80")

    def test_valores_absurdos(self):
        texto = "".join(
            [
                "# Nmap 7.94 scan initiated Sun Foo 99 10:00:00 2026 as: nmap 999.1.1.1 1.1.1.9-2 -p 99999,5-1,-\n",
                "Nmap scan report for 999.1.1.1\nHost is up.\n80/tcp open http\n",
                host("99999/tcp open x", "0080/tcp open http", "²/tcp open x"),
            ]
        )
        s = ler(texto)
        self.assertEqual((s.data, list(s.maquinas), list(s.maquinas[IP].portas)), (None, [IP], ["80/tcp"]))
        ds.resumo(ds.comparar(s, s))
        xml = '<nmaprun start="99999999999999" args="nmap 10.0.0.1"><scaninfo protocol="tcp" services="x,,-,9-1"/></nmaprun>'
        self.assertIsNone(ler(xml, "a.xml").data)

    def test_nao_trava(self):
        muitas = "".join(host(SSH, ip=f"10.{i // 65536}.{i // 256 % 256}.{i % 256}") for i in range(20_000))
        faixas = " ".join(f"9.0.0.{i % 256}-255" for i in range(199))
        for nome, um in {
            "alvos": lambda: scan(f"nmap {faixas}", muitas),
            "portas": lambda: scan(f"nmap -p {'1-65535,' * 2400}1 10.0.0.1", host(SSH)),
            "linha": lambda: scan(SV, "Not shown: " + "1 closed " * 100_000 + "\n", host(SSH)),
            "nome": lambda: scan(SV, "Nmap scan report for " + "a (" * 300_000 + "\n", host(SSH)),
            "abertas": lambda: scan(SV, host(*(f"{i}/tcp open x{i}" for i in range(1, 65536)))),
        }.items():
            with self.subTest(nome):
                inicio = time.monotonic()
                c = ds.comparar(um(), scan(SV, dia=21))
                ds.titulo(c), ds.resumo(c)
                self.assertLess(time.monotonic() - inicio, 8)

    def test_comando_grande_demais(self):
        self.assertEqual(scan("nmap " + "a" * 30_000, host(SSH)).comando, "")


class Relatorio(unittest.TestCase):
    """A comparação dentro da investigação e do arquivo salvo."""

    def setUp(self):
        self.c = ds.comparar(amostra("antes"), amostra("depois_rapido"))

    def test_item_da_investigacao(self):
        inv = inv_.Investigacao("Aula")
        item = inv.acrescentar_comparacao(self.c)
        self.assertEqual((inv.itens, inv.salvo), ([item], False))
        inv.anotar(item, "minha nota")
        inv.salvo = True
        igual = ds.comparar(amostra("antes"), amostra("depois_rapido"))
        self.assertIsNone(inv.acrescentar_comparacao(igual))
        self.assertTrue(inv.salvo)
        igual.mudancas.pop()  # o mesmo par, com outro resultado, troca
        self.assertIs(inv.acrescentar_comparacao(igual), item)
        self.assertEqual((item.nota, item.comparacao, inv.salvo), ("minha nota", igual, False))
        inv.acrescentar_comparacao(ds.comparar(amostra("antes"), amostra("depois")))
        self.assertEqual(len(inv.itens), 2)
        inv.tirar(item)
        self.assertEqual(len(inv.itens), 1)

    def test_nao_muda_as_conclusoes(self):
        sozinha, junto = com(base.META), com(base.META)
        junto.acrescentar_comparacao(self.c)
        for f in (inv_.maquinas, inv_.rede, inv_.tipos, inv_.etapas, inv_.mapa, inv_.positivos):
            self.assertEqual(f(junto), f(sozinha), f.__name__)
        self.assertEqual([a.titulo for a in inv_.achados(junto)], [a.titulo for a in inv_.achados(sozinha)])
        junto.anterior = reteste.Anterior("", "", "", "", "", 1, [reteste.Ponto(IP, "x", 1, "", "nmap x")])
        self.assertEqual(reteste.frase(junto), "1 falta conferir")

    def test_so_a_comparacao(self):
        inv = inv_.Investigacao("Aula")
        inv.acrescentar_comparacao(self.c)
        for formato in (".html", ".md", *([".pdf"] if TEM_PDF else [])):
            with self.subTest(formato):
                conteudo = arq.montar(inv, formato)
                self.assertGreater(len(conteudo), 1000)
                if formato == ".pdf":
                    continue
                texto = conteudo.decode()
                for trecho in (
                    "Comparação de scans",
                    "5 mudanças em 4 máquinas",
                    "172.30.0.40",
                    "25/12/2026",
                    "1.000 portas",
                ):
                    self.assertIn(trecho, texto)
                self.assertNotIn("Nada chamou a atenção", texto)
                self.assertIn("Parte não deu para confirmar.", texto)

    def test_ressalva_do_resumo(self):
        semv = ds.comparar(amostra("antes", "gnmap"), amostra("depois_semv", "gnmap"))
        igual = ds.comparar(amostra("antes"), amostra("antes"))
        for c, trecho in ((semv, "Os dois scans não foram iguais"), (igual, "Nada mudou. Os detalhes")):
            inv = inv_.Investigacao("Aula")
            inv.acrescentar_comparacao(c)
            self.assertIn(trecho, arq.montar(inv, ".md").decode())

    def test_sem_comparacao_nada_muda(self):
        self.assertNotIn("Comparação de scans", arq.montar(com(base.META), ".md").decode())

    def test_passa_pela_limpeza(self):
        self.c.mudancas = [
            Mudanca(ABRIU, "<script>x</script>", "| [a](http://x)", "80/tcp", "\u202e", "password=segredo123")
        ]
        self.c.avisos = ["<img src=x>"]
        inv = inv_.Investigacao("Aula")
        inv.acrescentar_comparacao(self.c)
        pagina, texto = (arq.montar(inv, f).decode() for f in (".html", ".md"))
        for ruim in ("<script", "<img", "segredo123", "\u202e"):
            self.assertNotIn(ruim, pagina)
            self.assertNotIn(ruim, texto.replace("\\<", ""))  # no Markdown, o sinal vai com uma barra
        self.assertNotIn("](http://x)", texto)

    def test_muitas_mudancas(self):
        self.c.mudancas = [Mudanca(ABRIU, IP, "x", f"{n}/tcp") for n in range(1, 1000)]
        inv = inv_.Investigacao("Aula")
        inv.acrescentar_comparacao(self.c)
        self.assertIn("Mostrei 300 de 999 mudanças.", arq.montar(inv, ".md").decode())


class Terminal(unittest.TestCase):
    """reconta --comparar antes.xml depois.xml."""

    def rodar(self, *argumentos):
        """(código, o que saiu, os erros)."""
        saida, erros = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(saida), contextlib.redirect_stderr(erros):
            codigo = linha.main(list(argumentos))
        return codigo, saida.getvalue(), erros.getvalue()

    def test_comparar(self):
        um, outro = (str(AMOSTRAS / f"scan_{x}.xml") for x in ("antes", "depois_rapido"))
        codigo, saida, _ = self.rodar("--comparar", um, outro)
        self.assertEqual(codigo, 0)
        for trecho in (
            "5 mudanças em 4 máquinas",
            "COMPARE COM CUIDADO",
            "    nmap -sV 172.30.0.1-60",
            "abriu: Porta 3306",
        ):
            self.assertIn(trecho, saida)
        self.assertNotIn("\x1b", saida)
        self.assertIn("nmap -sV -p 3306 172.30.0.11", self.rodar("--tudo", "--comparar", um, outro)[1])
        self.assertEqual(self.rodar("--comparar", um, um)[1].split("\n")[0], "Nada mudou")

    def test_erros(self):
        um = str(AMOSTRAS / "scan_antes.xml")
        for argumentos in ([], [um], [um, um, um]):
            codigo, saida, erros = self.rodar("--comparar", *argumentos)
            self.assertEqual((codigo, saida), (1, ""))
            self.assertIn("Escolha dois arquivos", erros)
        codigo, _, erros = self.rodar("--comparar", um, "nao-existe.xml")
        self.assertEqual((codigo, erros), (1, "nao-existe.xml: Não encontrei esse arquivo.\n"))

    def test_ajuda(self):
        self.assertIn("--comparar", linha.AJUDA)


class SegundaRevisao(unittest.TestCase):
    """Defeitos achados ao conferir as primeiras correções."""

    def xml(self, comando, *portas, dia=20, antes=""):
        """Scan do -oX. portas são (número, serviço, atributos do serviço)."""
        linhas = "".join(
            f'<port protocol="tcp" portid="{n}"><state state="open"/><service name="{s}" {resto}/></port>'
            for n, s, resto in portas
        )
        return ler(
            f'<?xml version="1.0"?>\n<nmaprun scanner="nmap" args="{comando}" start="1"'
            f' startstr="Sun Dec {dia} 10:00:00 2026" version="7.94">\n'
            f'<scaninfo type="syn" protocol="tcp" numservices="1001" services="1-1000,8080"/>\n{antes}'
            f'<host><status state="up"/><address addr="{IP}" addrtype="ipv4"/><ports>'
            f'<extraports state="closed" count="{1001 - len(portas)}"/>{linhas}</ports></host>\n'
            '<runstats><finished time="1" elapsed="1" exit="success"/><hosts up="1" down="0" total="1"/></runstats>\n</nmaprun>\n',
            "a.xml",
        )

    def test_palpite_do_nmap_nao_e_certeza(self):
        palpite, certo = 'method="table" conf="3"', 'product="nginx" method="probed" conf="10"'
        for opcao in ("-sV", "-sVC", "-sSV", "-A", "-AF"):
            with self.subTest(opcao):
                antes = self.xml(f"nmap {opcao} {IP}", (8080, "http-proxy", palpite))
                depois = self.xml(f"nmap {opcao} {IP}", (8080, "http", certo), dia=21)
                self.assertEqual(mudou(antes, depois)[0], [(INCERTA, "8080/tcp")])

    def test_xml_do_zenmap_tem_a_tela_dentro(self):
        tela = '<output type="interactive">\nStarting Nmap 7.94 at 2026-12-20\nNmap done: 1 IP</output>\n'
        self.assertEqual(len(self.xml(f"nmap {IP}", (22, "ssh", ""), antes=tela).maquinas), 1)

    def test_o_mesmo_nome_de_fora_nos_dois(self):
        comando = "nmap --exclude meupc 192.168.56.0/24"
        c = mudou(scan(comando, host(SSH)), scan(comando, host(SSH, ip="192.168.56.9"), dia=21))[0]
        self.assertEqual(c, [(NOVA, "192.168.56.9"), (SUMIU, IP)])

    def test_lista_de_portas_do_xml_vale_sozinha(self):
        comando = f"nmap café.lan {IP}"
        antes = self.xml(comando, (22, "ssh", ""), (8080, "http", ""))
        self.assertEqual(mudou(antes, self.xml(comando, (22, "ssh", ""), dia=21))[0], [(FECHOU, "8080/tcp")])

    def test_segredo_sem_aspas(self):
        for resto in (
            "--script-args password=Abc segredo.ghi 10.0.0.5",
            "--script-args pass=abc -xsegredo 10.0.0.5",
            "--data-string segredo 10.0.0.5",
            "--data 0xsegredo 10.0.0.5",
        ):
            with self.subTest(resto):
                limpo = comando_nmap.sem_senhas(f"nmap {resto}")
                self.assertNotIn("segredo", limpo)
                self.assertIn("10.0.0.5", limpo)
        limpo = comando_nmap.sem_senhas("nmap --script-args 'a=b c' -oN x.txt scanme.nmap.org")
        self.assertTrue(limpo.endswith("-oN x.txt scanme.nmap.org"), limpo)

    def test_refazer_nao_espalha_na_internet(self):
        for alvo, vale in (("0-255.0.0.5", False), ("8.8.8.0/24", True)):
            ip = "10.0.0.5" if not vale else "8.8.8.8"
            c = ds.comparar(scan(f"nmap {alvo}", host(SSH, ip=ip)), scan(SV, dia=21))
            self.assertEqual(c.refazer, f"nmap {alvo}" if vale else "")

    def test_outro_aparelho_nao_pede_para_ver_se_esta_ligado(self):
        self.assertIsNone(ds.proximo([Mudanca(INCERTA, IP, ds.OUTRO_APARELHO, "", "AA", "BB")]))


if __name__ == "__main__":
    unittest.main()
