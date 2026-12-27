"""O que já se sabe de um domínio antes do scan (0.30). As respostas são simuladas: nada usa a internet."""

import re
import unittest
from unittest import mock

import base  # noqa: F401  (prepara o caminho do código)
import curiosidades
import dominio
import ip_publico
import superficie
from motor import explicar

NOME = "example.com"
A = {
    NOME: ["104.16.1.7"],
    f"www.{NOME}": ["104.16.1.7"],
    f"portal.{NOME}": ["200.10.20.10"],
    f"dev.{NOME}": ["200.10.20.20"],
    f"loja.{NOME}": ["23.227.38.65"],
    f"aulas.{NOME}": ["3.5.140.2"],
    f"rede.{NOME}": ["10.0.0.9"],
}
APELIDOS = {
    f"loja.{NOME}": ["shops.myshopify.com."],
    f"blog.{NOME}": ["velho.herokuapp.com."],
    f"www.{NOME}": [f"{NOME}."],
}
OUTROS = {
    "NS": [(2, "ada.ns.cloudflare.com."), (2, "bob.ns.cloudflare.com.")],
    "TXT": [(16, "MS=ms1"), (16, "google-site-verification=x")],
}
EMPRESAS = {
    "104": "X - Cloudflare, Inc.",
    "200": "Escola Modelo",
    "23.": "Shopify",
    "3.5": "AMAZON-02 - Amazon",
}
CERTIFICADOS = ("www", "portal", "loja", "blog", "aulas", "rede")


class Internet:
    """Faz o papel das APIs. fora tem pedaços de endereços que não respondem."""

    def __init__(self, fora=(), coringa=(), outros=OUTROS):
        self.fora, self.coringa, self.outros, self.pedidos = fora, list(coringa), outros, []

    def __call__(self, url, espera=0):
        self.pedidos.append(url)
        if any(re.search(f, url) for f in self.fora):
            raise OSError("fora do ar")
        if "data.iana.org" in url:
            return {"services": [[["com"], ["https://rdap.teste/"]]]}
        if "rdap.teste" in url:
            evento = {"eventAction": "registration", "eventDate": "2016-03-08T00:00:00Z"}
            return {"events": [evento], "secureDNS": {"delegationSigned": False}}
        if "certspotter" in url:
            return [{"dns_names": [f"{n}.{NOME}" for n in CERTIFICADOS]}]
        if "dns.google" in url:
            nome, tipo = re.search(r"name=(.+)&type=(\w+)", url).groups()
            if tipo != "A":
                respostas = self.outros.get(tipo, []) if nome == NOME else []
                return {"Status": 0, "Answer": [{"type": t, "data": d} for t, d in respostas]}
            ips = A.get(nome, self.coringa)
            respostas = [{"type": 5, "data": a} for a in APELIDOS.get(nome, [])]
            respostas += [{"type": 1, "data": ip} for ip in ips]
            return {"Status": 0 if ips else 3, "Answer": respostas}
        ip = url.split("resource=")[1]
        return {"data": {"asns": [{"holder": EMPRESAS[ip[:3]]}], "resource": "x"}}


class Superficie(unittest.TestCase):
    """A lista de nomes, os endereços, os serviços e a conferência antes do scan."""

    def setUp(self):
        guardados = (dominio._memoria, curiosidades._memoria, ip_publico._memoria)
        for memoria in (*guardados, superficie._memoria, superficie._vistos):
            p = mock.patch.dict(memoria, clear=True)
            p.start()
            self.addCleanup(p.stop)

    def investigar(self, **internet):
        """Faz as mesmas consultas da tela, na mesma ordem."""
        self.internet = Internet(**internet)
        modulos = ("dominio", "curiosidades", "ip_publico", "superficie")
        trocas = [mock.patch(f"{m}.baixar", self.internet) for m in modulos]
        for t in trocas:
            t.start()
        try:
            r = {f: dominio.consultar(f, NOME) for f in dominio.FONTES}
            r["donos"] = dominio.donos(r["dns"])
            r["enderecos"] = superficie.enderecos(NOME, superficie.nomes(NOME, r))
            r["outros_donos"] = superficie.outros_donos(r)
        finally:
            for t in trocas:
                t.stop()
        return r

    def rodar(self, comando, *nomes):
        """Anota o resultado de uma ferramenta."""
        linhas = [f"$ {comando}"] if comando else []
        return superficie.anotar(explicar("\n".join([*linhas, *(f"{n}.{NOME}" for n in nomes)])))

    def test_junta_as_ferramentas_sem_repetir(self):
        self.assertEqual(self.rodar(f"subfinder -d {NOME}", "www", "dev", "DEV"), {NOME: 2})
        self.assertEqual(self.rodar(f"amass subs -names -d {NOME}", "dev", "vpn"), {NOME: 1})
        self.assertEqual(self.rodar(f"subfinder -d {NOME}", "www"), {NOME: 0})
        juntos = superficie.nomes(NOME, self.investigar())
        self.assertEqual(len(juntos), 8)
        self.assertEqual(juntos[f"dev.{NOME}"], ["amass", "subfinder"])
        self.assertEqual(juntos[f"www.{NOME}"], ["certificados", "subfinder"])
        self.assertEqual(next(iter(juntos)), f"www.{NOME}")
        self.assertEqual(superficie.por_fonte(juntos), {"certificados": 6, "subfinder": 2, "amass": 2})

    def test_lista_sem_o_comando(self):
        self.assertEqual(self.rodar("", "www", "dev", "mail"), {NOME: 3})
        self.assertEqual(superficie.nomes(NOME, {})[f"dev.{NOME}"], ["sua lista"])

    def test_o_que_nao_entra_na_lista(self):
        for texto in (
            f"$ nmap -sV {NOME}\nNmap scan report for intranet.{NOME} (192.0.2.1)\n22/tcp open ssh",
            f"$ dnsrecon -d {NOME}\n[*] A interno.{NOME} 10.0.0.1",
            "$ subfinder -d empresa.local\ndc01.empresa.local",
            f"$ subfinder -d {NOME}\nwww.example.org\n{NOME}",
        ):
            superficie.anotar(explicar(texto))
        self.assertEqual(superficie.anotados(NOME), 0, superficie._vistos)
        self.assertFalse([d for d in superficie._vistos if d.endswith("local")])

    def test_limite_de_nomes(self):
        self.rodar(f"subfinder -d {NOME}", *(f"n{i}" for i in range(superficie.MAX_GUARDADOS + 50)))
        self.assertEqual(superficie.anotados(NOME), superficie.MAX_GUARDADOS)
        r = self.investigar()
        self.assertEqual(len(r["enderecos"]["nomes"]), superficie.MAX_CONSULTAS)
        com, sem, sem_consulta = superficie.separar(NOME, r)
        self.assertEqual(len(com) + len(sem), superficie.MAX_CONSULTAS)
        self.assertEqual(len(sem_consulta), superficie.MAX_GUARDADOS + 6 - superficie.MAX_CONSULTAS)

    def test_com_e_sem_endereco(self):
        com, sem, sem_consulta = superficie.separar(NOME, self.investigar())
        self.assertIn(f"portal.{NOME}", com)
        self.assertEqual((sem, sem_consulta), ([f"blog.{NOME}"], []))

    def test_coringa(self):
        r = self.investigar(coringa=["203.0.113.5"])
        self.assertEqual(r["enderecos"]["coringa"], ["203.0.113.5"])
        self.assertTrue(superficie.so_coringa(f"blog.{NOME}", r))
        self.assertFalse(superficie.so_coringa(f"portal.{NOME}", r))
        self.assertEqual(self.investigar()["enderecos"]["coringa"], [])

    def test_ip_interno_nao_sai_e_nao_entra_no_scan(self):
        r = self.investigar()
        self.assertFalse([u for u in self.internet.pedidos if "10.0.0.9" in u])
        self.assertEqual(superficie.alvos(NOME, r)["interno"][0][0], "10.0.0.9")
        self.assertNotIn("10.0.0.9", superficie.comando(NOME, r))

    def test_separa_o_que_e_de_outra_empresa(self):
        self.rodar(f"subfinder -d {NOME}", "dev")
        r = self.investigar()
        grupos = {g: [ip for ip, _, _ in lista] for g, lista in superficie.alvos(NOME, r).items()}
        self.assertEqual(sorted(grupos["fora"]), ["104.16.1.7", "23.227.38.65"])
        self.assertEqual(grupos["confirme"], ["3.5.140.2"])
        self.assertEqual(sorted(grupos["pode"]), ["200.10.20.10", "200.10.20.20"])
        self.assertNotIn("..", superficie.antes_do_scan(NOME, r)[3].texto)
        comando = superficie.comando(NOME, r)
        self.assertEqual(sorted(comando.split()[2:]), ["200.10.20.10", "200.10.20.20"])
        self.assertFalse([b for b in explicar(comando)["blocos"] if b["tipo"] == "erro"])

    def test_sem_dono_conhecido_nao_entra_no_scan(self):
        r = self.investigar(fora=["ripe.net"])
        self.assertIsNone(superficie.comando(NOME, r))
        item = superficie.antes_do_scan(NOME, r)[2]
        self.assertEqual(item.estado, "falta")
        self.assertIn("Sem empresa conhecida", item.texto)

    def test_o_que_falta_antes_do_scan(self):
        estados = [i.estado for i in superficie.antes_do_scan(NOME, self.investigar())]
        self.assertEqual(estados, ["ok", "falta", "ok", "falta"])  # só certificados, e há terceiros
        self.rodar(f"subfinder -d {NOME}", "dev")
        self.assertEqual(superficie.antes_do_scan(NOME, self.investigar())[1].estado, "ok")
        self.assertEqual({i.estado for i in superficie.antes_do_scan(NOME, {})}, {"esperando"})

    def test_servicos_de_fora(self):
        servicos = superficie.servicos(NOME, self.investigar())
        self.assertEqual(
            sorted(servicos), [(f"blog.{NOME}", "Heroku", False), (f"loja.{NOME}", "Shopify", True)]
        )

    def test_quem_cuida_do_dns(self):
        for servidor, esperado in {
            "ada.ns.cloudflare.com": "Cloudflare",
            "ns-1.awsdns-02.org": "Amazon Route 53",
            f"ns1.{NOME}": "o próprio domínio",
            "ns1.falsocloudflare.com": "falsocloudflare.com",
        }.items():
            self.assertEqual(superficie.quem_cuida_do_dns(NOME, {"ns": [servidor]}), esperado)
        self.assertIsNone(superficie.quem_cuida_do_dns(NOME, {}))

    def test_certificados_e_contas(self):
        dns = self.investigar()["dns"]
        self.assertIn("sem regra", superficie.quem_emite(dns)[0])
        self.assertEqual(superficie.contas(dns), ["Google", "Microsoft 365"])
        dominio._memoria.clear()
        regras = [(257, '0 issue "letsencrypt.org; x=1"'), (257, '0 iodef "mailto:a@example.com"')]
        dns = self.investigar(outros={"CAA": regras})["dns"]
        self.assertEqual(dns["caa"], ["letsencrypt.org"])
        self.assertIn("letsencrypt.org.", superficie.quem_emite(dns)[1])
        self.assertIn("ninguém", superficie.quem_emite({"caa": [""]})[1])
        self.assertIsNone(superficie.quem_emite({"caa": None}))

    def test_falha_no_dns_extra_nao_derruba_a_ficha(self):
        r = self.investigar(fora=["type=NS"])
        self.assertIsNone(r["dns"]["ns"])
        self.assertEqual(dominio.falhas(r), [])

    def test_so_os_enderecos_falham(self):
        r = {**self.investigar(), "enderecos": dominio.FALHOU}
        self.assertEqual(superficie.falhas(r), ["enderecos"])
        self.assertEqual(superficie.servicos(NOME, r), [])
        self.assertIn("Não consegui buscar o endereço dos nomes", superficie.ficha(NOME, r))
        with mock.patch("superficie.baixar", side_effect=OSError):
            superficie._memoria.clear()
            self.assertEqual(superficie.enderecos(NOME, {f"www.{NOME}": []}), dominio.FALHOU)

    def test_tudo_fora_do_ar(self):
        r = self.investigar(fora=["http"])
        self.assertIsNone(superficie.comando(NOME, r))
        superficie.ficha(NOME, r)
        superficie.antes_do_scan(NOME, r)

    def test_texto_da_ficha(self):
        self.rodar(f"subfinder -d {NOME}", "dev")
        texto = superficie.ficha(NOME, self.investigar())
        for trecho in (
            "DNS: Cloudflare",
            f"dev.{NOME} (achado por subfinder)",
            f"blog.{NOME} usa Heroku, mas o destino não existe mais",
            "De outra empresa: 104.16.1.7 (Cloudflare, Inc.)",
            "Confirmar com o cliente: 3.5.140.2",
        ):
            self.assertIn(trecho, texto)
        self.assertTrue(texto.split("\n")[-1].startswith("Fontes: "))


if __name__ == "__main__":
    unittest.main()
