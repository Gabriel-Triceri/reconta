"""Alvo fixo (0.23): o que dá para fixar, quando avisar e como trocar o alvo de um comando."""

import re
import time
import unittest
from unittest import mock

from base import META, explicar, ver  # prepara o caminho do código, por isso vem antes

# isort: split
import alvo_fixo as a
import montador

MEU, OUTRO = "192.168.56.101", "192.168.56.110"
SITE = f"whatweb http://{OUTRO}/a\nhttp://{OUTRO}/a [200 OK] Apache[2.4.49], IP[{OUTRO}]"
NOME = f"""nmap servidor.lan
Starting Nmap 7.94SVN ( https://nmap.org ) at 2026-12-24 20:11 UTC
Nmap scan report for servidor.lan ({MEU})
Other addresses for servidor.lan (not scanned): 192.168.56.102
80/tcp open http"""
TODOS = {"nmap", "whatweb", "rustscan", "httpx-toolkit"}


def fixavel(texto):
    """O que a resposta de um texto deixa fixar."""
    return a.fixavel(ver(texto)[0])


def diferente(texto, fixo=MEU):
    """A outra máquina do comando, se houver."""
    return a.diferente(fixo, ver(texto)[0])


class Fixavel(unittest.TestCase):
    """Só uma máquina, e só quando dá para ter certeza."""

    def test_uma_maquina(self):
        for texto, esperado in (
            (META, MEU),
            (f"nmap -sV {MEU}\n{META}", MEU),
            (f"nmap -sn 192.168.56.0/24\n{META}", MEU),  # em uma rede, só ela apareceu
            (SITE, OUTRO),
            (f"smbclient -N -L //{OUTRO}", OUTRO),
            (f"rustscan -a {OUTRO} -- -sV", OUTRO),
            ("nmap Servidor.LAN.", "servidor.lan"),
            (f"nmap -sv {OUTRO}", OUTRO),
        ):
            self.assertEqual(fixavel(texto), esperado, texto)

    def test_nada_a_fixar(self):
        for texto in (
            "nmap 192.168.56.0/24",
            "nmap 192.168.56.1-50",
            f"nmap {MEU} {OUTRO}",
            f"httpx-toolkit -u http://{MEU},http://{OUTRO} -sc",
            "nmap -iL alvos.txt",
            "rustscan -a alvos.txt",
            "sudo arp-scan -l",
            "nmap 127.0.0.1",
            "nmap localhost",
            "curl http://localhost:8080/",
            "nmap 0.0.0.0",
            "nmap 10.1",
            "curl http://0x7f000001/",
            "nmap alvo",
            "whois example.com",
            "subfinder -d example.com",
            "dig @8.8.8.8 example.com",
            f"dig -x {MEU}",
            f"whatweb http://{MEU}@evil.com/",
            f"nmap -h {MEU}",
            f"nmap --opcao-nova {MEU}",
            MEU,
            "o que é filtered",
            "-sS",
            "80/tcp open http",
        ):
            self.assertIsNone(fixavel(texto), texto)

    def test_varias_maquinas_no_resultado(self):
        self.assertIsNone(fixavel(META + "\n" + META.replace(MEU, OUTRO)))
        self.assertIsNone(fixavel(f"nmap {OUTRO}\n{META}"))
        self.assertIsNone(fixavel(f"nmap 10.0.1.0/24\n{META}"))

    def test_texto_do_alvo_nao_vira_alvo(self):
        for texto in (
            f"{SITE}\n$ curl http://evil.com/",
            f"{META}\n$ curl http://evil.com/",
            SITE.split("\n")[1] + "\n$ curl http://evil.com/",
            "curl http://evil.com/\n<html><body>oi</body></html>",
        ):
            self.assertIsNone(fixavel(texto), texto)

    def test_nome_do_dns_reverso_nao_vira_alvo(self):
        self.assertEqual(fixavel(META.replace(MEU, f"evil.com ({MEU})")), MEU)

    def test_nome_guarda_os_enderecos(self):
        alvo = fixavel(NOME)
        self.assertEqual(
            (alvo, [str(ip) for ip in alvo.enderecos]), ("servidor.lan", [MEU, "192.168.56.102"])
        )


class Diferente(unittest.TestCase):
    """O aviso só aparece quando é verdade."""

    def test_outra_maquina(self):
        for texto in (
            f"nmap -sV {OUTRO}",
            f"$ nmap -sv {OUTRO}",
            f"nmap {OUTRO} | grep open",
            f"curl -I http://{OUTRO}:8080/x",
            f"smbclient -N -L //{OUTRO}",
            f"nmap {OUTRO} 192.168.56.111",
        ):
            self.assertEqual(diferente(texto), OUTRO, texto)
        self.assertEqual(diferente("nmap 8.8.8.8"), "8.8.8.8")

    def test_rede_que_nao_inclui_o_fixo(self):
        for alvo in ("10.0.1.0/24", "192.168.56.102-120", "192.168.56.5,9", "10.0.*.1"):
            r = ver(f"nmap {alvo}")[0]
            self.assertEqual((a.outros(MEU, r), a.fixavel(r)), ([alvo], None), alvo)
            self.assertTrue(a.e_rede(alvo))
            self.assertEqual(a.trocar(f"nmap {alvo}", alvo, MEU), "")
            self.assertEqual(a.outros("servidor.lan", r), [])
            self.assertEqual(a.outros("2001:db8::1", r), [])
        for texto in (
            "sudo masscan 10.0.0.6-10.0.0.20 -p80",
            f"rustscan -a{OUTRO}",
            f"sudo masscan -p80 --range {OUTRO}",
            f"sudo masscan -p80 --range={OUTRO}",
        ):
            self.assertTrue(diferente(texto), texto)
        for texto in (
            "nmap 192.168.56.100-110",
            "nmap 192.168.*.101",
            "nmap 192.168.0.0/16",
            "nmap 0.0.0.0/0",
            "nmap 192.168.56.5,101",
            "sudo masscan 192.168.56.1-192.168.56.200 -p80",
            f"rustscan -a{MEU}",
            "nmap 127.0.0.0/8",
            "nmap 10.0.0.20-6",
            "nmap 10.0.001.0/24",
            f"nmap 10.0.1.0/24 {MEU}",
        ):
            self.assertIsNone(diferente(texto), texto)

    def test_varios_alvos(self):
        self.assertEqual(
            a.outros(MEU, ver("nmap 10.0.0.9 10.0.0.8 10.0.1.0/24")[0]),
            ["10.0.0.9", "10.0.0.8", "10.0.1.0/24"],
        )

    def test_o_mesmo_alvo_ou_sem_certeza(self):
        for texto in (
            f"nmap {MEU}",
            f"nmap {MEU}/32",
            f"nmap ::ffff:{MEU}",
            f"whatweb http://{MEU}:8080/x",
            f"smbclient -N -L //{MEU}",
            "nmap 192.168.56.0/24",
            "nmap 192.168.56.1-200",
            f"nmap {OUTRO} {MEU}",
            f"nmap {OUTRO} 192.168.56.0/24",
            f"nmap {OUTRO}\nnmap {MEU}",
            "nmap servidor.lan",  # pode ser o nome dela
            f"nmap {OUTRO} servidor.lan",
            "nmap -6 fe80::1",  # a mesma máquina pode ter os dois
            "nmap 192.168.056.110",
            "nmap -iL alvos.txt",
            "nmap 192.168.56.300",
            "whois example.com",
            f"dig @{OUTRO} example.com",
            f"nmap --opcao-nova {OUTRO}",
            f"nmap -h {OUTRO}",
            "nmap",
            OUTRO,
        ):
            self.assertIsNone(diferente(texto), texto)

    def test_resultado_de_outra_maquina_nao_e_erro(self):
        self.assertIsNone(diferente(META, OUTRO))
        self.assertIsNone(diferente(SITE))

    def test_nomes(self):
        for texto in ("nmap SERVIDOR.lan.", "nmap www.servidor.lan", "nmap servidor", f"nmap {OUTRO}"):
            self.assertIsNone(diferente(texto, a.Alvo("servidor.lan")), texto)
        self.assertEqual(diferente("nmap outro.lan", "servidor.lan"), "outro.lan")
        self.assertTrue(a.sao_nomes("servidor.lan", "outro.lan"))
        self.assertFalse(a.sao_nomes("servidor.lan", OUTRO))

    def test_nome_com_endereco_conhecido(self):
        alvo = fixavel(NOME)
        self.assertEqual(diferente(f"nmap {OUTRO}", alvo), OUTRO)
        self.assertIsNone(diferente("nmap 192.168.56.102", alvo))
        self.assertIsNone(diferente("nmap -6 2001:db8::1", alvo))

    def test_ipv6(self):
        self.assertEqual(diferente("nmap -6 2001:db8::2", "2001:db8::1"), "2001:db8::2")
        self.assertIsNone(diferente("nmap -6 2001:DB8:0::1", "2001:db8::1"))
        self.assertIsNone(diferente("nmap -6 fe80::2", "2001:db8::1"))  # endereço só da rede local


class Listas(unittest.TestCase):
    """Alvos separados por vírgula: o meu pode ser qualquer um deles."""

    def test_o_meu_esta_na_lista(self):
        for texto in (
            f"sudo masscan 10.0.1.0/24,{MEU}/24 -p80",
            f"masscan --range 10.0.1.0/24,{MEU} -p80",
            f"rustscan -a10.0.1.0/24,{MEU}/24",
            f"nmap {MEU},110",
        ):
            self.assertIsNone(diferente(texto), texto)

    def test_o_meu_nao_esta(self):
        for texto in ("masscan 10.0.0.9/32,10.0.0.8/32 -p80", "httpx -u http://10.0.0.9/,http://10.0.0.8/"):
            r = explicar(texto)
            self.assertEqual(a.outros(a.Alvo(MEU), r), ["10.0.0.9", "10.0.0.8"], texto)
            self.assertIsNone(a.fixavel(r), texto)


class Trocar(unittest.TestCase):
    """Só o alvo muda, e o resultado é seguro de colar."""

    def test_troca_so_o_alvo(self):
        for comando in (
            "nmap -sV {}",
            "sudo nmap -p- {}",
            "nmap -e eth0 -T4 --script http-title,smb-os-discovery {} -sV",
            "nmap -vv --min-rate 1000 {}",
            "nmap -sC -A -p T:80,443 --top-ports 100 {}",
            "nmap {}/32",
            "nmap  -sV   {}",
            "timeout 60 nmap {}",
            "whatweb http://{}:8080/a/b",
            "whatweb {}:80",
            "curl -sIL -m 10 https://{}/a",
            "httpx-toolkit -u http://{} -sc",
            "rustscan -a {} -p 80 -- -sV",
            "smbclient -NL {}",
            "smbclient -N -L //{}",
            "enum4linux-ng -A {}",
            "snmpwalk -v2c -c public {} 1.3.6.1.2.1.1",
            "sslscan {}:8443",
            "sudo masscan {} -p80 --rate 1000",
        ):
            self.assertEqual(a.trocar(comando.format(OUTRO), OUTRO, MEU), comando.format(MEU))

    def test_na_duvida_nao_troca(self):
        for comando in (
            f"nmap -sv {OUTRO}",
            f"nmap {OUTRO} 192.168.56.111",
            f"nmap {OUTRO} {OUTRO}",
            f"nmap {OUTRO} | tee a",
            f"nmap {OUTRO}; id",
            f"nmap {OUTRO} && id",
            f"nmap {OUTRO} > a",
            f"nmap $(id) {OUTRO}",
            f"nmap `id` {OUTRO}",
            f"nmap $X {OUTRO}",
            f"nmap {OUTRO}\nid",
            f"nmap '{OUTRO}'",
            f'nmap "{OUTRO}',
            f"nmap {OUTRO} # {OUTRO}",
            f"LD_PRELOAD=/tmp/x nmap {OUTRO}",
            f"/tmp/nmap {OUTRO}",
            f"nmap --opcao-nova {OUTRO}",
            f"nmap -iL {OUTRO}",
            f"nmap 192.168.56.0/24 --exclude {OUTRO}",
            f"nmap --exclude {MEU} {OUTRO}",
            f"nmap --script vuln {OUTRO}",
            f"nmap -D {OUTRO} {OUTRO}",
            f"nmap -S {OUTRO} {OUTRO}",
            f"smbclient //{OUTRO}/publico -N -I {OUTRO}",
            f"nmap -oN saida {OUTRO}",
            f"nmap -oA {OUTRO} {OUTRO}",
            f"nmap --script-args http.host={OUTRO} {OUTRO}",
            f"nmap --script smb-enum-shares --script-args=smbuser=ana {OUTRO}",
            f"nmap --script http-* {OUTRO}",
            f"nmap --script /tmp/a.nse {OUTRO}",
            f"nmap --script http-title,smb-brute {OUTRO}",
            f"nmap -T0 {OUTRO}",
            f"nmap --script safe {OUTRO}",
            f"nmap --script smb-enum-shares {OUTRO}",
            f"nmap --min-rate 1000000 {OUTRO}",
            f"sudo masscan {OUTRO} -p80 --rate 10000000",
            f"httpx-toolkit -u http://{OUTRO}/,http://192.168.56.111/",
            f"rustscan -a {OUTRO} -- --script ssh-brute",
            f"rustscan -a {OUTRO} --scripts custom",
            f"whatweb http://{OUTRO} --log-json=a.json",
            f"whatweb http://{OUTRO}/{OUTRO}",
            f"curl -o a.html http://{OUTRO}",
            f"curl -x http://{OUTRO}:80 http://{OUTRO}",
            f"curl -e http://{OUTRO} http://{OUTRO}",
            f"curl -u ana http://{OUTRO}",
            f"curl -b id=1 http://{OUTRO}",
            f"curl -A Googlebot http://{OUTRO}",
            f"curl http://{OUTRO}/../../etc/passwd",
            f"httpx-toolkit -u http://{OUTRO} -http-proxy http://{OUTRO}:80",
            f"smbclient //{OUTRO}/publico -N",
            f"smbclient -L //{OUTRO} -U ana",
            f"snmpwalk -v2c -c segredo {OUTRO}",
            f"enum4linux -u ana -p abc {OUTRO}",
            f"enum4linux -A {OUTRO}",
            f"enum4linux-ng -A {OUTRO} -oA a",
            f"sudo masscan {OUTRO} -p80 -oL a",
            f"curl -H Host:{OUTRO} http://{OUTRO}",
            f"curl -X DELETE http://{OUTRO}/a",
            f"curl http://{OUTRO}/?a=1",
            f"rustscan -a {OUTRO} -- -sV 192.168.56.111",
            f"dig -x {OUTRO}",
            f"echo {OUTRO}",
            OUTRO,
            "",
        ):
            self.assertEqual(a.trocar(comando, OUTRO, MEU), "", comando)

    def test_so_scripts_conhecidos(self):
        for script in (
            "smb-brute",
            "vuln",
            "all",
            "smb-vuln-ms17-010",
            "http-slowloris",
            "auth",
            "brute",
            "http-put",
        ):
            for comando in (f"nmap --script {script} {OUTRO}", f"nmap --script={script} {OUTRO}"):
                self.assertEqual(a.trocar(comando, OUTRO, MEU), "", comando)
        for script in sorted(a.SCRIPTS):
            self.assertTrue(a.trocar(f"nmap --script {script} {OUTRO}", OUTRO, MEU), script)
            self.assertNotRegex(script, "brute|vuln|dos|exploit|backdoor")

    def test_nada_do_host_antigo_sobra(self):
        self.assertEqual(a.trocar("whatweb http://outro.lan/OUTRO.lan", "outro.lan", MEU), "")
        self.assertEqual(a.trocar("nmap 10.0.0.9", "10.0.0.9", "10.0.0.90"), "nmap 10.0.0.90")

    def test_opcoes_aceitas_existem(self):
        for nome, opcoes in a.ACEITA.items():
            if nome != "nmap":
                self.assertLessEqual(set(opcoes), set(a.FERRAMENTAS[nome]["opcoes"]), nome)
        faladas = {n for n, f in a.FERRAMENTAS.items() if f.get("alvo", "rede") in ("rede", "site")}
        self.assertEqual(set(a.ACEITA), faladas)

    def test_alvo_estranho_nao_entra(self):
        for fixo in ("", "a;id", "$(id)", "-oN", "a b", "10.0.0.0/24", "x\nid", "fe80::1", "fe80::1%eth0"):
            self.assertEqual(a.trocar(f"nmap {OUTRO}", OUTRO, fixo), "", fixo)

    def test_nomes_e_ipv6(self):
        self.assertEqual(
            a.trocar("curl -I https://outro.lan:8443/a", "outro.lan", MEU), f"curl -I https://{MEU}:8443/a"
        )
        self.assertEqual(a.trocar("nmap Outro.lan.", "outro.lan", "servidor.lan"), "nmap servidor.lan")
        self.assertEqual(a.trocar("nmap -6 2001:db8::2", "2001:db8::2", "2001:db8::1"), "nmap -6 2001:db8::1")
        self.assertEqual(a.trocar(f"nmap {OUTRO}/32", OUTRO, "servidor.lan"), "")
        self.assertEqual(a.trocar(f"sudo masscan {OUTRO} -p80", OUTRO, "servidor.lan"), "")  # só aceita IP

    def test_comando_da_selecao(self):
        for texto, esperado in (
            (f"┌──(kali㉿kali)-[~]\n└─$ nmap {OUTRO}\n", f"nmap {OUTRO}"),
            (f"nmap -sV\\\n  {OUTRO}", f"nmap -sV {OUTRO}"),
            (f"nmap {OUTRO}\nnmap {MEU}", ""),
            ("bom dia", ""),
            ("", ""),
        ):
            self.assertEqual(a.comando_de(texto), esperado)

    def test_texto_enorme_nao_trava(self):
        inicio = time.monotonic()
        for mau in ("a" * 200_000, "a." * 100_000, "a-" * 100_000, "http://" + "[" * 100_000, ":" * 100_000):
            a.trocar(f"nmap {mau}", mau, mau)
            a.publico(mau)
            self.assertIsNone(fixavel(f"nmap {mau}"))
        self.assertLess(time.monotonic() - inicio, 5)


class Comandos(unittest.TestCase):
    """Os comandos prontos da tela inicial."""

    def prontos(self, fixo, *instalados):
        with mock.patch("montador.instalado", set(instalados).__contains__):
            return a.comandos(fixo)

    def test_os_tres_do_desenho(self):
        esperado = [
            ("Portas abertas", f"nmap {MEU}", "ativo"),
            ("Programas e versões", f"nmap -sV {MEU}", "ativo"),
            ("Tecnologias do site", f"whatweb http://{MEU}", "leve"),
        ]
        self.assertEqual(self.prontos(MEU, *TODOS), esperado)

    def test_so_o_que_esta_instalado(self):
        self.assertEqual(self.prontos(MEU), [])
        self.assertEqual([c for _, c, _ in self.prontos(MEU, "whatweb")], [f"whatweb http://{MEU}"])
        self.assertEqual(self.prontos(MEU, "nmap")[2][1:], (f"nmap -sV -p 80 {MEU}", "ativo"))

    def test_todo_comando_e_aceito(self):
        for fixo in (MEU, "servidor.lan", "servidor", "example.com", "2001:db8::1"):
            for _, comando, nivel in self.prontos(fixo, *TODOS):
                r, titulos = ver(comando)
                self.assertNotRegex(titulos, "erro:|vazio:", comando)
                self.assertEqual((r["nivel"], a.fixavel(r)), (nivel, fixo), comando)
        self.assertEqual(len(self.prontos("2001:db8::1", *TODOS)), 2)

    def test_alvo_estranho(self):
        for fixo in ("$(id)", "a;b", "", "10.0.0.0/24", "-oN"):
            self.assertEqual(self.prontos(fixo, *TODOS), [], fixo)

    def test_publico(self):
        for fixo, esperado in (
            (MEU, False),
            ("8.8.8.8", True),
            ("example.com", True),
            ("servidor.lan", False),
        ):
            self.assertEqual(a.publico(fixo), esperado, fixo)

    def test_objetivos_existem_no_montador(self):
        nomes = {(t["id"], o["nome"]) for t in montador.ALVOS for o in t["objetivos"]}
        self.assertLessEqual({(tipo, nome) for _, tipo, nome in a.PRONTOS}, nomes)

    def test_montador_ja_vem_preenchido(self):
        self.assertEqual(montador.sugerir("maquina", "10.0.0.5", MEU), [MEU, "10.0.0.5"])
        self.assertEqual(montador.sugerir("site", "", MEU), [f"http://{MEU}"])
        self.assertEqual(montador.sugerir("maquina", "", "2001:db8::1"), [])
        self.assertEqual(montador.sugerir("dominio", "", "servidor.lan"), [])


class Seguro(unittest.TestCase):
    """O que for sugerido nunca tem nada que o terminal entenda de outro jeito."""

    def test_qualquer_pedaco_estranho(self):
        for mau in ";|&$`<>(){}\\\"'!*?~#%\n\t\r":
            for comando in (f"nmap -oN a{mau}b {OUTRO}", f"nmap {OUTRO}{mau}", f"curl http://{OUTRO}/{mau}a"):
                novo = a.trocar(comando, OUTRO, MEU)
                self.assertTrue(re.fullmatch(r"[\w .:,/+=-]*", novo) and mau not in novo, comando)


if __name__ == "__main__":
    unittest.main()
