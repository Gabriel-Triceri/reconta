"""Ver por serviço (0.23): agrupar as portas abertas e montar o comando para olhar todas as máquinas."""

import time
import unittest
from pathlib import Path

import base
import por_servico
import scan_salvo
from por_servico import Maquina, Servico, agrupar, comando, comando_do_resultado
from sugestoes import COMANDO

A, B, C = "192.168.56.101", "192.168.56.102", "192.168.56.110"
AMOSTRAS = Path(__file__).parent / "amostras"
COM_SV = "PORT STATE SERVICE VERSION\n"


def scan(maquinas, sv=True):
    """Resultado do nmap com {endereço: [linhas de porta]}."""
    topo = COM_SV if sv else "PORT STATE SERVICE\n"
    return "\n".join(f"Nmap scan report for {m}\n{topo}" + "\n".join(p) for m, p in maquinas.items())


def ver(maquinas, sv=True, antes=""):
    """{nome do serviço: Servico} de um resultado de exemplo."""
    return {s.nome: s for s in agrupar(base.explicar(antes + scan(maquinas, sv), base.LAB))}


def smb(*versoes):
    """As máquinas marcadas como mais antigas quando cada uma tem um destes programas."""
    maquinas = {f"10.0.0.{i}": [f"445/tcp open netbios-ssn {v}".strip()] for i, v in enumerate(versoes, 1)}
    return [m.programa for m in ver(maquinas)["SMB"].maquinas if m.antiga]


def servico(*maquinas, nome="SMB"):
    """Serviço com (endereço, porta) ou (endereço, porta, programa)."""
    return Servico(nome, maquinas=[Maquina(*m) for m in maquinas])


class Agrupar(unittest.TestCase):
    """De máquinas com portas para serviços com máquinas."""

    def test_desenho(self):
        r = base.explicar(
            scan(
                {
                    A: [
                        "22/tcp open ssh",
                        "80/tcp open http",
                        "445/tcp open netbios-ssn Samba smbd 4.17.12-Debian",
                    ],
                    B: ["22/tcp open ssh", "445/tcp open netbios-ssn Samba smbd 4.7.6-Ubuntu"],
                    "192.168.56.105": ["80/tcp open http", "9100/tcp open jetdirect"],
                    C: ["445/tcp open microsoft-ds"],
                }
            ),
            base.LAB,
        )
        servicos = agrupar(r)
        self.assertEqual([s.nome for s in servicos], ["SMB", "SSH", "Site", "Impressora"])
        self.assertEqual([s.cuidado for s in servicos], [True, False, False, False])
        self.assertEqual(
            [(m.endereco, m.programa, m.antiga) for m in servicos[0].maquinas],
            [(A, "Samba 4.17.12", False), (B, "Samba 4.7.6", True), (C, "", False)],
        )
        self.assertEqual(
            comando_do_resultado(r, servicos[0]), "nmap -sV --version-all -p 445 192.168.56.101,102,110"
        )

    def test_uma_maquina_nao_agrupa(self):
        self.assertEqual(agrupar(base.explicar(base.META, base.LAB)), [])
        self.assertEqual(ver({A: ["22/tcp open ssh"], f"srv.lab ({A})": ["80/tcp open http"]}), {})

    def test_familias(self):
        s = ver(
            {
                A: [
                    "80/tcp open http",
                    "443/tcp open ssl/http",
                    "8080/tcp open http-proxy",
                    "8443/tcp open https",
                ],
                B: ["139/tcp open netbios-ssn", "445/tcp open microsoft-ds"],
            }
        )
        self.assertEqual(set(s), {"Site", "Site ou proxy", "SMB"})
        self.assertEqual([m.porta for m in s["SMB"].maquinas], ["139/tcp", "445/tcp"])
        self.assertEqual(s["SMB"].enderecos, [B])

    def test_so_portas_abertas(self):
        s = ver(
            {
                A: ["161/udp open|filtered snmp", "22/tcp filtered ssh"],
                B: ["53/udp open domain", "80/tcp closed http"],
            }
        )
        self.assertEqual(list(s), ["DNS"])

    def test_mesma_maquina_em_dois_resultados(self):
        cmd = "$ nmap 192.168.56.0/24\n"
        texto = scan(
            {A: ["445/tcp open netbios-ssn Samba smbd 4.7.6-Ubuntu"], B: ["445/tcp open microsoft-ds"]}
        )
        depois = "\n" + cmd + scan({f"srv ({A})": ["445/tcp open microsoft-ds"]}, sv=False)
        maquinas = agrupar(base.explicar(cmd + texto + depois, base.LAB))[0].maquinas
        self.assertEqual([(m.endereco, m.programa) for m in maquinas], [(A, "Samba 4.7.6"), (B, "")])

    def test_a_porta_que_fechou_depois_sai(self):
        cmd = "$ nmap 192.168.56.0/24\n"
        texto = cmd + scan({A: ["21/tcp open ftp"], B: ["22/tcp open ssh"]}) + "\n"
        r = base.explicar(texto + cmd + scan({A: ["21/tcp closed ftp"]}), base.LAB)
        self.assertEqual([s.nome for s in agrupar(r)], ["SSH"])

    def test_ipv6_escrito_de_dois_jeitos(self):
        portas = ["22/tcp open ssh"]
        self.assertEqual(ver({"2001:db8::1": portas, "2001:0db8:0::1": portas}), {})

    def test_palpite(self):
        maquinas = {A: ["445/tcp open microsoft-ds"], B: ["445/tcp open microsoft-ds"]}
        self.assertTrue(all(m.palpite for m in ver(maquinas, sv=False)["SMB"].maquinas))
        self.assertFalse(any(m.palpite for m in ver(maquinas)["SMB"].maquinas))
        maquinas[B] = ["445/tcp open microsoft-ds?"]
        self.assertEqual([m.palpite for m in ver(maquinas)["SMB"].maquinas], [False, True])

    def test_desconhecidos_no_fim(self):
        s = ver(
            {
                A: ["1/tcp open tcpwrapped", "2/tcp open unknown", "6667/tcp open irc"],
                B: ["1/tcp open tcpwrapped", "2/tcp open unknown"],
            }
        )
        self.assertEqual(list(s), ["irc", "Não revelou o serviço", "Não identificado"])
        self.assertEqual(comando(s["Não revelou o serviço"]), "")

    def test_porta_sem_a_linha_da_maquina_fica_de_fora(self):
        s = ver({A: ["22/tcp open ssh"], B: ["22/tcp open ssh"]}, antes="22/tcp open ssh\n")
        self.assertEqual(s["SSH"].enderecos, [A, B])

    def test_nome_forjado_nao_vira_maquina(self):
        s = ver(
            {A: ["22/tcp open ssh"], B: ["22/tcp open ssh"], "x (8.8.8.8) (1.2.3.4)": ["22/tcp open ssh"]}
        )
        self.assertEqual(s["SSH"].enderecos, [A, B])

    def test_nome_de_servico_estranho(self):
        s = ver({A: ["99/tcp open <b>$(id)</b>"], B: ["99/tcp open " + "a" * 500]})
        self.assertEqual(list(s), ["Não identificado"])

    def test_amostras_reais(self):
        for nome in ("scan_antes", "scan_depois", "scan_depois_rapido"):
            grupos = []
            for fim in ("xml", "nmap"):
                r = base.explicar(scan_salvo.abrir(AMOSTRAS / f"{nome}.{fim}"), base.LAB)
                grupos.append([(s.nome, s.enderecos, comando_do_resultado(r, s)) for s in agrupar(r)])
            self.assertTrue(grupos[0])
            self.assertEqual(*grupos)

    def test_a_mesma_maquina_escrita_de_outro_jeito(self):
        portas = ["22/tcp open ssh"]
        for um, outro in (
            ("SRV.lab", "srv.lab."),
            ("::ffff:10.0.0.5", "10.0.0.5"),
            ("Srv.lab", "srv.lab (10.0.0.5)"),
        ):
            with self.subTest(um):
                self.assertEqual(ver({um: portas, outro: portas}), {})
                self.assertEqual(len(ver({um: portas, outro: portas, A: portas})["SSH"].enderecos), 2)

    def test_nome_com_dois_ips_nao_e_mais_uma_maquina(self):
        portas = ["22/tcp open ssh"]
        s = ver({"srv.lab (10.0.0.5)": portas, "srv.lab (10.0.0.6)": portas, "srv.lab": portas})
        self.assertEqual(s["SSH"].enderecos, ["10.0.0.5", "10.0.0.6"])

    def test_versao_do_protocolo_nao_e_programa(self):
        rpc = ["111/tcp open rpcbind 2-4 (RPC #100000)", "3306/tcp open mysql (unauthorized)"]
        s = ver({A: rpc, B: rpc})
        self.assertEqual([(m.programa, m.protocolo) for m in s["RPC do Unix"].maquinas], [("", "2-4")] * 2)
        self.assertEqual(comando(s["RPC do Unix"]), "")
        self.assertEqual([(m.programa, m.protocolo) for m in s["MySQL"].maquinas], [("", "")] * 2)

    def test_servicos_que_parecem_outros(self):
        s = ver(
            {
                A: [
                    "23/tcp open telnet",
                    "992/tcp open ssl/telnet",
                    "990/tcp open ssl/ftp",
                    "3128/tcp open http-proxy Squid http proxy 4.10",
                    "5985/tcp open http Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)",
                    "32803/tcp open nlockmgr 1-4 (RPC #100021)",
                ],
                B: ["80/tcp open http Microsoft HTTPAPI httpd 2.0", "5985/tcp open http nginx 1.18.0"],
            }
        )
        nomes = {"Telnet", "Telnet com TLS", "FTP com TLS", "Site ou proxy", "WinRM", "Apoio ao NFS", "Site"}
        self.assertEqual(set(s), nomes)
        self.assertEqual(s["Site"].enderecos, [B])
        self.assertTrue(s["WinRM"].maquinas[0].palpite)
        self.assertNotIn("sem criptografia", s["Telnet com TLS"].para_que)

    def test_todo_apelido_tem_uma_familia_so(self):
        apelidos = [
            a for f in por_servico.DADOS["familias"] for lista in f["servicos"].values() for a in lista
        ]
        self.assertEqual(len(apelidos), len(set(apelidos)))

    def test_trezentas_maquinas_e_versoes_diferentes(self):
        maquinas = {
            f"10.0.{i // 250}.{i % 250 + 1}": [f"80/tcp open http nginx 1.18.{i}"] for i in range(3000)
        }
        r = base.explicar(scan(maquinas)[:190_000], base.LAB)
        comeco = time.monotonic()
        s = agrupar(r)[0]
        self.assertLess(time.monotonic() - comeco, 2)
        self.assertGreater(len(s.maquinas), 1000)
        self.assertEqual([m.programa for m in s.maquinas if m.antiga], ["nginx 1.18.0"])


class MaisAntiga(unittest.TestCase):
    """A etiqueta só aparece quando a comparação é certa."""

    def test_compara_como_numero(self):
        self.assertEqual(smb("Samba smbd 4.17.12-Debian", "Samba smbd 4.7.6-Ubuntu"), ["Samba 4.7.6"])

    def test_sem_etiqueta(self):
        for versoes in (
            ("Samba smbd 4.7.6-Ubuntu", "Samba smbd 4.7.6-Debian"),  # a mesma versão
            ("Samba smbd 4.7.6", "Samba smbd 3.X - 4.X (workgroup: A)"),
            ("Samba smbd 4.7.6", ""),
            ("Samba smbd 4.7.6", "Microsoft Windows 7"),
            ("OpenSSH 9.6", "OpenSSH 9.6p1"),
            ("OpenSSH 9.3p1", "OpenSSH 9.3p2"),
            ("Apache httpd 2.4", "Apache httpd 2.4.62"),
            ("Apache httpd 2.0.50 - 2.0.54", "Apache httpd 2.4.62"),
            ("vsftpd 2.0.8 or later", "vsftpd 3.0.3"),
            ("nginx 1.18.0", "Apache httpd 2.4.62"),
            ("Outro (nginx 1.2.0)", "nginx 1.18.0"),
        ):
            with self.subTest(versoes):
                self.assertEqual(smb(*versoes), [])

    def test_empate_na_menor(self):
        self.assertEqual(len(smb("OpenSSH 8.4p1", "OpenSSH 8.4p1 Debian 5", "OpenSSH 10.0p2")), 2)

    def test_duvida_so_atrapalha_se_for_com_a_menor(self):
        self.assertEqual(smb("OpenSSH 8.4p1", "OpenSSH 9.6", "OpenSSH 9.6p1"), ["OpenSSH 8.4p1"])


class Comando(unittest.TestCase):
    """O comando pode ser colado sem susto e não sai das máquinas do resultado."""

    def test_alvos(self):
        for alvos, esperado in (
            ((A,), A),
            ((C, A, B), "192.168.56.101,102,110"),
            ((A, "10.0.0.5"), "10.0.0.5 192.168.56.101"),
            (("2001:db8::2", "2001:db8::1"), None),
        ):
            pronto = comando(servico(*((a, "445/tcp") for a in alvos)))
            esperado = (
                f"nmap -sV -p 445 {esperado}" if esperado else "nmap -6 -sV -p 445 2001:db8::1 2001:db8::2"
            )
            self.assertEqual(pronto, esperado)

    def test_nao_mistura(self):
        s = servico((A, "53/tcp", "BIND 9"), (A, "53/udp"), (B, "53/udp"), ("2001:db8::1", "53/udp"))
        self.assertEqual(comando(s), "sudo nmap -sU -sV -p 53 192.168.56.101,102")
        self.assertEqual(por_servico.quantas_no_comando(s), 2)

    def test_versoes_ja_conhecidas(self):
        self.assertEqual(
            comando(servico((A, "445/tcp", "Samba 4.7.6"), (B, "445/tcp", "Samba smbd 3.X - 4.X"))), ""
        )

    def test_no_maximo_vinte_e_as_que_faltam_primeiro(self):
        s = servico(*((f"10.0.0.{i}", "445/tcp", "Samba 4.7.6" if i < 100 else "") for i in range(1, 201)))
        self.assertEqual(comando(s), f"nmap -sV -p 445 10.0.0.{','.join(map(str, range(100, 120)))}")
        self.assertEqual(por_servico.quantas_no_comando(s), 20)

    def test_no_maximo_vinte_portas(self):
        s = servico(*((f"10.0.0.{i}", f"{8000 + i}/tcp") for i in range(1, 51)))
        self.assertEqual(comando(s).split()[3].count(","), 19)
        s = servico(*((A, f"{8000 + i}/tcp", "nginx" if i < 30 else "") for i in range(50)), (B, "9/tcp"))
        self.assertTrue(comando(s).startswith("nmap -sV -p 8030,"))

    def test_enderecos_que_nao_entram(self):
        for ruim in (
            "srv.lab",
            "-iL",
            "1.2.3.4;id",
            "$(id)",
            "fe80::1",
            "fe80::1%eth0",
            "224.0.0.1",
            "0.0.0.0",
            "",
        ):
            with self.subTest(ruim):
                self.assertEqual(comando(servico((ruim, "445/tcp"))), "")
        for porta in ("99999/tcp", "9" * 4000 + "/tcp", "80/sctp"):
            self.assertEqual(comando(servico((A, porta))), "")

    def test_diz_se_algum_alvo_e_da_internet(self):
        for alvos, esperado in (
            ((A, "10.0.0.5", "127.0.0.1"), False),
            (("fd00::1",), False),
            ((A, "8.8.8.8"), True),
            (("100.64.0.1",), True),
            (("2606:4700::1",), True),
        ):
            self.assertEqual(por_servico.tem_publico(servico(*((a, "80/tcp") for a in alvos))), esperado)

    def test_seguro_de_colar(self):
        s = ver({A: ["80/tcp open http"], B: ["161/udp open snmp"], "2001:db8::1": ["80/tcp open http"]})
        for x in s.values():
            self.assertRegex(comando(x), COMANDO)

    def test_alvo_que_veio_do_servidor(self):
        dois = scan({A: ["445/tcp open microsoft-ds"], B: ["445/tcp open microsoft-ds"]}, sv=False)
        texto = f"$ nmap {A} {B}\n{dois}\n"
        r = base.explicar(texto, base.LAB)
        self.assertTrue(comando_do_resultado(r, agrupar(r)[0]))
        r = base.explicar(
            f"{texto}$ nmap 8.8.8.8\n{scan({'8.8.8.8': ['445/tcp open microsoft-ds']})}", base.LAB
        )
        self.assertIn(por_servico.CONFERIR_ALVO, [b["titulo"] for b in r["blocos"]])
        self.assertEqual(comando_do_resultado(r, agrupar(r)[0]), "")

    def test_pelo_proxy(self):
        for porta, esperado in (
            ("445/tcp", "proxychains -q nmap -sT -Pn -n -sV -p 445 192.168.56.101,102"),
            ("445/udp", ""),
        ):
            linhas = {m: [f"{porta} open microsoft-ds"] for m in (A, B)}
            r = base.explicar(f"$ proxychains nmap -sT -Pn {A} {B}\n{scan(linhas, sv=False)}", base.LAB)
            self.assertEqual(comando_do_resultado(r, agrupar(r)[0]), esperado)


if __name__ == "__main__":
    unittest.main()
