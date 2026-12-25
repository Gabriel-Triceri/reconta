"""Rede interna (0.18). As amostras vêm de um servidor Samba e SNMP de teste, sem dados reais."""

import unittest
from pathlib import Path

import base  # noqa: F401  (prepara o caminho do código)
import investigacao as i
import relatorio_arquivo as arq
import segredos
import tipo_maquina
from base import ver

PASTA = Path(__file__).parent / "amostras"
AMOSTRAS = {a.stem: a.read_text("utf-8") for a in PASTA.glob("*.txt")}
IP = "192.168.56.102"


def alertas(r):
    """Títulos dos alertas."""
    return [b["titulo"] for b in r["blocos"] if b["tipo"] == "alerta"]


class Leitores(unittest.TestCase):
    """O resultado de cada ferramenta."""

    def test_reconhece_sem_o_comando(self):
        for nome, ferramenta in {
            "nbtscan": "nbtscan",
            "pastas": "smbclient",
            "negado": "smbclient",
            "snmp": "snmpwalk",
            "enum_antigo": "enum4linux",
            "enum_ng": "enum4linux-ng",
        }.items():
            resultado = AMOSTRAS[nome].split("\n", 1)[1]
            r, _ = ver(resultado)
            self.assertEqual((r["ferramenta"], r["desconhecidas"]), (ferramenta, []), nome)

    def test_nbtscan(self):
        r, _ = ver(AMOSTRAS["nbtscan"])
        self.assertEqual(r["resumo"], "1 máquina respondeu.")
        self.assertIn(
            ("Ver o que 192.168.56.102 compartilha", f"smbclient -N -L //{IP}", "ativo"), r["proximos"]
        )
        texto = next(b["texto"] for b in ver(AMOSTRAS["nbt_nomes"])[0]["blocos"] if "Nomes" in b["titulo"])
        self.assertIn("SERVIDOR: nome da máquina, serviço de mensagens, compartilha arquivos", texto)
        self.assertIn("LABORATORIO: nome do grupo ou domínio", texto)
        self.assertIn("Ninguém respondeu", ver(AMOSTRAS["nbt_nada"])[1])

    def test_pastas(self):
        r, _ = ver(AMOSTRAS["pastas"])
        self.assertEqual(r["resumo"], "3 compartilhamentos.")
        self.assertEqual(alertas(r), ["Mostra as pastas sem senha"])
        com_usuario = AMOSTRAS["pastas"].replace("-N -L", "-U ana -L")
        self.assertEqual(alertas(ver(com_usuario)[0]), [])
        self.assertIn("Acesso negado", ver(AMOSTRAS["negado"])[1])
        self.assertIn("A máquina não foi encontrada", ver(AMOSTRAS["sem_maquina"])[1])

    def test_enum4linux(self):
        antigo, novo = (ver(AMOSTRAS[n])[0] for n in ("enum_antigo", "enum_ng"))
        comuns = [
            "Aceita entrar sem usuário e senha",
            "Pasta aberta sem senha",
            "Entrega a lista de usuários",
        ]
        self.assertEqual(alertas(antigo), comuns)
        # A última linha, "enum4linux complete on", não é um comando.
        self.assertNotIn("erro:", ver(AMOSTRAS["enum_antigo"])[1])
        self.assertEqual(alertas(novo), [*comuns, "SMB 1 ligado", "Regra de senha fraca"])
        for r in (antigo, novo):  # os nomes dos usuários são dados pessoais
            self.assertNotIn("maria", str(r["blocos"]))
        self.assertIn("A máquina não respondeu", ver(AMOSTRAS["enum_nada"])[1])

    def test_snmp(self):
        r, titulos = ver(AMOSTRAS["snmp"])
        self.assertEqual(alertas(r), ["SNMP com a senha de fábrica"])
        self.assertIn("Parece: Servidor Linux", titulos)
        self.assertNotIn("admin@example.com", next(b["texto"] for b in r["blocos"] if "conta" in b["titulo"]))
        self.assertIn("Ele não conhece esse nome", ver(AMOSTRAS["snmp_nome"])[1])
        self.assertIn("O SNMP não respondeu", ver("Timeout: No Response from 192.168.56.102")[1])
        com_nomes = "SNMPv2-MIB::sysDescr.0 = STRING: RouterOS RB750\nSNMPv2-MIB::sysName.0 = STRING: borda"
        r, titulos = ver(com_nomes)
        self.assertIn("Parece: Roteador ou equipamento de rede", titulos)
        self.assertEqual(alertas(r), ["SNMP sem criptografia"])


class Comandos(unittest.TestCase):
    """Conferência dos comandos novos."""

    def test_certos(self):
        for cmd in (
            "nbtscan -v 192.168.56.0/24",
            "smbclient -NL //192.168.56.102",
            "smbclient -L 192.168.56.102 -N",
            "enum4linux -U -S 192.168.56.102",
            "enum4linux-ng -As 192.168.56.102 -oJ saida",
            "snmpwalk -v 2c -c public 192.168.56.102 1.3.6.1.2.1.1",
        ):
            self.assertNotIn("erro:", ver(cmd)[1], cmd)

    def test_errados_e_perigosos(self):
        self.assertIn("erro:Falta a versão e a comunidade", ver("snmpwalk 192.168.56.102")[1])
        self.assertIn("erro:Faltou o alvo", ver("enum4linux -a")[1])
        for cmd, opcao in (
            ("enum4linux -A 192.168.56.102", "-A"),
            ("enum4linux-ng -R 192.168.56.102", "-R"),
            ("smbclient -N //192.168.56.102/publico -c ls", "-c"),
        ):
            self.assertIn(f"Atenção com {opcao}", ver(cmd)[1])

    def test_senha_do_comando_e_escondida(self):
        for texto, segredo in (
            ("smbclient -L //192.168.56.102 -U ana%S3gredo!", "S3gredo!"),
            ("smbclient -L //192.168.56.102 --password=S3gredo", "S3gredo"),
            ("enum4linux -u ana -p S3gredo 192.168.56.102", "S3gredo"),
            ("snmpwalk -v2c -c S3gredo 192.168.56.102", "S3gredo"),
        ):
            limpo, _ = segredos.esconder(texto)
            self.assertNotIn(segredo, limpo)
            self.assertIn("192.168.56.102", limpo)
        for normal in ("snmpwalk -v2c -c public 192.168.56.102", "nmap -p 80 192.168.56.102"):
            self.assertEqual(segredos.esconder(normal)[0], normal)


class Tipo(unittest.TestCase):
    """O tipo provável de cada máquina."""

    def supor(self, texto):
        """Tipo suposto para uma máquina só."""
        return (tipo_maquina.supor(tipo_maquina.evidencias(texto, "nmap", "x")["x"]) or [None])[0]

    def test_tipos(self):
        for texto, tipo in (
            ("9100/tcp open jetdirect", "Impressora"),
            ("88/tcp open kerberos\n389/tcp open ldap\n445/tcp open smb", "Controlador de domínio Windows"),
            ("135/tcp open msrpc\n445/tcp open microsoft-ds", "Pode ser: computador Windows"),
            ("135/tcp open msrpc\n445/tcp open x\n3389/tcp open rdp", "Computador Windows"),
            ("22/tcp open ssh OpenSSH 9.6p1 Ubuntu 3", "Servidor Linux"),
            ("554/tcp open rtsp", "Pode ser: câmera ou gravador"),
            ("80/tcp open http", None),
            ("445/tcp closed microsoft-ds\n9100/tcp filtered x", None),
        ):
            self.assertEqual(self.supor(texto), tipo, texto)

    def test_varias_maquinas(self):
        arp = "192.168.56.1\t0a:00:27:00:00:00\tMikroTik\n192.168.56.7\t00:11:22:33:44:55\tBrother industries"
        r, _ = ver("sudo arp-scan -l\nInterface: eth0, type: EN10MB\n" + arp)
        tipos = next(b for b in r["blocos"] if b.get("aba") == "Tipos")
        self.assertEqual(tipos["total"], 2)
        self.assertIn("marca de impressora", tipos["texto"])

    def test_relatorio(self):
        inv = i.Investigacao("rede")
        for nome in ("nbtscan", "pastas", "enum_ng", "snmp"):
            texto, _ = segredos.esconder(AMOSTRAS[nome])
            inv.acrescentar(texto, ver(texto)[0], [])
        achados = {a.titulo: a for a in i.achados(inv)}
        self.assertEqual({a.maquina for a in achados.values()}, {IP})
        self.assertEqual(achados["Pasta aberta sem senha"].nivel, i.ALTA)
        self.assertEqual(achados["SNMP com a senha de fábrica"].codigos, ["CWE-1392"])
        self.assertEqual(i.tipos(inv)[IP][0], "Servidor Linux")
        texto = arq.montar(inv, ".md").decode()
        self.assertIn("| 192.168.56.102 | Servidor Linux | SERVIDOR |", texto)


if __name__ == "__main__":
    unittest.main()
