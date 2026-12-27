"""O laboratório fechado: a máquina de mentira responde lá dentro, nada sai e tudo some ao desligar."""

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

# isort: split
import base  # põe o código no caminho
import lab_fechado
import lab_servidor
import lab_terminal

IP = "192.0.2.5"
MAQUINA = {
    "endereco": IP,
    "servicos": [
        {"tipo": "ssh", "porta": 22, "versao": "OpenSSH_9.2p1 Debian-2+deb12u3"},
        {
            "tipo": "http",
            "porta": 80,
            "servidor": "Apache/2.4.62 (Debian)",
            "php": "8.1.2",
            "titulo": "Escola",
        },
        {"tipo": "http", "porta": 36812, "servidor": "nginx/1.18.0", "php": "", "titulo": "<Painel>"},
        {
            "tipo": "http",
            "porta": 42000,
            "servidor": "nginx/1.18.0",
            "titulo": "Mural",
            "paginas": {"/robots.txt": "Disallow: /velho/\n", "/velho/": "<a>leia-me.txt</a>\n"},
        },
        {"tipo": "correio", "porta": 2525, "maquina": "correio.escola.example"},
        {"tipo": "dns", "porta": 53, "versao": "9.18.28-1~deb12u2-Debian"},
    ],
}


SEPARAR = ["unshare", "-rnmp", "--fork", "--mount-proc", "true"]  # como o programa faz


def _tem_espaco_fechado():
    if not (shutil.which("unshare") and shutil.which("nsenter")):
        return False
    return subprocess.run(SEPARAR, capture_output=True).returncode == 0


TEM_ESPACO = _tem_espaco_fechado()


def entrar(pid, *comando):
    """O comando dentro do laboratório do servidor dado."""
    return ["nsenter", "--preserve-credentials", "-U", "-m", "-n", "-p", "-t", str(pid), *comando]


def servidor(lab):
    """O número do servidor, como o comando para colar mostra."""
    return int(lab.comando_terminal.split()[-1])


def rodando(*argumentos):
    """Os processos, vistos daqui, com exatamente esta linha de comando."""
    linha = b"".join(os.fsencode(a) + b"\0" for a in argumentos)
    achados = []
    for pasta in Path("/proc").glob("[0-9]*"):
        try:
            if (pasta / "cmdline").read_bytes() == linha and vivo(pasta.name):
                achados.append(int(pasta.name))
        except OSError:
            pass  # saiu enquanto a lista era lida
    return achados


def no_terminal(lab, texto, **ambiente):
    """Passa o texto ao bash do laboratório, pelo mesmo caminho que a pessoa usa."""
    return subprocess.run(
        [sys.executable, str(lab_fechado.TERMINAL), str(servidor(lab))],
        input=texto + "\nexit\n",
        env={**os.environ, **ambiente},
        capture_output=True,
        text=True,
        timeout=30,
    )


def escutando():
    """As portas em escuta no espaço de rede deste processo."""
    portas = set()
    for nome in ("/proc/net/tcp", "/proc/net/tcp6"):
        if os.path.exists(nome):
            for linha in Path(nome).read_text().splitlines()[1:]:
                campos = linha.split()
                if campos[3] == "0A":
                    portas.add(campos[1])
    return portas


def vivo(pid):
    """Se o processo existe e não é só um resto esperando ser recolhido."""
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def esperar(condicao, segundos=5):
    """Espera a condição valer e devolve o valor final dela."""
    fim = time.monotonic() + segundos
    while not condicao() and time.monotonic() < fim:
        time.sleep(0.05)
    return condicao()


@unittest.skipUnless(TEM_ESPACO, "o sistema não deixa criar o espaço fechado")
class Ligado(unittest.TestCase):
    """Com a máquina no ar."""

    @classmethod
    def setUpClass(cls):
        cls.antes = escutando()
        cls.lab = lab_fechado.Fechado(MAQUINA)
        cls.lab.ligar()
        cls.addClassCleanup(cls.lab.desligar)

    def dentro(self, *comando):
        linha = entrar(servidor(self.lab), *comando)
        return subprocess.run(linha, capture_output=True, text=True, timeout=60)

    def pedir(self, porta, texto):
        codigo = (
            "import socket,sys\n"
            f"s = socket.create_connection(('{IP}', {porta}), 8)\n"
            f"s.sendall({texto!r})\n"
            "s.shutdown(socket.SHUT_WR)\n"
            "while parte := s.recv(4096): sys.stdout.buffer.write(parte)\n"
        )
        return self.dentro(sys.executable, "-c", codigo).stdout

    def test_nada_escuta_fora(self):
        self.assertTrue(self.lab.ligado)
        self.assertEqual(escutando() - self.antes, set())

    def test_ssh(self):
        self.assertEqual(self.pedir(22, b""), "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\n")

    def test_http(self):
        resposta = self.pedir(80, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        for trecho in ("200 OK", "Apache/2.4.62 (Debian)", "PHP/8.1.2", "PHPSESSID=", "<title>Escola"):
            self.assertIn(trecho, resposta)
        cabeca = self.pedir(36812, b"HEAD / HTTP/1.0\r\n\r\n")
        self.assertIn("nginx/1.18.0", cabeca)
        self.assertNotIn("X-Powered-By", cabeca)
        self.assertNotIn("<h1>", cabeca)
        self.assertIn("&lt;Painel&gt;", self.pedir(36812, b"GET / HTTP/1.0\r\n\r\n"))

    def test_http_so_le(self):
        for pedido, estado in (
            (b"GET /etc/passwd HTTP/1.1\r\n\r\n", "404"),
            (b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc", "405"),
            (b"OPTIONS / HTTP/1.1\r\n\r\n", "Allow: GET, HEAD, OPTIONS"),
            (b"OPTIONS / RTSP/1.0\r\n\r\n", "400"),
            (b"A" * 20000, "400"),
        ):
            self.assertIn(estado, self.pedir(80, pedido), pedido[:30])

    def test_paginas(self):
        robots = self.pedir(42000, b"GET /robots.txt HTTP/1.1\r\n\r\n")
        self.assertIn("text/plain", robots)
        self.assertIn("Disallow: /velho/", robots)
        self.assertIn("leia-me.txt", self.pedir(42000, b"GET /velho/?a=1 HTTP/1.1\r\n\r\n"))
        self.assertNotIn("leia-me", self.pedir(42000, b"HEAD /velho/ HTTP/1.1\r\n\r\n"))
        for caminho in (b"/velho", b"/velho/../robots.txt", b"/etc/passwd"):
            self.assertIn("404", self.pedir(42000, b"GET " + caminho + b" HTTP/1.1\r\n\r\n"), caminho)
        self.assertIn("405", self.pedir(42000, b"POST /velho/ HTTP/1.1\r\n\r\n"))

    def test_correio_so_se_apresenta(self):
        conversa = b"EHLO x\r\nMAIL FROM:<a@b>\r\nRCPT TO:<c@d>\r\nDATA\r\nQUIT\r\n"
        resposta = self.pedir(2525, conversa)
        self.assertTrue(resposta.startswith("220 correio.escola.example ESMTP Postfix"))
        self.assertEqual(resposta.count("502 "), 3)
        self.assertIn("221 ", resposta)

    @unittest.skipUnless(base.nmap_roda(), "precisa do nmap")
    def test_nmap_ve_o_dns_em_udp(self):
        saida = self.dentro("nmap", "-sU", "-sV", "-p", "53,69,123", IP).stdout
        self.assertIn("ISC BIND 9.18.28", saida)
        self.assertRegex(saida, r"69/udp\s+closed")

    def test_sem_caminho_para_fora(self):
        codigo = (
            "import socket\n"
            "for ip in ('8.8.8.8', '192.168.0.1', '192.0.2.6'):\n"
            "    try: socket.create_connection((ip, 80), 2)\n"
            "    except OSError as e: print(e.errno)\n"
            "try: socket.getaddrinfo('exemplo.com.br', 80)\n"
            "except socket.gaierror: print('sem nome')\n"
        )
        self.assertEqual(self.dentro(sys.executable, "-c", codigo).stdout, "101\n101\n101\nsem nome\n")

    @unittest.skipUnless(base.nmap_roda(), "precisa do nmap")
    def test_nmap_reconhece_programa_e_versao(self):
        saida = self.dentro("nmap", "-sV", "-sC", "-p", "22,80,36812", IP).stdout
        for trecho in ("OpenSSH 9.2p1 Debian", "Apache httpd 2.4.62 ((Debian))", "nginx 1.18.0"):
            self.assertIn(trecho, saida)

    def test_terminal_sem_historico(self):
        with tempfile.TemporaryDirectory() as casa:
            historico = Path(casa, ".bash_history")
            historico.write_text("antigo\n")
            saida = no_terminal(self.lab, 'sudo echo "[$HISTFILE]" "$PWD"', HOME=casa)
            self.assertIn("Aqui só existe a máquina 192.0.2.5.", saida.stdout)
            self.assertIn(f"[] {casa}", saida.stdout)
            self.assertIn("aluno@laboratorio:~$ ", saida.stderr)
            self.assertEqual(historico.read_text(), "antigo\n")

    def test_kill_em_tudo_nao_sai_do_laboratorio(self):
        de_fora = subprocess.Popen(["sleep", "60"])
        self.addCleanup(de_fora.wait)
        self.addCleanup(de_fora.kill)
        # O $$ pequeno garante que o kill só roda em um espaço de processos próprio.
        saida = no_terminal(self.lab, f"[ $$ -lt 100 ] && kill -9 -1; kill -0 {de_fora.pid}; echo fim=$?")
        self.assertIn("fim=1", saida.stdout)
        self.assertIsNone(de_fora.poll())
        self.assertTrue(self.lab.ligado)
        self.assertIn("200 OK", self.pedir(80, b"GET / HTTP/1.0\r\n\r\n"))

    def test_resolv_conf_e_um_arquivo_do_laboratorio(self):
        texto = "cat /etc/resolv.conf; stat -c %d /etc /etc/resolv.conf"
        nome, pasta, arquivo = self.dentro("sh", "-c", texto).stdout.rsplit("\n", 3)[:3]
        self.assertEqual((nome, pasta), ("nameserver 127.0.0.1", arquivo))

    def test_terminal_sem_atalhos_para_fora(self):
        fora = dict.fromkeys(("TMUX", "DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "DOCKER_HOST"), "x")
        texto = 'echo "[$TMUX$DBUS_SESSION_BUS_ADDRESS$SSH_AUTH_SOCK$DOCKER_HOST]" $TMUX_TMPDIR; ls /run'
        self.assertTrue(no_terminal(self.lab, texto, **fora).stdout.endswith(".\n[] /run\n"))

    def test_sudo_com_opcao_avisa(self):
        saida = no_terminal(self.lab, "sudo -i; sudo -u root id; sudo -n id; sudo echo ok")
        self.assertEqual(saida.stderr.count("Aqui o sudo não aceita opções."), 3)
        self.assertNotIn("command not found", saida.stderr)
        self.assertIn("ok\n", saida.stdout)


class Dns(unittest.TestCase):
    """As respostas do DNS, sem ligar nada."""

    def test_respostas(self):
        cabeca = b"\x12\x34\x01\x00\x00\x01" + bytes(6)
        versao = cabeca + lab_servidor.VERSAO_DO_DNS
        self.assertIn(b"9.18.28", lab_servidor.resposta_dns(versao, "9.18.28"))
        self.assertEqual(lab_servidor.resposta_dns(versao)[:4], b"\x12\x34\x81\x83")  # não existe
        nome = cabeca + b"\x04casa\x00\x00\x01\x00\x01"
        self.assertEqual(lab_servidor.resposta_dns(nome, "9.18.28")[:4], b"\x12\x34\x81\x83")
        self.assertEqual(len(lab_servidor.resposta_dns(cabeca)), 12)
        for ruim in (b"", b"abc", b"\0" * 11):
            self.assertEqual(lab_servidor.resposta_dns(ruim), b"")


@unittest.skipUnless(TEM_ESPACO, "o sistema não deixa criar o espaço fechado")
class Desligar(unittest.TestCase):
    """Ao terminar, nada fica rodando."""

    def deixar_rodando(self, pid, *antes):
        """Um processo solto dentro do laboratório, como um comando que a pessoa esqueceu."""
        tempo = f"{60 + os.getpid() % 1000 / 1000 + len(self._cleanups) / 10**6:.6f}"
        preso = subprocess.Popen(entrar(pid, "setsid", *antes, "sleep", tempo))
        self.addCleanup(preso.wait)
        self.addCleanup(preso.kill)
        self.assertTrue(esperar(lambda: rodando("sleep", tempo)))
        return preso, lambda: rodando("sleep", tempo)

    def ligar(self):
        lab = lab_fechado.Fechado(MAQUINA)
        lab.ligar()
        self.addCleanup(lab.desligar)
        return lab, servidor(lab)

    def test_desligar_duas_vezes(self):
        lab, pid = self.ligar()
        preso, vivos = self.deixar_rodando(pid)
        lab.desligar()
        lab.desligar()
        self.assertEqual(preso.wait(5), -signal.SIGKILL)
        self.assertEqual((lab.ligado, vivo(pid), lab.comando_terminal, vivos()), (False, False, "", []))

    def test_rede_criada_la_dentro_tambem_some(self):
        lab, pid = self.ligar()
        _, vivos = self.deixar_rodando(pid, "unshare", "-n")
        lab.desligar()
        self.assertTrue(esperar(lambda: not vivos()))

    def test_servidor_morto_nao_deixa_sobra(self):
        lab, pid = self.ligar()
        preso, vivos = self.deixar_rodando(pid)
        os.kill(pid, signal.SIGKILL)
        self.assertTrue(esperar(lambda: not lab.ligado))
        self.assertEqual((preso.wait(5), vivos()), (-signal.SIGKILL, []))

    def test_desligar_enquanto_liga(self):
        for espera in (0, 0.02, 0.05):
            lab = lab_fechado.Fechado(MAQUINA)
            erros = []

            def ligar(lab=lab, erros=erros):
                try:
                    lab.ligar()
                except Exception as e:
                    erros.append(e)

            tarefa = threading.Thread(target=ligar)
            tarefa.start()
            time.sleep(espera)
            lab.desligar()
            tarefa.join(15)
            lab.desligar()
            self.assertEqual((erros, lab.ligado), ([], False))

    def test_quem_chamou_morre_de_repente(self):
        codigo = (
            "import json, sys, time\n"
            f"sys.path.insert(0, {str(lab_fechado.SERVIDOR.parent)!r})\n"
            "import lab_fechado\n"
            f"lab = lab_fechado.Fechado(json.loads({json.dumps(MAQUINA)!r}))\n"
            "lab.ligar()\n"
            "print(lab.comando_terminal.split()[-1], flush=True)\n"
            "time.sleep(60)\n"
        )
        pai = subprocess.Popen([sys.executable, "-c", codigo], stdout=subprocess.PIPE, text=True)
        self.addCleanup(pai.stdout.close)
        self.addCleanup(pai.wait)
        self.addCleanup(pai.kill)
        pid = int(pai.stdout.readline())
        preso, vivos = self.deixar_rodando(pid)
        pai.kill()
        self.assertEqual(preso.wait(5), -signal.SIGKILL)
        self.assertTrue(esperar(lambda: not vivo(pid) and not vivos()))


class Falhas(unittest.TestCase):
    """Quando não dá para fechar o espaço, nada é ligado."""

    def falhar(self, **trocas):
        lab = lab_fechado.Fechado(MAQUINA)
        with mock.patch.dict(vars(lab_fechado), trocas), self.assertRaises(lab_fechado.FalhaLab) as erro:
            lab.ligar()
        self.assertEqual((lab.ligado, lab.comando_terminal), (False, ""))
        return str(erro.exception)

    def test_sem_unshare(self):
        with mock.patch.object(shutil, "which", return_value=None):
            self.assertIn("unshare", self.falhar())

    def com_servidor_falso(self, codigo, **extra):
        abrir = subprocess.Popen
        criados = []

        def falso(_, **opcoes):
            criados.append(abrir([sys.executable, "-c", codigo], **opcoes))
            return criados[-1]

        with mock.patch.object(subprocess, "Popen", falso), mock.patch.object(shutil, "which", str):
            frase = self.falhar(**extra)
        self.assertIsNotNone(criados[0].returncode, "sobrou processo")
        return frase

    def test_sistema_bloqueia(self):
        codigo = "import sys; sys.exit('unshare: unshare failed: Operation not permitted')"
        self.assertEqual(self.com_servidor_falso(codigo), lab_fechado.BLOQUEADO)

    def test_demorou(self):
        frase = self.com_servidor_falso("import time; time.sleep(60)", PRAZO_LIGAR=0.3)
        self.assertEqual(frase, lab_fechado.DEMOROU)

    def test_erro_do_servidor(self):
        self.assertIn("porta em uso", self.com_servidor_falso("print('erro: porta em uso')"))

    def rodar_servidor(self, extra, *antes):
        return subprocess.run(
            [*antes, sys.executable, "-I", str(lab_fechado.SERVIDOR)],
            input=json.dumps({**MAQUINA, **extra}) + "\n",
            capture_output=True,
            text=True,
            timeout=20,
        )

    def test_servidor_recusa_o_espaco_de_quem_chamou(self):
        antes = escutando()
        for extra in ({}, {"rede_de_fora": os.readlink("/proc/self/ns/net")}):
            r = self.rodar_servidor(extra)
            self.assertEqual(r.returncode, 1)
            self.assertIn("erro: o espaço de rede não está separado", r.stdout)
        self.assertEqual(escutando() - antes, set())

    @unittest.skipUnless(TEM_ESPACO, "o sistema não deixa criar o espaço fechado")
    def test_servidor_a_mao_com_dados_inventados(self):
        falsos = {"rede_de_fora": "x", "montagens_de_fora": "x"}
        r = self.rodar_servidor(falsos, "unshare", "-rnm")
        self.assertIn("erro: o espaço de processos não está separado", r.stdout)
        self.assertTrue(lab_servidor.so_loopback(["lo", "sit0", "tunl0"]))
        self.assertFalse(lab_servidor.so_loopback(["lo", "eth0"]))

    @unittest.skipUnless(TEM_ESPACO, "o sistema não deixa criar o espaço fechado")
    def test_terminal_recusa_outro_espaco_fechado(self):
        outro = subprocess.Popen(["unshare", "-rnm", "sleep", "60"])
        self.addCleanup(outro.wait)
        self.addCleanup(outro.kill)
        fora = os.readlink("/proc/self/ns/net")
        self.assertTrue(esperar(lambda: os.readlink(f"/proc/{outro.pid}/ns/net") != fora))
        self.assertFalse(lab_terminal.ligado(outro.pid))
        with self.assertRaises(SystemExit):
            lab_terminal.main([str(outro.pid)])

    def test_terminal_so_entra_em_laboratorio(self):
        for argumentos in ([], ["abc"], [str(os.getpid())]):
            with self.assertRaises(SystemExit):
                lab_terminal.main(argumentos)


@unittest.skipUnless(TEM_ESPACO, "o sistema não deixa criar o espaço fechado")
class Arquivos(unittest.TestCase):
    """O /etc do laboratório, conferido em uma pasta de mentira."""

    CODIGO = (
        "import sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import lab_servidor\n"
        "lab_servidor.isolar_etc(sys.argv[2])\n"
        "def ver():\n"
        "    for nome in ('resolv.conf', 'hosts', 'pasta/dentro', 'atalho'):\n"
        "        print(open(f'{sys.argv[2]}/{nome}').read(), end='')\n"
        "    print('.', flush=True)\n"
        "ver()\n"
        "input()\n"
        "ver()\n"
    )
    ESPERADO = ["nameserver 127.0.0.1\n", "h\n", "d\n", "h\n", ".\n"]

    def conferir(self, preparar):
        with tempfile.TemporaryDirectory() as pasta:
            etc = Path(pasta)
            (etc / "hosts").write_text("h\n")
            (etc / "pasta").mkdir()
            (etc / "pasta" / "dentro").write_text("d\n")
            (etc / "atalho").symlink_to("hosts")
            preparar(etc / "resolv.conf")
            linha = ["unshare", "-rm", sys.executable, "-c", self.CODIGO, str(lab_fechado.SERVIDOR.parent)]
            filho = subprocess.Popen(
                [*linha, pasta], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
            )
            with filho:
                self.assertEqual([filho.stdout.readline() for _ in self.ESPERADO], self.ESPERADO)
                (etc / "novo").write_text("nameserver 8.8.8.8\n")
                (etc / "novo").rename(etc / "resolv.conf")  # como o DHCP grava
                self.assertEqual(filho.communicate("\n", timeout=20)[0], "".join(self.ESPERADO))

    def test_resolv_conf_que_e_link_para_o_run(self):
        self.conferir(lambda r: r.symlink_to("/run/systemd/resolve/stub-resolv.conf"))

    def test_resolv_conf_ausente_ou_link_quebrado(self):
        self.conferir(lambda r: None)
        self.conferir(lambda r: r.symlink_to("nao-existe"))

    def test_rede_de_fora_grava_o_resolv_conf_de_novo(self):
        self.conferir(lambda r: r.write_text("nameserver 10.0.0.1\n"))


class Terminal(unittest.TestCase):
    """A escolha do programa de terminal."""

    def setUp(self):
        self.lab = lab_fechado.Fechado(MAQUINA)
        self.lab._processo = mock.Mock(**{"poll.return_value": None})
        self.lab._pid = 123
        tela = mock.patch.dict(os.environ, {"DISPLAY": ":0"})
        tela.start()
        self.addCleanup(tela.stop)

    def abrir(self, achados, saida):
        """Tenta abrir com os programas dados; saida é o que cada um faz logo depois de abrir."""
        with mock.patch.object(shutil, "which", achados.get), mock.patch.object(subprocess, "Popen") as abrir:
            abrir.return_value.wait.side_effect = saida
            return self.lab.abrir_terminal(), [chamada.args[0] for chamada in abrir.call_args_list]

    def test_nenhum_programa(self):
        self.assertEqual(self.abrir({}, []), (False, []))

    def test_usa_o_primeiro_que_existir(self):
        achados = {"qterminal": "/usr/bin/qterminal", "xterm": "/usr/bin/xterm"}
        aberto, (linha,) = self.abrir(achados, subprocess.TimeoutExpired("x", 1))
        self.assertTrue(aberto)
        self.assertEqual(linha[:2], ["/usr/bin/qterminal", "-e"])
        self.assertEqual(linha[-2:], [str(lab_fechado.TERMINAL), "123"])

    def test_xterm_com_letra_legivel_e_titulo(self):
        for nome in ("xterm", "x-terminal-emulator"):
            achados = {nome: "/usr/bin/xterm"}
            _, (linha,) = self.abrir(achados, subprocess.TimeoutExpired("x", 1))
            self.assertEqual(linha[1 : 1 + len(lab_fechado.XTERM)], list(lab_fechado.XTERM))
            self.assertIn("Laboratório do Reconta", linha)
            self.assertIn("Monospace", linha)

    def test_janela_que_nao_abre(self):
        achados = {"qterminal": "/q", "xterm": "/usr/bin/xterm"}
        aberto, linhas = self.abrir(achados, [1, 1])
        self.assertEqual((aberto, len(linhas), self.lab._terminais), (False, 2, []))

    def test_sem_tela(self):
        with mock.patch.dict(os.environ, clear=True):
            self.assertEqual(self.abrir({"xterm": "/usr/bin/xterm"}, []), (False, []))

    def test_desligado_nao_abre(self):
        self.assertFalse(lab_fechado.Fechado(MAQUINA).abrir_terminal())


if __name__ == "__main__":
    unittest.main()
