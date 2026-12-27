"""Liga e desliga o laboratório: a máquina de mentira dentro de um espaço fechado do Linux."""

import json
import os
import select
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

SERVIDOR = Path(__file__).resolve().with_name("lab_servidor.py")
TERMINAL = SERVIDOR.with_name("lab_terminal.py")
PRAZO_LIGAR = 10.0
PRAZO_JANELA = 0.5
TITULO = "Laboratório do Reconta"
XTERM = ("-fa", "Monospace", "-fs", "11", "-geometry", "90x28", "-T", TITULO, "-e")
# Programas de terminal, na ordem de preferência, com o que vem antes do comando a rodar.
TERMINAIS = (
    ("xfce4-terminal", "--disable-server", f"--title={TITULO}", "-x"),
    ("qterminal", "-e"),
    ("gnome-terminal", "--wait", f"--title={TITULO}", "--"),
    ("konsole", "-p", f"tabtitle={TITULO}", "-e"),
    ("x-terminal-emulator", "-e"),
    ("xterm", *XTERM),
)
SEM_PROGRAMA = "Falta o programa {} neste sistema. Ele vem no pacote util-linux."
BLOQUEADO = (
    "O sistema não deixou criar o espaço fechado. Nada foi ligado. "
    "Isso costuma ser uma trava de segurança do Linux ou de um contêiner."
)
DEMOROU = "O laboratório demorou demais para ligar. Nada ficou ligado."
NAO_LIGOU = "O laboratório não ligou e nada ficou rodando. Detalhe: {}"


class FalhaLab(Exception):
    """O laboratório não pôde ser ligado. A mensagem é uma frase para mostrar à pessoa."""


class Fechado:
    """O laboratório de uma máquina. Morre junto com este processo, porque a entrada dele é um pipe."""

    def __init__(self, maquina):
        self.maquina = maquina
        self.comando_terminal = ""
        self._processo = None  # o unshare; o servidor é o filho dele
        self._pid = 0  # o servidor, com o número visto daqui
        self._terminais = []
        self._trava = threading.RLock()  # desligar durante ligar espera a vez

    @property
    def ligado(self):
        """Se a máquina de mentira está no ar."""
        processo = self._processo
        return processo is not None and processo.poll() is None

    def ligar(self):
        """Cria o espaço fechado e liga a máquina. Se falhar, levanta FalhaLab e não sobra processo."""
        with self._trava:
            if self.ligado:
                return
            self.desligar()
            for programa in ("unshare", "nsenter"):
                if not shutil.which(programa):
                    raise FalhaLab(SEM_PROGRAMA.format(programa))
            try:
                self._criar()
            except OSError as e:
                self.desligar()
                raise FalhaLab(NAO_LIGOU.format(e.strerror)) from e
            except BaseException:
                self.desligar()
                raise
            self.comando_terminal = shlex.join(["python3", str(TERMINAL), str(self._pid)])

    def _criar(self):
        pedido = dict(self.maquina)
        pedido["rede_de_fora"] = os.readlink("/proc/self/ns/net")
        pedido["montagens_de_fora"] = os.readlink("/proc/self/ns/mnt")
        # O espaço de PID próprio impede que um kill lá dentro alcance os processos da pessoa.
        separar = ["unshare", "-rnmp", "--fork", "--mount-proc", "--kill-child"]
        with tempfile.TemporaryFile() as erros:
            self._processo = subprocess.Popen(
                [*separar, sys.executable, "-I", str(SERVIDOR)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=erros,
                start_new_session=True,  # um Ctrl+C em quem chamou não pode pular a limpeza
            )
            self._esperar_pronto(pedido, erros)
        self._pid = _filho(self._processo.pid)

    def _esperar_pronto(self, pedido, erros):
        try:
            self._processo.stdin.write(json.dumps(pedido).encode() + b"\n")
            self._processo.stdin.flush()
        except BrokenPipeError:
            pass  # o unshare já saiu; o motivo é lido abaixo
        saida = self._processo.stdout.fileno()
        limite = time.monotonic() + PRAZO_LIGAR
        resposta = b""
        while b"\n" not in resposta:
            if not select.select([saida], [], [], max(limite - time.monotonic(), 0))[0]:
                raise FalhaLab(DEMOROU)
            parte = os.read(saida, 1024)
            if not parte:
                break
            resposta += parte
        linha = resposta.decode(errors="replace").strip()
        if linha == "pronto":
            return
        if not linha:
            erros.seek(0)
            texto = erros.read().decode(errors="replace").strip()
            if texto.startswith("unshare:"):
                raise FalhaLab(BLOQUEADO)
            linha = texto.splitlines()[-1] if texto else "sem resposta"
        raise FalhaLab(NAO_LIGOU.format(linha.removeprefix("erro: ")[:200]))

    def abrir_terminal(self):
        """Abre uma janela de terminal dentro do laboratório. False se não achar como."""
        with self._trava:
            tela = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
            if not self.ligado or not tela:
                return False
            for programa, *antes in TERMINAIS:
                caminho = shutil.which(programa)
                if not caminho:
                    continue
                if Path(os.path.realpath(caminho)).name in ("xterm", "lxterm", "uxterm"):
                    antes = XTERM
                linha = [caminho, *antes, sys.executable, str(TERMINAL), str(self._pid)]
                if self._abriu(linha):
                    return True
            return False

    def _abriu(self, linha):
        try:
            terminal = subprocess.Popen(linha, start_new_session=True)
        except OSError:
            return False
        try:
            if terminal.wait(PRAZO_JANELA):
                return False  # saiu logo e com erro: a janela não abriu
        except subprocess.TimeoutExpired:
            pass
        self._terminais.append(terminal)
        return True

    def desligar(self):
        """Encerra a máquina, os terminais e o que estiver rodando lá dentro."""
        with self._trava:
            processo, self._processo = self._processo, None
            if processo is not None:
                try:
                    processo.stdin.close()  # o servidor vê o fim da entrada e sai, levando o resto
                except BrokenPipeError:
                    pass
                _esperar(processo, 5)
                processo.stdout.close()
            for terminal in self._terminais:
                terminal.terminate()
                _esperar(terminal, 2)
            self._terminais = []
            self.comando_terminal = ""
            self._pid = 0


def _esperar(processo, segundos):
    try:
        processo.wait(segundos)
    except subprocess.TimeoutExpired:
        processo.kill()
        processo.wait()


def _filho(pai):
    """O número, visto daqui, do filho do processo dado."""
    for nome in os.listdir("/proc"):
        if nome.isdigit():
            try:
                campos = Path(f"/proc/{nome}/stat").read_text().rsplit(")", 1)[1].split()
            except OSError:
                continue
            if int(campos[1]) == pai:
                return int(nome)
    raise FalhaLab(NAO_LIGOU.format("o servidor saiu logo depois de ligar"))
