"""Abre, no terminal atual, um bash dentro do laboratório: python3 lab_terminal.py PID."""

import os
import sys
from pathlib import Path

from lab_servidor import so_loopback

SERVIDOR = str(Path(__file__).resolve().with_name("lab_servidor.py"))
# O histórico fica vazio para os comandos do laboratório não entrarem no histórico da pessoa.
# Os proxies saem porque não existem lá dentro e desviariam o curl. As outras variáveis levariam
# comandos a programas que estão fora, como o tmux e o Docker. O /run é próprio do laboratório.
RCFILE = r"""export HISTFILE=
unset http_proxy https_proxy ftp_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY FTP_PROXY ALL_PROXY NO_PROXY
unset TMUX TMUX_PANE STY DBUS_SESSION_BUS_ADDRESS SSH_AUTH_SOCK DOCKER_HOST XDG_RUNTIME_DIR
export TMUX_TMPDIR=/run
sudo() {
  case $1 in
    -*) echo "Aqui o sudo não aceita opções. Escreva sudo e depois o comando." >&2; return 1 ;;
  esac
  "$@"
}
cd ~
PS1='aluno@laboratorio:\w$ '
echo "Laboratório do Reconta"
echo "Aqui só existe a máquina 192.0.2.5. Não há internet nem a sua rede."
echo "Use só esta janela: uma aba nova fica fora. Para sair, clique em Terminar no Reconta."
"""


def ligado(pid):
    """Diz se o processo é o servidor do laboratório, em um espaço de rede só com a lo."""
    try:
        argumentos = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        rede = os.readlink(f"/proc/{pid}/ns/net")
        linhas = Path(f"/proc/{pid}/net/dev").read_text().splitlines()[2:]
    except OSError:
        return False
    interfaces = [linha.split(":")[0].strip() for linha in linhas]
    nosso = os.fsencode(SERVIDOR) in argumentos
    return nosso and rede != os.readlink("/proc/self/ns/net") and so_loopback(interfaces)


def comando(pid, rcfile):
    """A linha do nsenter que entra no laboratório do processo dado."""
    entrar = ["nsenter", "--preserve-credentials", "-U", "-m", "-n", "-p", "-t", str(pid)]
    return [*entrar, "bash", "--noprofile", "--rcfile", rcfile, "-i"]


def main(argumentos):
    """Troca este processo pelo bash de dentro do laboratório."""
    if len(argumentos) != 1 or not argumentos[0].isdigit() or not ligado(argumentos[0]):
        sys.exit("O laboratório não está ligado.")
    fd = os.memfd_create("laboratorio-rc", 0)  # 0: o bash precisa herdar o arquivo
    os.write(fd, RCFILE.encode())
    linha = comando(argumentos[0], f"/proc/self/fd/{fd}")
    os.execvp(linha[0], linha)


if __name__ == "__main__":
    main(sys.argv[1:])
