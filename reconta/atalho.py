"""Liga e desliga o atalho Ctrl+Alt+E na área de trabalho Xfce, sem mexer em atalhos existentes."""

import shlex
import subprocess
import sys
from pathlib import Path

NOME = "Ctrl+Alt+E"
TECLA = "<Primary><Alt>e"
CANAL = "xfce4-keyboard-shortcuts"
MEU = f"/commands/custom/{TECLA}"
OUTROS = [f"/commands/default/{TECLA}", f"/xfwm4/custom/{TECLA}", f"/xfwm4/default/{TECLA}"]
COMANDO = f"/usr/bin/python3 {shlex.quote(str(Path(__file__).resolve().parent / 'reconta.py'))} --explicar"


class FalhaAtalho(Exception):
    """Mensagem pronta para mostrar ao usuário."""


def _xfconf(*args):
    try:
        return subprocess.run(["xfconf-query", "-c", CANAL, *args], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        raise FalhaAtalho("O atalho só funciona na área de trabalho padrão do Kali (Xfce).") from None


def _ler(prop):
    p = _xfconf("-p", prop)
    return p.stdout.strip() if p.returncode == 0 else None


def ligado():
    """True se o atalho estiver ligado e for o do Reconta."""
    try:
        return _ler(MEU) == COMANDO
    except FalhaAtalho:
        return False


def ligar():
    """Liga o atalho. Lança FalhaAtalho se a tecla já tiver dono."""
    for prop in [MEU, *OUTROS]:
        dono = _ler(prop)
        if dono and dono != COMANDO:
            raise FalhaAtalho(f"{NOME} já é usado por: {dono[:80]}. Não mudei nada.")
    if _xfconf("-p", MEU, "-n", "-t", "string", "-s", COMANDO).returncode != 0 or not ligado():
        raise FalhaAtalho("Não consegui gravar o atalho.")


def desligar():
    """Remove o atalho, só se for o do Reconta."""
    if ligado():
        _xfconf("-p", MEU, "-r")


if __name__ == "__main__":  # usado por instalar.sh e desinstalar.sh
    if "--desligar" in sys.argv:
        desligar()
    elif "--ligar" in sys.argv:
        try:
            ligar()
        except FalhaAtalho as e:
            print(e)
