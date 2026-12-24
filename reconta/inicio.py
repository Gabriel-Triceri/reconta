"""Liga e desliga o início automático do Reconta junto com o sistema."""

import os
from pathlib import Path

ARQUIVO = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "autostart" / "reconta.desktop"
PROGRAMA = Path(__file__).resolve().parent / "reconta.py"


def ligado():
    """True se o Reconta abre junto com o sistema."""
    return ARQUIVO.exists()


def mudar(ligar):
    """Cria ou apaga o arquivo de início automático. Lança OSError se não conseguir."""
    if not ligar:
        ARQUIVO.unlink(missing_ok=True)
        return
    ARQUIVO.parent.mkdir(parents=True, exist_ok=True)
    ARQUIVO.write_text(
        f'[Desktop Entry]\nType=Application\nName=Reconta\nExec=/usr/bin/python3 "{PROGRAMA}"\n'
    )
