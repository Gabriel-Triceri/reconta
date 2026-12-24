"""Preferências de cada pessoa, guardadas em ~/.config/reconta/config.json."""

import json
import os
from pathlib import Path

CFG = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "reconta" / "config.json"


def ler_cfg():
    """Lê as preferências. Devolve {} se o arquivo não existir ou estiver estragado."""
    try:
        d = json.loads(CFG.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def gravar_cfg(**novo):
    """Atualiza só as preferências indicadas. Falha em silêncio: o Reconta funciona sem elas."""
    try:
        CFG.parent.mkdir(parents=True, exist_ok=True)
        CFG.write_text(json.dumps(ler_cfg() | novo))
    except OSError:
        pass
