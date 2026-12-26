"""Confere uma vez por dia se há versão nova no GitHub. Só baixa dois arquivos: não envia nada seu.

O Reconta não se atualiza sozinho: ele mostra o comando, e a pessoa decide.
"""

import contextlib
import datetime
import re
import shlex
from pathlib import Path

import famosas
from config import gravar_cfg, ler_cfg
from rede import VERSAO, baixar

ENDERECO = "https://raw.githubusercontent.com/Gabriel-Triceri/reconta/main/reconta/dados/versao.json"
ORIGEM = Path(__file__).parent / "origem.txt"  # o instalador anota aqui a pasta do projeto
ESPERA = 10


def _numeros(versao):
    """0.12.1 vira (0, 12, 1), para 0.9 ser menor que 0.12."""
    return tuple(int(n) for n in versao.split("."))


def _valida(dados):
    """{versao, novidades} se a resposta tiver o formato certo e for mais nova que esta, ou None."""
    if not isinstance(dados, dict):
        return None
    versao, novidades = dados.get("versao"), dados.get("novidades")
    if not (isinstance(versao, str) and re.fullmatch(r"\d{1,4}(\.\d{1,4}){1,2}", versao)):
        return None
    if _numeros(versao) <= _numeros(VERSAO):
        return None
    return {"versao": versao, "novidades": novidades[:300] if isinstance(novidades, str) else ""}


def procurar():
    """A versão nova, ou None. Usa a internet só na primeira vez do dia."""
    cfg, hoje = ler_cfg(), datetime.date.today().isoformat()
    if not cfg.get("avisar_versao", True):
        return None
    if cfg.get("versao_conferida") != hoje:
        try:
            dados = baixar(ENDERECO, ESPERA)
        except (OSError, ValueError):
            return None  # sem internet: tenta de novo na próxima vez que abrir
        gravar_cfg(versao_conferida=hoje, versao_nova=dados if _valida(dados) else None)
        with contextlib.suppress(OSError, ValueError):  # sem a lista nova, continua valendo a que já existe
            famosas.atualizar()
    return _valida(ler_cfg().get("versao_nova"))


def comando():
    """Comando para atualizar, com a pasta de onde a pessoa instalou, se ela ainda existir."""
    try:
        pasta = Path(ORIGEM.read_text("utf-8").strip())
    except OSError:
        pasta = None
    if pasta and (pasta / ".git").exists():
        return f"cd {shlex.quote(str(pasta))} && git pull && bash instalar.sh"
    return "git clone https://github.com/Gabriel-Triceri/reconta.git && cd reconta && bash instalar.sh"
