"""Lê resultados que falam da rede local: arp-scan."""

import re

from comum import bloco

MAQUINA = re.compile(r"((?:\d{1,3}\.){3}\d{1,3})\s+((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\s*(.*)$", re.I)


def arp_scan(linhas):
    """Resultado do arp-scan. Devolve (blocos, linhas desconhecidas)."""
    maquinas = {}
    for linha in linhas:
        if m := MAQUINA.match(linha):
            maquinas.setdefault(m.group(1), m.group(3))
    texto = "\n".join(linhas)
    if "You don't have permission" in texto or "Operation not permitted" in texto:
        return [
            bloco(
                "mensagem",
                "Precisa de administrador",
                "O arp-scan envia pacotes especiais.\nPróximo passo: rode de novo com sudo no começo.",
                resumo="Faltou permissão de administrador.",
            )
        ], []
    if not maquinas:
        return [
            bloco(
                "mensagem",
                "Nenhuma máquina respondeu",
                "O arp-scan só enxerga a rede local. Confira se a faixa é a da sua VM e se a placa de rede"
                " está certa.",
                resumo="Nenhuma máquina respondeu.",
            )
        ], []
    lista = "\n".join(
        f"{ip}  {re.sub(r'^.*locally administered.*$', 'endereço físico virtual ou trocado', fab)}".strip()
        for ip, fab in list(maquinas.items())[:12]
    )
    if len(maquinas) > 12:
        lista += f"\n… e mais {len(maquinas) - 12}"
    n = len(maquinas)
    return [
        bloco(
            "mensagem",
            "Máquinas ligadas",
            lista
            + "\nO nome ao lado é o fabricante da placa de rede, uma pista do tipo de aparelho.\nAtenção: em"
            " uma VM, alguns destes IPs são do próprio VirtualBox.",
            resumo="1 máquina respondeu." if n == 1 else f"{n} máquinas responderam.",
        )
    ], []
