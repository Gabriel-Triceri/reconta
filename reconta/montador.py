"""Monta um comando de reconhecimento a partir do alvo, do objetivo e da velocidade.

Só devolve o texto do comando: quem decide rodar é a pessoa. As opções ficam em dados/montador.json.
"""

import ipaddress
import re

import curiosidades
import manual
from comum import HOST, carregar, nome_oficial, redes_da_maquina

DADOS = carregar("montador.json")
ALVOS = DADOS["alvos"]
VELOCIDADES = DADOS["velocidades"]
NORMAL = 1  # posição da velocidade que já vem marcada
MENOR_PREFIXO = 16  # uma rede maior que /16 leva horas
NOME = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"  # nome sem ponto, como "servidor"
SITE = re.compile(rf"(https?://)?((?:\d+\.){{3}}\d+|{HOST}|{NOME})(?::(\d{{1,5}}))?(?:/\S*)?")


class AlvoErrado(Exception):
    """Mensagem pronta para mostrar ao usuário."""


def instalado(programa):
    """O programa existe nesta máquina?"""
    return manual.caminho(nome_oficial(programa)) is not None


def escolher(objetivo):
    """(opção a usar, opção principal que falta ou None). Sem nada instalado, fica a principal."""
    opcoes = objetivo["opcoes"]
    pronta = next((o for o in opcoes if instalado(o["programa"])), None)
    if pronta is opcoes[0]:
        return pronta, None
    return pronta or opcoes[0], opcoes[0]


# ---- Alvo ----


def _ip(texto):
    try:
        ip = ipaddress.ip_address(texto)
    except ValueError:
        if re.fullmatch(r"[\d.]+", texto):
            raise AlvoErrado("Este IP está errado. São 4 números de 0 a 255, como 192.168.56.101.") from None
        return None
    if ip.version == 6:
        raise AlvoErrado("Por enquanto, só monto comandos para IPv4.")
    return ip


def _rede(texto):
    if "/" not in texto:
        raise AlvoErrado("Falta o tamanho da rede no fim, como /24 em 192.168.56.0/24.")
    try:
        rede = ipaddress.ip_network(texto, strict=False)
    except ValueError:
        raise AlvoErrado("Esta rede está errada. O formato é 192.168.56.0/24.") from None
    if rede.version == 6:
        raise AlvoErrado("Por enquanto, só monto comandos para IPv4.")
    if rede.prefixlen < MENOR_PREFIXO:
        raise AlvoErrado("Esta rede é grande demais. Use uma parte dela, como /24.")
    return {"alvo": str(rede), "publico": not rede.is_private}


def _maquina(texto):
    if "/" in texto:
        raise AlvoErrado("Escreva só uma máquina, sem http:// e sem /24.")
    if ip := _ip(texto):
        return {"alvo": str(ip), "publico": not ip.is_private}
    if not re.fullmatch(rf"{HOST}|{NOME}", texto):
        raise AlvoErrado("Não reconheci este alvo. Use um IP, como 192.168.56.101, ou um nome.")
    return {"alvo": texto, "publico": _nome_publico(texto)}


def _site(texto):
    m = SITE.fullmatch(texto)
    if not m or int(m[3] or 1) not in range(1, 65536):
        raise AlvoErrado("Não reconheci este endereço. O formato é http://192.168.56.101 ou example.com.")
    comeco, host, porta = m[1] or "", m[2], m[3]
    ip = _ip(host)
    fim = f":{porta}" if porta else ""
    return {
        "alvo": f"{comeco}{host}{fim}",  # sem o caminho: ele não muda o reconhecimento
        "host": host,
        "portas": porta or {"http://": "80", "https://": "443"}.get(comeco, "80,443"),
        "porta_segura": porta or "443",
        "seguro": host + fim,
        "publico": not ip.is_private if ip else _nome_publico(host),
    }


def _dominio(texto):
    m = SITE.fullmatch(texto)
    if not m or not re.fullmatch(HOST, m[2]):
        raise AlvoErrado("Não reconheci este domínio. O formato é example.com.")
    return {"alvo": curiosidades.principal(m[2]), "publico": True}


def _nome_publico(nome):
    """Um nome pode ser da internet, a não ser que não tenha ponto ou tenha um final só de rede interna."""
    final = nome.lower().rsplit(".", 1)[-1]
    return "." in nome and final not in curiosidades.FINAIS_DE_TESTE | curiosidades.INTERNOS


LEITORES = {"rede": _rede, "maquina": _maquina, "site": _site, "dominio": _dominio}


def ler_alvo(tipo, texto):
    """{alvo, publico…} para preencher o comando. Lança AlvoErrado, com o que a pessoa deve corrigir."""
    texto = texto.strip()
    if not texto:
        raise AlvoErrado("Escreva o alvo.")
    return LEITORES[tipo](texto)


def sugerir(tipo, investigado="", fixo=""):
    """Alvos para já deixar preenchidos: o fixo, o da investigação e, para redes, as desta VM."""
    do_fixo = {"maquina": fixo, "site": fixo and f"http://{fixo}"}.get(tipo, "")
    sugestoes = [do_fixo, investigado]
    if tipo == "rede":
        redes = [r.network for r in redes_da_maquina() if MENOR_PREFIXO <= r.network.prefixlen <= 30]
        sugestoes += map(str, redes)
    prontas = []
    for texto in sugestoes:
        try:
            prontas.append(ler_alvo(tipo, texto)["alvo"])
        except AlvoErrado:
            continue
    return list(dict.fromkeys(prontas))


# ---- Comando ----


def tem_velocidade(opcao):
    """A opção de velocidade só existe no nmap."""
    return "{vel}" in opcao["comando"]


def montar(opcao, alvo, velocidade=NORMAL):
    """Comando pronto. alvo é a resposta de ler_alvo."""
    return opcao["comando"].format(vel=VELOCIDADES[velocidade]["opcao"], **alvo)


def instalar(opcao, ferramentas):
    """Comando que instala o programa da opção."""
    return f"sudo apt install {ferramentas[nome_oficial(opcao['programa'])]['pacote']}"


def nivel(opcao, ferramentas):
    """Contato que a ferramenta tem com o alvo: passivo, leve ou ativo."""
    return ferramentas[nome_oficial(opcao["programa"])]["nivel"]
