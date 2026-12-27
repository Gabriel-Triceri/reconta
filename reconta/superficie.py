"""Junta o que já se sabe de um domínio e separa o que é dele do que é de outras empresas.

- Uma lista só de nomes, com quem achou cada um: certificados, subfinder, amass e theHarvester.
- O endereço de cada nome, pelo DNS do Google, sem falar com a máquina.
- Os serviços de fora ligados ao domínio.
- O que falta saber antes do primeiro scan.

As consultas só acontecem quando a pessoa clica em Investigar. Os nomes e as respostas ficam só na memória.
De quem é um IP é uma pista: o nome da rede não prova quem é o dono da máquina.
"""

import ipaddress
import re
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import NamedTuple

import curiosidades
import dominio
import ip_publico
from comum import HOST
from dominio import DADOS, ERROS, FALHOU
from leitor_nomes import pista
from rede import baixar

CERTIFICADOS = "certificados"
SUA_LISTA = "sua lista"  # nomes selecionados sem o comando que os achou
FERRAMENTAS = {"subfinder": "subfinder", "amass": "amass", "theHarvester": "theHarvester"}
MAX_CONSULTAS = 30  # nomes perguntados ao DNS em cada investigação
MAX_DONOS = 10  # IPs novos perguntados ao RIPEstat
MAX_GUARDADOS = 500  # nomes na memória, por domínio
JUNTAS, JUNTAS_DONOS = 8, 4  # consultas ao mesmo tempo
CNAME = 5
FORA, CONFIRME, PODE, INTERNO = "fora", "confirme", "pode", "interno"
OK, FALTA, ESPERANDO = "ok", "falta", "esperando"
NOME_NA_LINHA = re.compile(rf"^({HOST})(?=$|[:\s])")
_vistos = {}  # {domínio: {nome: ferramentas que o acharam}}
_memoria = {}


class Item(NamedTuple):
    """Uma linha da tela Antes do primeiro scan."""

    estado: str
    titulo: str
    texto: str


# ---- Uma lista só de nomes ----


def anotar(r):
    """Guarda os nomes que uma ferramenta de subdomínios achou. Devolve {domínio: quantos são novos}."""
    novos = {}
    for ferramenta, alvo, linhas in r["secoes"]:
        if ferramenta not in FERRAMENTAS:
            continue
        # sem o comando, o formato é de lista de nomes, mas não dá para saber qual ferramenta a fez
        fonte = FERRAMENTAS[ferramenta] if alvo else SUA_LISTA
        for linha in linhas:
            m = NOME_NA_LINHA.match(linha.strip())
            nome = m[1].lower() if m else ""
            principal = dominio.investigavel(nome)
            if not principal or nome == principal or (alvo and principal != dominio.investigavel(alvo)):
                continue
            guardados = _vistos.setdefault(principal, {})
            novos.setdefault(principal, 0)
            if nome not in guardados:
                if len(guardados) >= MAX_GUARDADOS:
                    continue
                novos[principal] += 1
            guardados.setdefault(nome, set()).add(fonte)
    return novos


def anotados(principal):
    """Quantos nomes deste domínio as ferramentas da pessoa já acharam."""
    return len(_vistos.get(principal, {}))


def nomes(principal, r):
    """{nome: fontes que o acharam}, os que mais ajudam primeiro."""
    juntos = {nome: set(fontes) for nome, fontes in list(_vistos.get(principal, {}).items())}
    if isinstance(r.get("nomes"), dict):
        for nome in r["nomes"]["nomes"]:
            juntos.setdefault(nome, set()).add(CERTIFICADOS)

    def ordem(nome):
        return (nome != f"www.{principal}", not sugere(nome, principal), -len(juntos[nome]), nome)

    return {nome: sorted(juntos[nome]) for nome in sorted(juntos, key=ordem)}


def por_fonte(juntos):
    """{fonte: quantos nomes ela achou}, da que achou mais para a que achou menos."""
    contagem = {}
    for fontes in juntos.values():
        for fonte in fontes:
            contagem[fonte] = contagem.get(fonte, 0) + 1
    return dict(sorted(contagem.items(), key=lambda par: (-par[1], par[0])))


def sugere(nome, principal):
    """O que o nome sugere, como ambiente de teste, ou None."""
    return pista(nome.removesuffix(f".{principal}"))


# ---- O endereço de cada nome ----


def _perguntar(nome):
    """{ips, apelido, existe} de um nome, ou FALHOU."""
    if nome not in _memoria:
        try:
            dados = baixar(dominio.DNS.format(nome, "A"), dominio.ESPERA)
            if dados["Status"] not in (dominio.NOERROR, dominio.NXDOMAIN):
                return FALHOU
            respostas = dados.get("Answer", [])
            apelidos = [a["data"].rstrip(".").lower() for a in respostas if a["type"] == CNAME]
            ips = [str(ipaddress.ip_address(a["data"])) for a in respostas if a["type"] == dominio.TIPOS["A"]]
            _memoria[nome] = {"ips": ips, "apelidos": apelidos, "existe": dados["Status"] == dominio.NOERROR}
        except ERROS:
            return FALHOU
    return _memoria[nome]


def enderecos(principal, juntos):
    """{nomes: {nome: resposta}, coringa: IPs que o domínio dá para qualquer nome}, ou FALHOU."""
    escolhidos = list(juntos)[:MAX_CONSULTAS]
    if not escolhidos:
        return {"nomes": {}, "coringa": []}
    inventado = f"{uuid.uuid4().hex[:12]}.{principal}"  # só responde se o domínio aceitar qualquer nome
    with ThreadPoolExecutor(JUNTAS) as equipe:
        *respostas, qualquer = equipe.map(_perguntar, [*escolhidos, inventado])
    _memoria.pop(inventado, None)
    if all(x == FALHOU for x in respostas):
        return FALHOU
    coringa = qualquer["ips"] if qualquer != FALHOU else []
    return {"nomes": dict(zip(escolhidos, respostas, strict=True)), "coringa": coringa}


def outros_donos(r):
    """{ip: empresa} dos IPs que só apareceram nos nomes."""
    if not isinstance(r.get("enderecos"), dict):
        return {}
    achados = [
        ip
        for resposta in r["enderecos"]["nomes"].values()
        if resposta != FALHOU
        for ip in resposta["ips"]
        if ip not in (r.get("donos") or {})
    ]
    novos = [ip for ip in dict.fromkeys(achados) if ipaddress.ip_address(ip).is_global][:MAX_DONOS]
    with ThreadPoolExecutor(JUNTAS_DONOS) as equipe:
        return dict(zip(novos, equipe.map(lambda ip: ip_publico.consultar("rede", ip), novos), strict=True))


def separar(principal, r):
    """(nomes que têm endereço, nomes que não têm, nomes ainda sem consulta)."""
    com, sem, sem_consulta = [], [], []
    respostas = r["enderecos"]["nomes"] if isinstance(r.get("enderecos"), dict) else {}
    for nome in nomes(principal, r):
        resposta = respostas.get(nome, FALHOU)
        lista = sem_consulta if resposta == FALHOU else com if resposta["ips"] else sem
        lista.append(nome)
    return com, sem, sem_consulta


def so_coringa(nome, r):
    """Diz se o endereço do nome é o mesmo que o domínio dá para qualquer nome inventado."""
    coringa = set(r["enderecos"]["coringa"])
    return bool(coringa) and set(r["enderecos"]["nomes"][nome]["ips"]) <= coringa


# ---- Quem trabalha para o domínio ----


def _conhecido(servidor, lista):
    """Nome da empresa em uma lista de finais, ou None."""
    return next((empresa for fim, empresa in lista.items() if f".{servidor}".endswith(f".{fim}")), None)


def quem_cuida_do_dns(principal, dns):
    """Empresa que responde pelo DNS do domínio, ou None se a consulta não trouxe isso."""
    servidores = dns.get("ns")
    if not servidores:
        return None
    servidor = servidores[0]
    if servidor == principal or servidor.endswith(f".{principal}"):
        return "o próprio domínio"
    if re.search(r"\.awsdns-\d+\.", servidor):
        return "Amazon Route 53"
    return _conhecido(servidor, DADOS["dns"]) or curiosidades.principal(servidor)


def quem_emite(dns):
    """(título, texto, classe) sobre quem pode emitir certificado, ou None se não deu para saber."""
    regras = dns.get("caa")
    if regras is None:
        return None
    if not regras:
        return tuple(DADOS["caa"]["falta"])
    titulo, texto, classe = DADOS["caa"]["tem"]
    quem = ", ".join(e for e in regras if e) or "ninguém"
    return titulo, texto.format(quem), classe


def contas(dns):
    """Serviços em que alguém provou ser dono do domínio, pelos textos do DNS."""
    textos = "\n".join(dns.get("txt") or []).lower()
    return [servico for marca, servico in DADOS["contas"].items() if marca.lower() in textos]


def servicos(principal, r):
    """[(nome, serviço de fora, se o destino ainda existe)] dos nomes que são apelidos."""
    if not isinstance(r.get("enderecos"), dict):
        return []
    lista = []
    for nome, resposta in r["enderecos"]["nomes"].items():
        if resposta == FALHOU:
            continue
        fora = [a for a in resposta["apelidos"] if a != principal and not a.endswith(f".{principal}")]
        if fora:
            conhecido = next(filter(None, (_conhecido(a, DADOS["servicos"]) for a in fora)), None)
            lista.append((nome, conhecido or curiosidades.principal(fora[0]) or fora[0], resposta["existe"]))
    return lista


# ---- Antes do primeiro scan ----


def donos(r):
    """{ip: empresa} de todos os IPs consultados."""
    return {**(r.get("donos") or {}), **(r.get("outros_donos") or {})}


def ips(principal, r):
    """{ip: nomes que o usam}, do domínio e dos subdomínios."""
    juntos = {}
    if isinstance(r.get("dns"), dict):
        for ip, usam in r["dns"]["ips"].items():
            juntos[ip] = [f"www.{principal}" if n == "www" else n for n in usam]
    if isinstance(r.get("enderecos"), dict):
        for nome, resposta in r["enderecos"]["nomes"].items():
            for ip in resposta["ips"] if resposta != FALHOU else []:
                usam = juntos.setdefault(ip, [])
                if nome not in usam:
                    usam.append(nome)
    return juntos


def alvos(principal, r):
    """{grupo: [(ip, empresa, nomes)]}: o que é de outra empresa, o que confirmar e o que pode entrar."""
    grupos = {FORA: [], CONFIRME: [], PODE: [], INTERNO: []}
    empresas = donos(r)
    terceiros = {nome: servico for nome, servico, _ in servicos(principal, r)}
    for ip, usam in ips(principal, r).items():
        rede = empresas.get(ip)
        empresa = rede["dono"] if isinstance(rede, dict) else ""
        baixo = empresa.lower()
        servico = next((terceiros[n] for n in usam if n in terceiros), None)
        if not ipaddress.ip_address(ip).is_global:
            grupo, empresa = INTERNO, "IP interno"
        elif any(c in baixo for c in DADOS["cdns"]) or servico:
            grupo, empresa = FORA, servico or empresa
        elif not empresa or any(h in baixo for h in DADOS["hospedagens"]):
            grupo, empresa = CONFIRME, empresa or "não sei de quem é"
        else:
            grupo = PODE
        grupos[grupo].append((ip, empresa, usam))
    return grupos


def falhas(r):
    """Consultas que não responderam."""
    return dominio.falhas(r) + (["enderecos"] if r.get("enderecos") == FALHOU else [])


def completo(r):
    """Diz se todas as consultas já terminaram, com ou sem resposta."""
    return dominio.completo(r) and "enderecos" in r and "outros_donos" in r


def antes_do_scan(principal, r):
    """Lista de Item com o que já se sabe sem tocar no alvo e o que falta."""
    return [_item_dono(r), _item_nomes(principal, r), _itemips(principal, r), _item_terceiros(principal, r)]


def _item_dono(r):
    registro = r.get("registro", ESPERANDO)
    if registro == ESPERANDO:
        return Item(ESPERANDO, "Registro do domínio", "Consultando…")
    if registro == FALHOU:
        return Item(FALTA, "Registro do domínio", "A consulta falhou. Tente de novo na aba Resumo.")
    if not registro or not registro["criado"]:
        return Item(FALTA, "Registro do domínio", "Este final não tem consulta pública. Pergunte ao cliente.")
    return Item(OK, "Registro do domínio", f"Criado em {curiosidades.data(registro['criado'])}")


def _item_nomes(principal, r):
    if "nomes" not in r:
        return Item(ESPERANDO, "Nomes", "Consultando…")
    juntos = nomes(principal, r)
    fontes = por_fonte(juntos)
    if not set(fontes) - {CERTIFICADOS}:
        achou = f"{quantos(len(juntos), 'nome')}, só de certificados. " if juntos else "Nenhum nome ainda. "
        return Item(FALTA, "Nomes", f"{achou}Rode o subfinder para achar os que faltam.")
    return Item(OK, "Nomes", f"{quantos(len(juntos), 'nome')}, de {quantos(len(fontes), 'fonte')}")


def _itemips(principal, r):
    if not completo(r):
        return Item(ESPERANDO, "IPs", "Consultando…")
    juntos = ips(principal, r)
    if not juntos:
        return Item(FALTA, "IPs", "Não achei nenhum IPv4. Pergunte ao cliente.")
    sem_dono = [ip for ip, empresa, _ in alvos(principal, r)[CONFIRME] if empresa == "não sei de quem é"]
    if sem_dono:
        return Item(FALTA, "IPs", f"{quantos(len(juntos), 'IP')}. Sem empresa conhecida: {_lista(sem_dono)}")
    return Item(OK, "IPs", f"{quantos(len(juntos), 'IP')}, com a empresa de cada um")


def _item_terceiros(principal, r):
    if not completo(r):
        return Item(ESPERANDO, "O que é de outra empresa", "Consultando…")
    grupos = alvos(principal, r)
    fora, confirme = grupos[FORA], [x for x in grupos[CONFIRME] if x[1] != "não sei de quem é"]
    if not fora and not confirme:
        return Item(OK, "O que é de outra empresa", "Não achei IP de CDN, serviço ou hospedagem conhecida")
    partes = []
    if fora:
        empresas = _lista(list(dict.fromkeys(e for _, e, _ in fora))).rstrip(".")
        partes.append(f"{_lista([ip for ip, _, _ in fora])}: {empresas}. A autorização do cliente não basta.")
    if confirme:
        partes.append(f"{_lista([ip for ip, _, _ in confirme])}: hospedagem alugada. Confirme com o cliente.")
    n = len(fora) + len(confirme)
    return Item(FALTA, f"{quantos(n, 'IP')} de outra empresa", "\n".join(partes))


def comando(principal, r):
    """O primeiro scan, só com os IPs que não parecem de terceiros, ou None."""
    escolhidos = [ip for ip, _, _ in alvos(principal, r)[PODE]][: dominio.MAX_NO_COMANDO]
    return f"nmap -sV {' '.join(escolhidos)}" if escolhidos else None


# ---- Texto ----


def quantos(n, palavra):
    """1 nome, 2 nomes."""
    return f"{n} {palavra}{'' if n == 1 else 's'}"


def _lista(itens, limite=4):
    resto = len(itens) - limite
    if resto > 0:
        return f"{', '.join(itens[:limite])} e mais {resto}"
    return " e ".join(filter(None, [", ".join(itens[:-1]), itens[-1]]))


def linhas(principal, r):
    """Linhas (nome, valor) que entram no resumo da ficha."""
    lista = []
    if isinstance(r.get("dns"), dict) and (quem := quem_cuida_do_dns(principal, r["dns"])):
        lista.append(("DNS", quem))
    if isinstance(r.get("enderecos"), dict):
        lista.append(("Serviços de fora", str(len(servicos(principal, r)) or "nenhum")))
    return lista


def ficha(principal, r):
    """Texto da ficha inteira, para copiar ou guardar na investigação."""
    *partes, fontes = dominio.ficha(principal, r).split("\n")
    partes += [f"{nome}: {valor}" for nome, valor in linhas(principal, r)]
    if r.get("enderecos") == FALHOU:
        partes.append(f"Não consegui buscar {DADOS['falhas']['enderecos'][0]}.")
    dos_certificados = set(r["nomes"]["nomes"]) if isinstance(r.get("nomes"), dict) else set()
    if anotados(principal):
        partes.append(f"Nomes com os das suas ferramentas: {len(nomes(principal, r))}")
    partes += [
        f"- {nome} (achado por {', '.join(achou)})"
        for nome, achou in nomes(principal, r).items()
        if nome not in dos_certificados
    ]
    if isinstance(r.get("dns"), dict) and (regra := quem_emite(r["dns"])):
        partes.append(regra[0])
    for nome, servico, existe in servicos(principal, r):
        partes.append(f"{nome} usa {servico}{'' if existe else ', mas o destino não existe mais'}")
    if completo(r):
        titulos = {FORA: "De outra empresa", CONFIRME: "Confirmar com o cliente", INTERNO: "IP interno"}
        for grupo, titulo in titulos.items():
            partes += [f"{titulo}: {ip} ({empresa})" for ip, empresa, _ in alvos(principal, r)[grupo]]
    return "\n".join([*partes, fontes])
