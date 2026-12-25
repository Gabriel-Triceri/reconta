"""Pesquisa sozinho, em APIs públicas, informações extras sobre o que apareceu no texto.

- endoflife.date: se a versão de um programa ainda recebe correções. Envia só o nome do programa.
- RDAP: registro público de um domínio. Envia só o domínio principal ao órgão que cuida dele.

IPs e nomes internos nunca são enviados. Nada é gravado em disco: as respostas ficam na memória.
"""

import datetime
import re

from comum import BASE, HOST, carregar
from rede import baixar

SUPORTE = "https://endoflife.date/api/v1/products"
SERVIDORES_RDAP = "https://data.iana.org/rdap/dns.json"
ESPERA = 12  # segundos: é um extra, não vale fazer a pessoa esperar
FINAIS_DE_TESTE = {"example", "invalid", "localhost", "test", "arpa", "local", "onion"}
INTERNOS = {
    "lan",
    "internal",
    "intranet",
    "home",
    "corp",
    "localdomain",
    "htb",
    "thm",
}  # redes e laboratórios
_memoria = {}
COMPOSTOS = carregar("dominio.json")["finais_compostos"]  # "com" em com.br, por país


def _consultar(url):
    if url not in _memoria:
        _memoria[url] = baixar(url, ESPERA)
    return _memoria[url]


def data(texto):
    """2027-08-13T04:00:00Z vira 13/08/2027."""
    return "/".join(reversed(texto[:10].split("-")))


def anos_desde(texto):
    """Anos completos desde uma data no formato 2016-03-08…"""
    hoje = datetime.date.today()
    ano, mes, dia = (int(n) for n in texto[:10].split("-"))
    return hoje.year - ano - ((hoje.month, hoje.day) < (mes, dia))


def _numeros(versao):
    return [int(n) for n in re.findall(r"\d+", versao)]


def suporte(versao):
    """Conta se a versão ainda recebe correções. Recebe um item de achar_versoes; devolve texto ou None."""
    produto = next((p.get("suporte") for p in BASE["produtos"] if p["nome"] == versao["nome"]), None)
    if not produto:
        return None
    linhas = _consultar(f"{SUPORTE}/{produto}/")["result"]["releases"]
    numero, nome = versao["versao"], f"{versao['nome']} {versao['versao']}"
    minha = max(
        (r for r in linhas if f"{numero}.".startswith(f"{r['name']}.")),
        key=lambda r: len(r["name"]),
        default=None,
    )
    atual = next((r for r in linhas if not r["isEol"] and r.get("latest")), None)
    nova = f" A linha mais nova está na {atual['latest']['name']}." if atual and atual is not minha else ""
    if not minha:
        antiga = linhas and _numeros(numero) < min(_numeros(r["name"]) for r in linhas)
        return f"{nome} é mais antiga que todas as versões acompanhadas.{nova}" if antiga else None
    if minha["isEol"]:
        quando = f" desde {data(minha['eolFrom'])}" if minha.get("eolFrom") else ""
        texto = f"{nome} não recebe mais correções oficiais{quando}.{nova}"
    else:
        ultima = (minha.get("latest") or {}).get("name", "")
        texto = f"A linha {minha['name']} do {versao['nome']} ainda recebe correções."
        if ultima != numero and _numeros(ultima) >= _numeros(numero):
            texto += f" A mais nova dela é a {ultima}; esta é a {numero}."
    if versao["distro"]:
        texto += " A distribuição do sistema pode manter correções próprias por mais tempo."
    return texto


def suporte_ja_consultado(versao):
    """O mesmo texto de suporte, sem usar a internet, ou None se ainda não foi consultado."""
    produto = next((p.get("suporte") for p in BASE["produtos"] if p["nome"] == versao["nome"]), None)
    return suporte(versao) if f"{SUPORTE}/{produto}/" in _memoria else None


def principal(dominio):
    """Domínio que foi registrado: loja.exemplo.com.br vira exemplo.com.br."""
    partes = dominio.lower().rstrip(".").split(".")
    # só finais conhecidos: em intranet.usp.br, o domínio é usp.br, e o nome interno não pode ser enviado
    composto = (
        len(partes) > 2 and len(partes[-1]) == 2 and partes[-2] in COMPOSTOS.get(partes[-1], COMPOSTOS["*"])
    )
    return ".".join(partes[-3 if composto else -2 :])


def _servidor(dominio):
    """Endereço do RDAP que cuida do final do domínio, ou None. Um final interno não aparece na lista."""
    final = dominio.rsplit(".", 1)[-1]
    if not re.fullmatch(HOST, dominio) or final in FINAIS_DE_TESTE:
        return None
    return next(
        (urls[0] for finais, urls in _consultar(SERVIDORES_RDAP)["services"] if final in finais), None
    )


def _titular(entidade):
    """Nome da empresa dona. De uma pessoa, o nome não é mostrado."""
    campos = {campo[0]: campo[3] for campo in entidade.get("vcardArray", ["", []])[1]}
    if campos.get("kind") == "org" and campos.get("fn"):
        return campos["fn"]
    return "pessoa física ou não informado" if campos.get("kind") == "individual" else None


def dados_registro(dominio):
    """{criado, vence, titular, dnssec} do RDAP, ou None se o final do domínio não tiver essa consulta."""
    dominio = principal(dominio)
    servidor = _servidor(dominio)
    if not servidor:
        return None
    dados = _consultar(f"{servidor.rstrip('/')}/domain/{dominio}")
    datas = {e["eventAction"]: e["eventDate"] for e in dados.get("events", [])}
    dono = next((e for e in dados.get("entities", []) if "registrant" in e.get("roles", [])), None)
    return {
        "criado": datas.get("registration"),
        "vence": datas.get("expiration"),
        "titular": _titular(dono) if dono else None,
        "dnssec": bool(dados.get("secureDNS", {}).get("delegationSigned")),
    }


def registro(dominio):
    """Conta desde quando o domínio existe, quando vence e de quem é. Devolve texto ou None."""
    dados = dados_registro(dominio)
    if not dados:
        return None
    partes = []
    if criado := dados["criado"]:
        anos = anos_desde(criado)
        partes.append(f"existe desde {data(criado)}" + (f" (há {anos} anos)" if anos > 1 else ""))
    if dados["vence"]:
        partes.append(f"vence em {data(dados['vence'])}")
    if not partes:
        return None
    texto = f"{principal(dominio)} {' e '.join(partes)}."
    if dados["titular"]:
        texto += f" Titular: {dados['titular'].rstrip('.')}."
    return texto + (" Usa DNSSEC, que protege o DNS." if dados["dnssec"] else "")


def pesquisar(versoes, dominio):
    """Gera (texto, fonte) para cada curiosidade achada. Se uma consulta falhar, segue sem ela."""
    tarefas = [(suporte, v, f"endoflife.date. Enviei só o nome {v['nome']}") for v in versoes]
    if dominio:
        tarefas.append((registro, dominio, f"RDAP. Enviei só {principal(dominio)}"))
    for funcao, dado, fonte in tarefas:
        try:
            texto = funcao(dado)
        except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError):
            continue  # sem internet, fora do ar ou formato novo: é só um extra
        if texto:
            yield texto, fonte
