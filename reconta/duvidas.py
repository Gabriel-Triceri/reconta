"""Responde dúvidas curtas escritas em português, como "o que é filtered"."""

import re
import shutil
import unicodedata

import comandos
import nmap
from comum import BASE, FERRAMENTAS, bloco


def _simples(s):
    return "".join(c for c in unicodedata.normalize("NFD", s.lower()) if unicodedata.category(c) != "Mn")


def responder_duvida(texto):
    """Blocos que respondem à pergunta, ou [] se nada combinar."""
    t = texto.strip()
    blocos = []
    simples = _simples(t)
    palavras = set(re.findall(r"[\w|]+", simples))
    citadas = [n for n in FERRAMENTAS if n.lower() in palavras or n.lower() in simples.split()]
    citada = next((n for n in citadas if n != "host"), citadas[0] if citadas else None)
    primeira = t.split()[0]
    if not citada and re.match(r"\S+\s+-", t) and shutil.which(primeira):
        return []  # é o comando de outro programa, como ls -la: as opções não são do nmap
    for tok in re.findall(r"(?<!\S)(?:--?|\+)[A-Za-z][\w-]*", t.translate(nmap.TRACOS)):
        if citada and citada != "nmap":
            ops = FERRAMENTAS[citada]["opcoes"]
            achada = comandos.achar(ops, tok, False)
            blocos.append(
                bloco("parte", tok, ops[achada[0]]["texto"])
                if achada
                else comandos.opcao_desconhecida(citada, tok)
            )
            continue
        for nome, _ in nmap.achar_opcao(tok) or []:
            blocos.append(bloco("parte", nome, nmap.OPCOES[nome]["texto"] + ("" if citada else " (no nmap)")))
        if not nmap.achar_opcao(tok):
            blocos.append(comandos.opcao_desconhecida("nmap", tok))
    for estado, e in BASE["estados"].items():
        if estado in palavras:
            blocos.append(
                bloco(
                    "porta",
                    estado,
                    f"{e['significa']}\nAtenção: {e['atencao']}\nPróximo passo: {e['passo']}",
                    estado=estado,
                )
            )
    if blocos:
        return blocos
    if re.search(r"seems down|parece desligado|host.*(desligado|down)", simples):
        m = next(m for m in BASE["mensagens"] if m["titulo"] == "O host parece desligado")
        return [
            bloco(
                "mensagem",
                m["titulo"],
                f"{m['significa']}\nAtenção: {m['atencao']}\nPróximo passo: {m['passo']}",
            )
        ]
    if re.match(r"o que (?:e|significa)\b", simples):
        servico = next((s for s in BASE["servicos"] if s in simples.strip("?! .").split()), None)
        if servico and servico not in FERRAMENTAS:
            extra = BASE["pouco_claros"].get(servico)
            descricao = BASE["servicos"][servico]
            texto = f"{descricao[0].upper()}{descricao[1:]}."
            texto += f" {extra['texto']}\nPróximo passo: {extra['passo']}" if extra else ""
            return [bloco("mensagem", servico, texto)]
    if citada and len(palavras) <= 6:
        f = FERRAMENTAS[citada]
        return [bloco("sugestao", citada, f["descricao"] + " Exemplo:", comando=f["exemplo"])]
    notas = []
    for d in BASE["duvidas"]:
        nota = (
            sum(any(p[:5] == w[:5] and len(p) > 2 for p in palavras) for w in d["palavras"])
            / len(d["palavras"]) ** 0.5
        )
        if nota:
            notas.append((nota, d))
    notas.sort(key=lambda x: -x[0])
    return [bloco("sugestao", d["titulo"], d["texto"], comando=d["comando"]) for _, d in notas[:2]]
