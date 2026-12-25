"""Lê resultados de rede interna: nbtscan, smbclient, enum4linux e snmpwalk."""

import re

from comum import RES, bloco

IP = r"(?:\d{1,3}\.){3}\d{1,3}"
NBT = re.compile(
    rf"^({IP})\s+(\S+)\s+(?:(<server>)\s+)?(\S+)\s+((?:[0-9a-f]{{2}}[:-]){{5}}[0-9a-f]{{2}})$", re.I
)
NOME_NBT = re.compile(r"^-?\s*(\S+)\s+<([0-9a-f]{2})>\s+(?:-\s+)?.*?(UNIQUE|GROUP|ACTIVE)", re.I)
PASTA = re.compile(r"^(\S.*?)\s{2,}(Disk|IPC|Printer)(?:\s+(.*))?$")
ERRO_NT = re.compile(r"NT_STATUS_\w+")
SNMP = re.compile(r"^((?:iso|\.1|[\w-]+::)\S*) = (?:[\w-]+: )?(.*)$")
MAX = 12
CAMPOS_SNMP = {  # fim do número, ou nome, de cada dado do sistema
    "1": ("sysDescr", "Sistema"),
    "5": ("sysName", "Nome"),
    "6": ("sysLocation", "Lugar"),
    "3": ("sysUpTime", "Ligado há"),
}
SENHAS_PADRAO = ("public", "private")


def _alerta(chave, prova=(), **dados):
    """Alerta com o texto de ferramentas.json."""
    titulo, texto, grau = RES["rede_interna"][chave]
    return bloco("alerta", titulo, texto.format(**dados), grau=grau, prova=list(prova)[:3])


def _erros(texto):
    """Explica os códigos NT_STATUS, que o Windows e o Samba usam."""
    codigos = dict.fromkeys(ERRO_NT.findall(texto))
    return [
        bloco("mensagem", *RES["nt_status"][c], resumo=f"{RES['nt_status'][c][0]}.")
        for c in codigos
        if c in RES["nt_status"]
    ]


def _aba(aba, titulo, pares, nota, **dados):
    """Lista que ganha a própria aba no balão."""
    lista = [f"{a}: {b}" for a, b in pares[:MAX]]
    if len(pares) > MAX:
        lista.append(f"… e mais {len(pares) - MAX}")
    texto = "\n".join([*lista, nota])
    return bloco("mensagem", titulo, texto, aba=aba, pares=pares, total=len(pares), nota=nota, **dados)


def nbtscan(linhas):
    """Nomes do Windows na rede. Devolve (blocos, linhas desconhecidas)."""
    achadas = [m for linha in linhas if (m := NBT.match(linha))]
    if achadas:
        n = len(achadas)
        pares = [(m[1], m[2] + (", compartilha pastas" if m[3] else "")) for m in achadas]
        nota = "Quem não aparece pode estar ligado e só não usar NetBIOS."
        if n == 1:
            return [bloco("dica", f"{pares[0][0]}: {pares[0][1]}", nota, resumo="1 máquina respondeu.")], []
        resumo = f"{n} máquinas responderam."
        return [_aba("Nomes", "Nomes na rede Windows", pares, nota, resumo=resumo)], []
    if nomes := _nomes(linhas):
        return [_bloco_nomes(nomes, resumo="1 máquina respondeu.")], []
    texto = "Pode ser que nenhuma máquina use NetBIOS, que vem desligado em muitos sistemas novos."
    texto += "\nPróximo passo: confira a faixa e procure as máquinas com nmap -sn."
    return [bloco("mensagem", "Ninguém respondeu", texto, resumo="Nenhum nome encontrado.")], []


def _bloco_nomes(nomes, **dados):
    return _aba("Nomes", "Nomes desta máquina", nomes, "São os nomes que ela usa na rede Windows.", **dados)


def _nomes(linhas):
    """Nomes NetBIOS com o que os códigos de cada um querem dizer."""
    vistos = {}
    for linha in linhas:
        if (m := NOME_NBT.match(linha)) and (serve := RES["netbios"].get(m[2].lower())):
            if m[2] == "00" and "GROUP" in linha.upper():
                serve = "nome do grupo ou domínio"
            vistos.setdefault(m[1], {})[serve] = True
    return [(nome, ", ".join(serve)) for nome, serve in vistos.items()]


def _pastas(linhas):
    """[(nome, tipo, comentário)] da lista do smbclient, que o enum4linux também usa."""
    pastas = [(m[1], m[2], m[3] or "") for linha in linhas if (m := PASTA.match(linha))]
    return [p for p in dict.fromkeys(pastas) if p[0] != "Sharename"]


def _bloco_pastas(pastas):
    pares = [
        (nome, RES["pastas"].get(nome.upper(), RES["tipos_pasta"][tipo]) + (f" ({nota})" if nota else ""))
        for nome, tipo, nota in pastas
    ]
    n = len(pastas)
    resumo = "1 compartilhamento." if n == 1 else f"{n} compartilhamentos."
    nota = "Os nomes com $ no fim são do sistema."
    return _aba("Pastas", "Pastas e impressoras compartilhadas", pares, nota, resumo=resumo)


def smbclient(linhas, usadas=None):
    """Lista de compartilhamentos do smbclient -L."""
    texto, usadas, blocos = "\n".join(linhas), usadas or {}, []
    pastas = _pastas(linhas)
    if pastas:
        blocos.append(_bloco_pastas(pastas))
        if "Anonymous login successful" in texto or ("-N" in usadas and "-U" not in usadas):
            blocos.append(_alerta("lista_sem_senha", [f"{n}  {t}" for n, t, _ in pastas]))
    blocos += _erros(texto) if not pastas else []
    return blocos, [] if blocos else linhas


def _usuarios(texto):
    return set(re.findall(r"^user:\[([^\]]+)\] rid:", texto, re.M)) | set(
        re.findall(r"^username: (\S.*)$", texto, re.M)
    )


def _abertas(texto):
    """Pastas que deixam ver o conteúdo sem senha, nos dois formatos do enum4linux."""
    antigas = re.findall(r"^//[^/\s]+/(\S+)\s+Mapping: OK,?\s+Listing: OK", texto, re.M)
    novas = re.findall(r"^\[\*\] Testing share (.+)\n\[\+\] Mapping: OK, Listing: OK", texto, re.M)
    return [p for p in dict.fromkeys(antigas + novas) if p.upper() != "IPC$"]


def enum4linux(linhas):
    """Resultado do enum4linux ou do enum4linux-ng."""
    texto, blocos = "\n".join(linhas), []
    if re.search(r"neither SMB nor LDAP are accessible|^\[E\] Server doesn't allow session", texto, re.M):
        aberto = "doesn't allow session" in texto
        titulo, explica = RES["rede_interna"]["fechado" if aberto else "sem_resposta"]
        return [bloco("mensagem", titulo, explica, resumo=titulo + ".")], []
    dados = []
    if m := re.search(r"Got domain/workgroup name: (\S+)", texto):
        dados.append(f"Grupo ou domínio: {m[1]}")
    if m := re.search(r"^NetBIOS computer name: (\S+)", texto, re.M):
        dados.append(f"Nome: {m[1]}")
    if m := re.search(r"^OS: (?!''|unknown)(\S.*)$", texto, re.M):
        dados.append(f"Sistema: {m[1]}")
    if dados:
        blocos.append(bloco("dica", "O que a máquina conta", "\n".join(dados)))
    if (nomes := _nomes(linhas)) and not any(d.startswith("Nome:") for d in dados):
        blocos.append(_bloco_nomes(nomes))
    novas = re.findall(r"^(\S[^\n:]*):\ncomment: (.*)\ntype: (Disk|IPC|Printer)", texto, re.M)
    pastas = _pastas(linhas) or [(n, t, c.strip("'")) for n, c, t in novas]
    if pastas:
        blocos.append(_bloco_pastas(pastas))
    blocos += _alertas_smb(texto)
    n = sum(b["tipo"] == "alerta" for b in blocos)
    blocos.insert(
        0, bloco("mensagem", "Terminou de perguntar", RES["rede_interna"]["fim"], resumo="Rede Windows.")
    )
    return blocos, [] if pastas or dados or n else linhas


def _alertas_smb(texto):
    """O que enfraquece a máquina, com a linha que mostra."""
    blocos = []

    def linha(padrao):
        return [m[0].strip() for m in re.finditer(padrao, texto, re.M)]

    if prova := linha(r"^.*(?:allows sessions using username ''|authentication via username '' and).*$"):
        blocos.append(_alerta("anonimo", prova))
    if abertas := _abertas(texto):
        blocos.append(
            _alerta(
                "pasta_aberta", [f"{p}: listagem permitida" for p in abertas], nomes=", ".join(abertas[:5])
            )
        )
    if n := len(_usuarios(texto)):
        blocos.append(_alerta("usuarios", [f"{n} usuário{'s' if n > 1 else ''} na resposta"], n=n))
    if prova := linha(r"^SMB 1\.0: true$"):
        blocos.append(_alerta("smb1", prova))
    if prova := linha(r"^SMB signing required: false$"):
        blocos.append(_alerta("assinatura", prova))
    fracos = linha(r"^(?:Minimum password length: (?:None|none|[0-7])|Lockout threshold: (?:None|none|0))$")
    if fracos:
        blocos.append(_alerta("politica", fracos))
    return blocos


def snmpwalk(linhas, usadas=None):
    """Dados que o SNMP entrega."""
    texto, usadas = "\n".join(linhas), usadas or {}
    achados = [m for linha in linhas if (m := SNMP.match(linha))]
    if not achados:
        for padrao, chave in (
            (r"^Timeout: No Response", "snmp_mudo"),
            (r"Unknown Object Identifier", "snmp_nome"),
            (r"No securityName|No Such Object|authorizationError", "snmp_falta"),
        ):
            if re.search(padrao, texto, re.M):
                titulo, explica = RES["rede_interna"][chave]
                return [bloco("mensagem", titulo, explica, resumo=titulo + ".")], []
        return [], linhas
    dados = {}
    for m in achados:
        for fim, (nome, rotulo) in CAMPOS_SNMP.items():
            if m[1] in (f"SNMPv2-MIB::{nome}.0", f"iso.3.6.1.2.1.1.{fim}.0", f".1.3.6.1.2.1.1.{fim}.0"):
                valor = m[2].strip('"')
                dados[rotulo] = re.sub(r"^\(\d+\)\s*", "", valor)[:120]
    n = len(achados)
    blocos = [
        bloco(
            "mensagem",
            f"{n} respostas do aparelho" if n > 1 else "1 resposta do aparelho",
            RES["rede_interna"]["snmp_fim"],
            resumo="O SNMP respondeu.",
        )
    ]
    if dados:
        blocos.append(
            bloco("dica", "O que a máquina conta", "\n".join(f"{k}: {v}" for k, v in dados.items()))
        )
    comunidade = usadas.get("-c")
    if str(usadas.get("-v")) == "3":
        return blocos, []
    chave = "snmp_padrao" if comunidade in SENHAS_PADRAO else "snmp_aberto"
    blocos.append(_alerta(chave, [m[0][:110] for m in achados[:2]], nome=comunidade))
    return blocos, []
