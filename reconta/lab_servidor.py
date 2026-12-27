"""A máquina de mentira do laboratório. Só imita respostas: não executa, não lê e não guarda nada.

Roda dentro de `unshare -rnmp --fork`. Lê uma linha JSON com a máquina, liga os serviços, escreve "pronto"
e espera a entrada fechar. Aí sai, e o Linux encerra tudo o que estiver no espaço de processos dele.
"""

import ctypes
import fcntl
import html
import json
import os
import secrets
import shutil
import signal
import socket
import struct
import sys
import threading
import time
from email.utils import formatdate

SIOCSIFFLAGS, SIOCSIFADDR, SIOCSIFNETMASK = 0x8914, 0x8916, 0x891C
MS_BIND, MS_REC = 4096, 16384
# Interfaces que o Linux pode criar sozinho em um espaço novo. Nascem desligadas e sem endereço.
DE_FABRICA = {"tunl0", "gre0", "gretap0", "erspan0", "sit0", "ip_vti0", "ip6_vti0", "ip6tnl0", "ip6gre0"}
FORMATOS = {".txt": "text/plain", ".css": "text/css", ".svg": "image/svg+xml"}
MAX_PEDIDO, PRAZO, MAX_CONEXOES = 8192, 5.0, 128
MAX_SOBRA = 1 << 20  # fechar com dados por ler derruba a conexão e a resposta se perde
VERSAO_DO_DNS = b"\x07version\x04bind\x00\x00\x10\x00\x03"  # pergunta TXT na classe CHAOS
vagas = threading.BoundedSemaphore(MAX_CONEXOES)


class Recusa(Exception):
    """Motivo, em uma frase, para não ligar a máquina."""


def so_loopback(interfaces):
    """Diz se, fora as de fábrica, a única interface é a lo."""
    return set(interfaces) - DE_FABRICA == {"lo"}


def conferir_espaco(maquina):
    """Só deixa continuar em um espaço fechado, separado do de quem chamou."""
    for chave, tipo, nome in (("rede_de_fora", "net", "rede"), ("montagens_de_fora", "mnt", "arquivos")):
        fora = maquina.get(chave)
        if not fora or fora == os.readlink(f"/proc/self/ns/{tipo}"):
            raise Recusa(f"o espaço de {nome} não está separado")
    if os.getpid() != 1:
        raise Recusa("o espaço de processos não está separado")
    if not so_loopback(nome for _, nome in socket.if_nameindex()):
        raise Recusa("o espaço de rede tem interface além da lo")


def ligar_rede(endereco):
    """Liga a interface lo e põe nela o endereço da máquina."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH14s", b"lo", 0x41, b""))
        for operacao, valor in ((SIOCSIFADDR, endereco), (SIOCSIFNETMASK, "255.255.255.255")):
            dados = struct.pack("16sH2s4s8s", b"lo:1", socket.AF_INET, b"", socket.inet_aton(valor), b"")
            fcntl.ioctl(s, operacao, dados)


def montar(origem, destino, tipo=None, opcoes=0, dados=None):
    """Chama mount(2). Só vale dentro do espaço fechado."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(os.fsencode(origem), os.fsencode(destino), tipo, opcoes, dados):
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()), destino)


def isolar_etc(etc="/etc"):
    """Troca o /etc por uma cópia daqui, com um resolv.conf que só aponta para o DNS do laboratório.

    Montar só por cima do resolv.conf não basta: ele pode ser um link ou faltar, e a montagem cai quando a
    rede de fora grava o arquivo de novo.
    """
    original = os.open(etc, os.O_PATH | os.O_DIRECTORY)
    montar("tmpfs", etc, b"tmpfs", dados=b"mode=755")
    for nome in os.listdir(f"/proc/self/fd/{original}"):
        origem, destino = f"/proc/self/fd/{original}/{nome}", os.path.join(etc, nome)
        if nome == "resolv.conf":
            continue
        if os.path.islink(origem):
            os.symlink(os.readlink(origem), destino)
        elif os.path.isdir(origem):
            os.mkdir(destino)
            montar(origem, destino, opcoes=MS_BIND | MS_REC)
        elif os.path.isfile(origem):
            try:
                shutil.copy(origem, destino)
            except PermissionError:
                pass  # só o administrador lê, e ninguém aqui precisa
    os.close(original)
    with open(os.path.join(etc, "resolv.conf"), "w") as arquivo:
        arquivo.write("nameserver 127.0.0.1\n")


def isolar_arquivos():
    """Esconde os sockets de /run (Docker, D-Bus, resolvedores), que levariam para fora, e troca o DNS."""
    montar("tmpfs", "/run", b"tmpfs", dados=b"mode=755")
    isolar_etc()


def resposta_dns(pedido, versao=""):
    """A resposta a uma pergunta: nenhum nome existe (NXDOMAIN), fora a versão do programa, se houver.

    Um pedido sem pergunta recebe só o cabeçalho com erro, para o nmap ver que a porta está aberta.
    """
    if len(pedido) < 12:
        return b""
    fim = pedido.find(b"\0", 12) + 5
    if not 17 <= fim <= len(pedido):
        return pedido[:2] + b"\x80\x01" + bytes(8)
    pergunta = pedido[12:fim]
    if versao and pergunta.lower() == VERSAO_DO_DNS:
        texto = versao.encode()
        dados = bytes([len(texto)]) + texto
        registro = b"\xc0\x0c\x00\x10\x00\x03" + struct.pack(">IH", 0, len(dados)) + dados
        return pedido[:2] + b"\x85\x80\x00\x01\x00\x01" + bytes(4) + pergunta + registro
    return pedido[:2] + b"\x81\x83\x00\x01" + bytes(6) + pergunta


def responder_dns(s, versao=""):
    """Atende as perguntas que chegam ao socket."""
    while True:
        pedido, origem = s.recvfrom(512)
        resposta = resposta_dns(pedido, versao)
        if resposta:
            s.sendto(resposta, origem)


def ligar_dns(endereco, versao=""):
    """Põe um DNS na porta 53 do endereço."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((endereco, 53))
    threading.Thread(target=responder_dns, args=(s, versao), daemon=True).start()


def escoar(c, limite):
    """Lê e joga fora o que ainda chegar, para fechar sem derrubar a conexão."""
    c.shutdown(socket.SHUT_WR)
    lidos = 0
    while lidos < MAX_SOBRA and time.monotonic() < limite:
        c.settimeout(max(limite - time.monotonic(), 0.01))
        parte = c.recv(1024)
        if not parte:
            return
        lidos += len(parte)


def atender_ssh(c, servico):
    """Manda a faixa de versão e fecha com calma."""
    limite = time.monotonic() + PRAZO
    c.sendall(f"SSH-2.0-{servico['versao']}\r\n".encode("latin-1"))
    if c.recv(1024):
        escoar(c, limite)


def ler_pedido(c, limite):
    """Lê o cabeçalho do pedido, com limite de tamanho e de tempo."""
    pedido = b""
    while len(pedido) < MAX_PEDIDO and time.monotonic() < limite:
        c.settimeout(max(limite - time.monotonic(), 0.01))
        parte = c.recv(1024)
        pedido += parte
        linha, quebra, _ = pedido.partition(b"\n")
        http = linha.rstrip().rsplit(b" ", 1)[-1].startswith(b"HTTP/1.")
        if not parte or b"\r\n\r\n" in pedido or b"\n\n" in pedido or (quebra and not http):
            break
    return pedido


def montar_resposta(pedido, servico):
    """A resposta HTTP para o pedido, em bytes."""
    partes = pedido.split(b"\n", 1)[0].split()
    metodo = partes[0] if len(partes) == 3 and partes[2].startswith(b"HTTP/1.") else b""
    caminho = partes[1].split(b"?")[0].decode("latin-1") if metodo else ""
    pagina = servico.get("paginas", {}).get(caminho)
    titulo = html.escape(servico["titulo"])
    extra, corpo = [], ""
    if not metodo:
        estado = "400 Bad Request"
    elif metodo not in (b"GET", b"HEAD", b"OPTIONS"):
        estado = "405 Method Not Allowed"
        extra = ["Allow: GET, HEAD, OPTIONS"]
    elif metodo == b"OPTIONS":
        estado = "200 OK"
        extra = ["Allow: GET, HEAD, OPTIONS"]
    elif pagina:
        estado = "200 OK"
        corpo = pagina
    elif caminho == "/":
        estado = "200 OK"
        corpo = f"<h1>{titulo}</h1>\n<p>Máquina de treino do laboratório.</p>\n"
    else:
        estado = "404 Not Found"
    if not corpo and metodo != b"OPTIONS":
        corpo = f"<h1>{estado}</h1>\n"
    if corpo and not pagina:
        nome = titulo if estado == "200 OK" else estado
        corpo = f'<!DOCTYPE html>\n<html><head><meta charset="utf-8"><title>{nome}</title></head>\n' + (
            f"<body>\n{corpo}</body></html>\n"
        )
    conteudo = corpo.encode()
    cabecalho = [f"HTTP/1.1 {estado}", f"Date: {formatdate(usegmt=True)}", f"Server: {servico['servidor']}"]
    if servico.get("php"):
        cabecalho.append(f"X-Powered-By: PHP/{servico['php']}")
    cookie = "PHPSESSID" if servico.get("php") else "sessao"
    cabecalho += [f"Set-Cookie: {cookie}={secrets.token_hex(13)}; path=/", *extra]
    cabecalho += [f"Content-Length: {len(conteudo)}", "Connection: close"]
    formato = FORMATOS.get(os.path.splitext(caminho)[1], "text/html") if pagina else "text/html"
    cabecalho.append(f"Content-Type: {formato}; charset=UTF-8")
    inicio = ("\r\n".join(cabecalho) + "\r\n\r\n").encode("latin-1", "replace")
    return inicio if metodo == b"HEAD" else inicio + conteudo


def atender_http(c, servico):
    """Responde um pedido e fecha."""
    limite = time.monotonic() + PRAZO
    pedido = ler_pedido(c, limite)
    if pedido:
        c.settimeout(PRAZO)
        c.sendall(montar_resposta(pedido, servico))
        escoar(c, limite)


def atender_correio(c, servico):
    """Um servidor de e-mail que só se apresenta: não recebe nem envia mensagem."""
    limite = time.monotonic() + PRAZO
    nome = servico["maquina"]
    c.sendall(f"220 {nome} ESMTP Postfix\r\n".encode())
    respostas = {
        b"EHLO": f"250-{nome}\r\n250-SIZE 10240000\r\n250 8BITMIME",
        b"HELO": f"250 {nome}",
        b"QUIT": "221 2.0.0 Bye",
    }
    while time.monotonic() < limite:
        linha = ler_linha(c, limite)
        if not linha:
            return
        verbo = linha[:4].upper()
        c.sendall(respostas.get(verbo, "502 5.5.2 Error: command not recognized").encode() + b"\r\n")
        if verbo == b"QUIT":
            return


def ler_linha(c, limite):
    """Lê uma linha, com limite de tamanho e de tempo. Vazio se a outra ponta fechou."""
    linha = b""
    while len(linha) < 1024 and not linha.endswith(b"\n"):
        c.settimeout(max(limite - time.monotonic(), 0.01))
        parte = c.recv(1)
        if not parte:
            break
        linha += parte
    return linha


ATENDENTES = {"ssh": atender_ssh, "http": atender_http, "correio": atender_correio}


def atender(c, servico):
    """Cuida de uma conexão e devolve a vaga."""
    try:
        with c:
            c.settimeout(PRAZO)
            ATENDENTES[servico["tipo"]](c, servico)
    except OSError:
        pass  # quem conectou desistiu ou demorou demais
    finally:
        vagas.release()


def aceitar(s, servico):
    """Recebe as conexões de um serviço."""
    while True:
        try:
            c, _ = s.accept()
        except OSError:
            time.sleep(0.1)
            continue
        if vagas.acquire(blocking=False):
            threading.Thread(target=atender, args=(c, servico), daemon=True).start()
        else:
            c.close()


def ligar_maquina(maquina):
    """Prepara a rede e põe os serviços para responder, só no endereço da máquina."""
    ligar_rede(maquina["endereco"])
    isolar_arquivos()
    ligar_dns("127.0.0.1")
    for servico in maquina["servicos"]:
        if servico["tipo"] == "dns":
            ligar_dns(maquina["endereco"], servico["versao"])
            continue
        if servico["tipo"] not in ATENDENTES:
            raise Recusa(f"tipo de serviço desconhecido: {servico['tipo']}")
        s = socket.create_server((maquina["endereco"], servico["porta"]), backlog=128)
        threading.Thread(target=aceitar, args=(s, servico), daemon=True).start()


def main():
    """Liga a máquina e espera a entrada fechar."""
    # Como processo 1 do espaço, sinais de lá de dentro não o derrubam, e os órfãos são recolhidos.
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        maquina = json.loads(sys.stdin.buffer.readline())
        conferir_espaco(maquina)
        ligar_maquina(maquina)
        print("pronto", flush=True)
        while sys.stdin.buffer.read(1024):
            pass
    except (Recusa, OSError, AttributeError, KeyError, TypeError, ValueError, OverflowError) as e:
        print(f"erro: {e}", flush=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
