"""Peças comuns dos testes: caminho do código, rede de laboratório e um resultado de exemplo."""

import ipaddress
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "reconta"))

from motor import explicar  # noqa: E402

LAB = [ipaddress.ip_interface("192.168.56.10/24")]
META = """Starting Nmap 7.94SVN ( https://nmap.org ) at 2026-12-24 20:11 UTC
Nmap scan report for 192.168.56.101
Host is up (0.00036s latency).
Not shown: 977 closed tcp ports (reset)
PORT     STATE SERVICE VERSION
21/tcp   open  ftp     vsftpd 2.3.4
22/tcp   open  ssh     OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)
80/tcp   open  http    Apache httpd 2.2.8 ((Ubuntu) DAV/2)
443/tcp  filtered https
MAC Address: 08:00:27:00:00:01 (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 11.41 seconds"""


def ver(texto):
    """Analisa o texto. Devolve (resposta, "tipo:título // tipo:título…")."""
    r = explicar(texto, LAB)
    return r, " // ".join(f"{b['tipo']}:{b['titulo']}" for b in r["blocos"])


def nmap_roda():
    """Diz se o nmap existe e roda: em alguns contêineres ele existe, mas o sistema o recusa."""
    if not shutil.which("nmap"):
        return False
    return subprocess.run(["nmap", "--version"], capture_output=True).returncode == 0
