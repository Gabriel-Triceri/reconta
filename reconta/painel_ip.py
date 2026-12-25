"""Parte do balão que mostra de quem é um IP público."""

import threading

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

import enderecos  # noqa: E402
import ip_publico  # noqa: E402
from estilo import bola, botao, classes, pilha, rotulo  # noqa: E402

LARG_NOME = 92
ENVIO = "A consulta envia só o número do IP ao RIPEstat e ao Shodan InternetDB."


class PainelIp:
    """Métodos da consulta de IP usados pela classe Balao."""

    def lista_ips(self, r, onde):
        """Um botão para cada IP público. Os internos aparecem só para dizer que não são enviados."""
        linha = Gtk.Box(spacing=8)
        linha.pack_start(bola("passivo"), False, False, 0)
        linha.pack_start(rotulo("Passivo: a consulta não toca no IP.", "suave"), True, True, 0)
        self.por(linha, onde)
        publicos, internos = r["ips"], r["ips_internos"]
        if len(publicos) == 1 and not internos:
            self._ip_sozinho(publicos[0], onde)
        else:
            lista = self.por(pilha(0), onde)
            for ip in publicos[: enderecos.MAXIMO]:
                self._linha_ip(ip, lista)
            for ip in internos[: enderecos.MAX_INTERNOS]:
                self._linha(
                    rotulo(ip, "mono"), classes(Gtk.Label(label="interno, não consulto"), "suave"), lista
                )
            if len(publicos) > enderecos.MAXIMO:
                aviso = (
                    f"Mostro {enderecos.MAXIMO} de {len(publicos)}. Selecione menos linhas para ver outros."
                )
                self.por(rotulo(aviso, "suave"), onde)
            self.por(rotulo(ENVIO, "suave"), onde)

    def _ip_sozinho(self, ip, onde):
        """Caixa com o IP e o botão, que dão lugar à resposta."""
        area = self.por(pilha(10), onde)
        caixa = self.caixa(ip, onde=area, mono=True)
        b = botao("De quem é este IP?", lambda *_: self.consultar_ip(ip, area), "forte")
        b.set_halign(Gtk.Align.START)
        self.por(b, caixa)
        self.por(rotulo(ENVIO, "suave"), area)

    def _linha(self, esquerda, direita, onde):
        """Uma linha da lista, com um traço em cima."""
        area = self.por(pilha(0), onde)
        self.por(Gtk.Separator(), area)
        linha = Gtk.Box(spacing=8, margin_top=6, margin_bottom=6)
        linha.pack_start(esquerda, True, True, 0)
        linha.pack_end(direita, False, False, 0)
        self.por(linha, area)
        return area

    def _linha_ip(self, ip, onde):
        """Linha com o botão Consultar, que vira uma linha que abre e fecha com a resposta."""

        def abrir(*_):
            for w in area.get_children():
                area.remove(w)
            resposta = []
            linha = self.abre(ip, resposta.append, onde=area, aberto=True)
            self.consultar_ip(ip, resposta[0], linha.detalhe)

        area = self._linha(rotulo(ip, "mono", "nome"), botao("Consultar", abrir), onde)

    def consultar_ip(self, ip, area, detalhe=None):
        """Consulta as duas fontes ao mesmo tempo e mostra cada uma assim que ela responde.

        detalhe é o texto da linha que abre: recebe o nome da empresa, se houver mais de um IP.
        """
        vez, resposta = self.vez, {}

        def buscar(fonte):
            GLib.idle_add(chegou, fonte, ip_publico.consultar(fonte, ip))

        def chegou(fonte, dados):
            if vez == self.vez:
                resposta[fonte] = dados
                self.mostrar_ip(ip, resposta, area, detalhe)
            return False

        self.mostrar_ip(ip, resposta, area, detalhe)
        for fonte in ip_publico.FONTES:
            threading.Thread(target=buscar, args=(fonte,), daemon=True).start()

    def mostrar_ip(self, ip, resposta, area, detalhe):
        """Desenha o que já chegou. É refeito a cada resposta."""
        for w in area.get_children():
            area.remove(w)
        cabeca = self.por(pilha(2), area)
        if not detalhe:
            self.por(rotulo(ip, "mono", "nome"), cabeca)
        if "rede" in resposta:
            self.por(rotulo("Quem cuida da rede", "suave"), cabeca)
            nome = ip_publico.dono(resposta)
            achou = isinstance(resposta["rede"], dict)
            self.por(rotulo(nome, *(["resumo"] if achou else [])), cabeca)
            if detalhe:
                detalhe.set_text(nome)
        if explicacao := ip_publico.significado(resposta):
            titulo, texto, classe = explicacao
            self.caixa(titulo, texto, classe, area)
        lista = self.por(pilha(0), area)
        for nome, valor in ip_publico.dados(resposta):
            self._dado(nome, valor, lista)
        if len(resposta) < len(ip_publico.FONTES):
            self.por(rotulo("Consultando…", "suave"), area)
            return
        if ip_publico.FALHOU in resposta.values():
            b = botao("Tentar de novo", lambda *_: self.consultar_ip(ip, area, detalhe))
            b.set_halign(Gtk.Align.START)
            self.por(b, area)
        self.por(
            rotulo(
                "Fontes: RIPEstat e Shodan InternetDB. As portas podem estar desatualizadas em cerca de uma"
                " semana.",
                "suave",
            ),
            area,
        )
        if linha := ip_publico.frase(ip, resposta):
            self.extras[:] = [x for x in self.extras if not x.startswith(f"IP {ip}:")] + [linha]

    def _dado(self, nome, valor, onde):
        """Linha com o nome à esquerda e o valor à direita."""
        self.por(Gtk.Separator(), onde)
        linha = Gtk.Box(spacing=8, margin_top=6, margin_bottom=6)
        titulo = rotulo(nome, "suave")
        titulo.set_size_request(LARG_NOME, -1)
        titulo.set_hexpand(False)
        linha.pack_start(titulo, False, False, 0)
        linha.pack_start(rotulo(valor), True, True, 0)
        self.por(linha, onde)
