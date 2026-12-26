"""Parte do balão que explica um resultado de portas em frases, sem nenhum clique."""

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk  # noqa: E402

import primeira_tela  # noqa: E402
from estilo import classes, pilha, rotulo  # noqa: E402
from painel_comparar import curto  # noqa: E402

DISTRO = " A distribuição do sistema pode já ter corrigido."
NAO_PROVA = " A versão sozinha não prova a falha."


class PainelPrimeira:
    """Métodos da primeira tela usados pela classe Balao."""

    def falhas_famosas(self, r):
        """O perigo mais conhecido vem antes de tudo."""
        achadas = primeira_tela.falhas_famosas(primeira_tela.versoes_dos_servicos(r))
        if not achadas:
            return
        f = achadas[0]
        texto = f.texto + (DISTRO if f.distro else NAO_PROVA)
        if len(achadas) > 1:
            texto += f" Veja também: {', '.join(x.programa for x in achadas[1:3])}."
        caixa = self.caixa(f"{f.programa} pode ter falha grave", texto, "aviso" if f.distro else "erro")
        self._botoes(("Ver as falhas", lambda: self._abrir_aba("Falhas"), "forte"), onde=caixa)

    def _abrir_aba(self, nome):
        if nome in self.abas:
            self.abas[nome].clicked()

    def frases_das_portas(self, r, secoes):
        """Uma frase para cada porta ou máquina, e os botões para o resto. Devolve se havia o que explicar."""
        meus = [no.endereco for no in r["mapa"].nos if no.voce] if r.get("mapa") else []
        maquinas = primeira_tela.maquinas(r, meus)
        portas, resto = primeira_tela.portas(r)
        if not (maquinas or portas):
            return False
        self.preparar_abas(secoes)
        self._pontos_de_atencao(secoes, r)
        if maquinas:
            self._lista_das_maquinas(maquinas)
        else:
            lista = self.por(pilha(0))
            for linha in portas:
                self._linha_explicada(linha, lista, 44)
            if resto:
                texto = f"E mais {resto} porta{'s' if resto > 1 else ''}, em Detalhes."
                self.por(rotulo(texto, "suave"))
            if frase := primeira_tela.sem_resposta(r):
                self.por(rotulo(frase, "suave"))
        botoes = [("Detalhes", lambda: self._abrir_aba(secoes[0].nome))]
        for s in secoes:
            if s.nome == "Mapa":
                botoes.insert(0, ("Ver no mapa", lambda: self._abrir_aba("Mapa")))
            elif s.nome == "Mudou" and s.numero != "0":
                botoes.append((f"O que mudou ({s.numero})", lambda: self._abrir_aba("Mudou")))
        self._botoes(*botoes)
        return True

    def _pontos_de_atencao(self, secoes, r):
        """O que os scripts acharam, pelo nome."""
        nomes = list(dict.fromkeys(b["titulo"] for b in r["blocos"] if b["tipo"] == "alerta"))
        if nomes and "Atenção" in self.abas:
            mais = f" e mais {len(nomes) - 3}" if len(nomes) > 3 else ""
            caixa = self.caixa("Pede cuidado", f"{', '.join(nomes[:3])}{mais}.", "aviso")
            self._botoes(("Ver por quê", lambda: self._abrir_aba("Atenção")), onde=caixa)

    def _lista_das_maquinas(self, maquinas):
        primeira, *outras = maquinas
        caixa = self.por(classes(pilha(3), "caixa", "alvo"))
        topo = Gtk.Box(spacing=8)
        topo.pack_start(rotulo(primeira.nome, "mono"), True, True, 0)
        topo.pack_end(classes(Gtk.Label(label="Comece por esta"), "nome"), False, False, 0)
        self.por(topo, caixa)
        self.por(rotulo(primeira.titulo, "nome"), caixa)
        self.por(rotulo(primeira.texto), caixa)
        lista = self.por(pilha(0))
        for linha in outras[: primeira_tela.MAX_MAQUINAS - 1]:
            self._linha_explicada(linha, lista, 112)
        if resto := len(outras) - primeira_tela.MAX_MAQUINAS + 1:
            if resto > 0:
                texto = f"E mais {resto} máquina{'s' if resto > 1 else ''}, em Detalhes."
                self.por(rotulo(texto, "suave"))

    def _linha_explicada(self, linha, onde, largura):
        """O número ou o endereço à esquerda, e a explicação à direita."""
        fileira = Gtk.Box(spacing=10, margin_top=7, margin_bottom=7)
        nome = rotulo(linha.nome, "mono", "nome")
        nome.set_size_request(largura, -1)
        nome.set_hexpand(False)
        nome.set_valign(Gtk.Align.START)
        fileira.pack_start(nome, False, False, 0)
        textos = pilha(1)
        self.por(curto(linha.titulo, 2, "nome"), textos)
        if linha.texto:
            self.por(curto(linha.texto, 3, "suave"), textos)
        fileira.pack_start(textos, True, True, 0)
        self.por(Gtk.Separator(), onde)
        self.por(fileira, onde)
