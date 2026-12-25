"""Parte do balão que compara dois scans salvos e mostra o que mudou."""

import collections
import datetime
import threading

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk, Pango  # noqa: E402

import dois_scans  # noqa: E402
from estilo import botao, classes, pilha, rotulo  # noqa: E402
from scan_salvo import FalhaArquivo  # noqa: E402

LADOS = ("Antes", "Depois")
MAX_LINHAS = 30  # máquinas ou portas mostradas em uma tela
MAX_INCERTAS = 5  # na tela do aviso, para o comando e o botão continuarem perto
# tipo: (etiqueta, nome no plural para o contador, classe da etiqueta)
TIPOS = {
    dois_scans.NOVA: ("nova", "novas", "aviso"),
    dois_scans.ABRIU: ("abriu", "abriram", "aviso"),
    dois_scans.SUMIU: ("sumiu", "sumiram", "neutra"),
    dois_scans.FECHOU: ("fechou", "fecharam", "ok"),
    dois_scans.SEM_RESPOSTA: ("sem resposta", "sem resposta", "neutra"),
    dois_scans.VERSAO: ("versão", "versões", "versao"),
    dois_scans.INCERTA: ("incerta", "incertas", "neutra"),
    dois_scans.FORA: ("não testada", "não testadas", "neutra"),
}


def quando(data):
    """ "21/12, 14:02". O ano só aparece quando não é o atual."""
    ano = "" if data.year == datetime.date.today().year else "/%Y"
    return data.strftime(f"%d/%m{ano}, %H:%M")


def contar(n, um, varios):
    """ "1 máquina" ou "3 máquinas"."""
    return f"{n} {um if n == 1 else varios}"


def certas(mudancas):
    """Só as mudanças que dá para afirmar."""
    return [m for m in mudancas if m.tipo != dois_scans.INCERTA]


def curto(texto, linhas, *nomes):
    """Texto que quebra em poucas linhas e termina em reticências, para um nome enorme não tomar a tela."""
    r = rotulo(texto, *nomes)
    r.set_ellipsize(Pango.EllipsizeMode.END)
    r.set_lines(linhas)
    return r


def tipo_na_tela(mudanca):
    """O tipo para TIPOS. Porta que parou de responder não é fechada, e nem toda incerta ficou sem teste."""
    nome = dois_scans.nome_do_tipo(mudanca)
    return nome if nome in (dois_scans.SEM_RESPOSTA, dois_scans.FORA) else mudanca.tipo


def etiqueta(tipo):
    """Palavra colorida com o tipo da mudança."""
    nome, _, classe = TIPOS[tipo]
    return classes(Gtk.Label(label=nome, valign=Gtk.Align.START), "etiqueta", classe)


class PainelComparar:
    """Métodos da comparação usados pela classe Balao.

    O balão cria antes self.scans, com o scan escolhido em cada lado ou None.
    """

    def comparar_scans(self):
        """Tela para escolher os dois arquivos. Os já escolhidos continuam lá."""
        self._tela_comparar("Comparar dois scans")
        self.lados = [self.por(pilha(0)) for _ in LADOS]
        self.ordem = self.por(rotulo("", "suave"))
        linha = self._botoes(
            ("Comparar", self._comparar, "forte"), ("Cancelar", self._cancelar_comparacao, "link")
        )
        self.botao_comparar = linha.get_children()[0]
        self.por(rotulo("Os arquivos são lidos só no seu computador.", "suave"))
        for i in range(len(LADOS)):
            self._mostrar_lado(i)
        self._conferir_lados()

    def _tela_comparar(self, titulo, voltar=None):
        """Começa uma tela no topo da rolagem. voltar é (texto, ação) do link acima do título."""
        self._tela(titulo)
        self.rolagem.get_vadjustment().set_value(0)
        if voltar:
            texto, acao = voltar
            b = botao(f"◂ {texto}", lambda *_: acao(), "link")
            b.set_halign(Gtk.Align.START)
            self.por(b)
            self.saida.reorder_child(b, 0)

    def _cancelar_comparacao(self):
        self.scans = [None, None]
        self.boas_vindas()

    def _mostrar_lado(self, i, aviso="", lendo=False):
        """Refaz a caixa de um lado: vazia, lendo, com o arquivo ou com o motivo da falha."""
        lugar, scan = self.lados[i], self.scans[i]
        for w in lugar.get_children():
            lugar.remove(w)
        caixa = classes(Gtk.Box(spacing=8), "caixa", *(["aviso"] if aviso else []))
        textos = pilha(3, valign=Gtk.Align.CENTER)
        textos.pack_start(rotulo(LADOS[i], "suave"), False, False, 0)
        if lendo:
            textos.pack_start(rotulo("Lendo o arquivo…"), False, False, 0)
        elif scan:
            nome = classes(Gtk.Label(label=scan.arquivo, xalign=0, max_width_chars=8, hexpand=True), "mono")
            nome.set_ellipsize(Pango.EllipsizeMode.MIDDLE)  # o fim do nome costuma ser o que muda
            nome.set_tooltip_text(scan.arquivo)
            textos.pack_start(nome, False, False, 0)
            data = quando(scan.data) if scan.data else "Sem data no arquivo"
            n = contar(len(scan.maquinas), "máquina ligada", "máquinas ligadas")
            textos.pack_start(rotulo(f"{data}. {n}", "suave"), False, False, 0)
        elif aviso:
            textos.pack_start(rotulo("Não consegui abrir", "nome"), False, False, 0)
            textos.pack_start(rotulo(aviso), False, False, 0)
        caixa.pack_start(textos, True, True, 0)
        if not lendo:
            texto = "Trocar" if scan else "Escolher outro" if aviso else "Escolher arquivo"
            b = botao(texto, lambda *_: self.escolher_scan(i), "link" if scan else "forte")
            b.get_accessible().set_name(f"{texto}: {LADOS[i]}")
            if aviso:  # o motivo precisa da largura toda
                b.set_halign(Gtk.Align.START)
                textos.pack_start(b, False, False, 4)
            else:
                caixa.pack_end(b, False, False, 0)
        self.por(caixa, lugar)

    def escolher_scan(self, i):
        """Pergunta qual arquivo usar em um lado."""
        janela = Gtk.FileChooserNative.new(
            f"Escolher scan: {LADOS[i]}", self, Gtk.FileChooserAction.OPEN, "Abrir", "Cancelar"
        )
        janela.set_current_folder(GLib.get_home_dir())
        for nome, padroes in (("Scans do nmap", ("*.xml", "*.nmap", "*.gnmap")), ("Todos", ("*",))):
            filtro = Gtk.FileFilter()
            filtro.set_name(nome)
            for padrao in padroes:
                filtro.add_pattern(padrao)
            janela.add_filter(filtro)
        if janela.run() == Gtk.ResponseType.ACCEPT:
            self.abrir_scan(i, janela.get_filename())
        janela.destroy()

    def abrir_scan(self, i, caminho):
        """Lê o arquivo de um lado sem travar a tela e mostra o resultado na caixa dele."""

        def pronto(r):
            falhou = isinstance(r, Exception)
            self.scans[i] = None if falhou else r
            self._mostrar_lado(i, self._motivo(r) if falhou else "")
            self._conferir_lados()

        self.scans[i] = None
        self._mostrar_lado(i, lendo=True)
        self._conferir_lados()
        self._fora_da_tela(lambda: dois_scans.abrir(caminho), pronto)

    def _fora_da_tela(self, trabalho, pronto):
        """Roda trabalho() em segundo plano e chama pronto(resultado ou erro), se a tela ainda for a mesma."""
        vez = self.vez

        def rodar():
            try:
                r = trabalho()
            except Exception as e:  # nunca deixar a tela presa em "Lendo"
                r = e
            GLib.idle_add(lambda: vez == self.vez and pronto(r) and False)

        threading.Thread(target=rodar, daemon=True).start()

    @staticmethod
    def _motivo(erro):
        """O motivo da falha em uma frase."""
        if isinstance(erro, FalhaArquivo):
            return str(erro)
        return f"Este é um defeito do Reconta. Detalhe: {type(erro).__name__}"

    def _conferir_lados(self):
        """Põe o mais antigo em Antes e só libera Comparar com os dois arquivos."""
        antes, depois = self.scans
        texto = ""
        if antes and depois:
            if not (antes.data and depois.data):
                texto = "Falta a data em um arquivo. Confira se o mais antigo está em Antes."
            elif antes.data > depois.data:
                self.scans = [depois, antes]
                for i in range(len(LADOS)):
                    self._mostrar_lado(i)
                texto = "Troquei a ordem: o mais antigo fica em Antes."
        self.ordem.set_text(texto)
        self.ordem.set_visible(bool(texto))
        self.botao_comparar.set_sensitive(bool(antes and depois))
        self.mudou()

    def _comparar(self):
        """Compara em segundo plano. Se os scans forem diferentes, avisa antes de mostrar."""

        def pronto(r):
            if isinstance(r, Exception):
                self._tela_comparar("Não consegui comparar", ("Escolher arquivos", self.comparar_scans))
                self.caixa("Algo deu errado aqui", self._motivo(r), "erro")
            else:
                self.mostrar_comparacao(r)

        antes, depois = self.scans
        self._tela_comparar("Comparar dois scans")
        self.por(rotulo("Comparando…", "suave"))
        self._fora_da_tela(lambda: dois_scans.comparar(antes, depois), pronto)

    def mostrar_comparacao(self, comparacao):
        """Mostra o que mudou, ou primeiro o aviso de que os scans não são iguais."""
        if comparacao.avisos:
            self._scans_diferentes(comparacao)
        else:
            self._o_que_mudou(comparacao)

    def _scans_diferentes(self, comparacao):
        """Por que a comparação pode enganar e como repetir o scan igual."""
        self._tela_comparar("Os scans são diferentes", ("Escolher arquivos", self.comparar_scans))
        self.caixa("Compare com cuidado", "\n".join(comparacao.avisos), "aviso")
        incertas = self._incertas(comparacao)
        if incertas:
            self._lista_incertas(incertas, self.por(pilha(0)), MAX_INCERTAS)
        if comparacao.refazer:
            self.comando(self.caixa("Para comparar direito, rode igual"), comparacao.refazer)
        self._botoes(("Ver mesmo assim", lambda: self._o_que_mudou(comparacao)))

    @staticmethod
    def _incertas(comparacao):
        """[(máquina, tipo na tela, texto)] do que não dá para afirmar, uma linha por máquina."""
        linhas = []
        for maquina, mudancas in dois_scans.por_maquina(comparacao).items():
            incertas = [m for m in mudancas if m.tipo == dois_scans.INCERTA]
            if incertas:
                linhas.append((maquina, tipo_na_tela(incertas[0]), PainelComparar._frase(incertas)))
        return linhas

    @staticmethod
    def _frase(mudancas):
        """A mudança mais importante e quantas outras existem."""
        resto = len(mudancas) - 1
        texto = mudancas[0].texto
        incertas = all(m.tipo == dois_scans.INCERTA for m in mudancas)
        nomes = ("dúvida", "dúvidas") if incertas else ("mudança", "mudanças")
        return f"{texto.rstrip('.')}, e mais {contar(resto, *nomes)}" if resto else texto

    def _lista_incertas(self, linhas, onde, maximo=MAX_LINHAS):
        for maquina, tipo, texto in linhas[:maximo]:
            self.por(Gtk.Separator(), onde)
            self.por(self._linha_mudanca(maquina, tipo, texto, 3), onde)
        self._sobra(len(linhas) - maximo, "máquina", "máquinas", onde)

    def _sobra(self, n, um, varios, onde):
        """Diz quantas linhas ficaram de fora."""
        if n > 0:
            self.por(rotulo(f"… e mais {contar(n, um, varios)}", "suave"), onde)

    @staticmethod
    def _linha_mudanca(titulo, tipo, texto, linhas=0):
        """Título e etiqueta em cima, texto embaixo. linhas limita o tamanho do texto; 0 mostra tudo."""
        dentro = pilha(3, margin_top=7, margin_bottom=7)
        topo = Gtk.Box(spacing=8)
        topo.pack_start(curto(titulo, 2, "mono"), True, True, 0)
        topo.pack_end(etiqueta(tipo), False, False, 0)
        dentro.pack_start(topo, False, False, 0)
        detalhe = curto(texto, linhas, "suave") if linhas else rotulo(texto, "suave")
        dentro.pack_start(detalhe, False, False, 0)
        return dentro

    def _o_que_mudou(self, comparacao):
        """Contadores e uma linha por máquina, com o que merece atenção primeiro."""
        titulo = dois_scans.titulo(comparacao)
        self._tela_comparar(titulo, ("Escolher arquivos", self.comparar_scans))
        antes, depois = comparacao.antes, comparacao.depois
        if antes.data and depois.data:
            self.por(rotulo(f"De {quando(antes.data)} a {quando(depois.data)}", "suave"))
        else:
            self.por(curto(f"De {antes.arquivo} a {depois.arquivo}", 2, "suave"))
        mudancas, incertas = certas(comparacao.mudancas), self._incertas(comparacao)
        if mudancas:
            self._contadores(mudancas)
            self._lista_maquinas(comparacao)
        elif incertas or comparacao.avisos:
            self.caixa("Não dá para dizer que está igual", "Uma parte não deu para confirmar.")
        else:
            texto = "Não achei diferença nas máquinas, nas portas e nas versões."
            self.caixa("Está tudo igual", texto, "ok")
        if incertas:
            self.abre(
                "Não deu para confirmar",
                lambda d: self._lista_incertas(incertas, self.por(pilha(0), d)),
                contar(len(incertas), "máquina", "máquinas"),
            )
        self._acoes_comparacao(comparacao)

    def _contadores(self, mudancas):
        """Um quadro com o número de cada tipo que existe."""
        numeros = collections.Counter(tipo_na_tela(m) for m in mudancas)
        linha = Gtk.Box(spacing=6, homogeneous=True)
        for tipo in TIPOS:
            if n := numeros[tipo]:
                quadro = classes(pilha(0), "contador")
                quadro.pack_start(classes(Gtk.Label(label=str(n)), "numero"), False, False, 0)
                nome = TIPOS[tipo][0 if n == 1 else 1]
                quadro.pack_start(classes(Gtk.Label(label=nome), "legenda"), False, False, 0)
                quadro.get_accessible().set_name(f"{n} {nome}")
                linha.pack_start(quadro, True, True, 0)
        self.por(linha)

    def _lista_maquinas(self, comparacao):
        """Uma linha que abre para cada máquina que mudou."""
        grupos = [(m, certas(ms)) for m, ms in dois_scans.por_maquina(comparacao).items()]
        grupos = [(maquina, mudancas) for maquina, mudancas in grupos if mudancas]
        lista = self.por(pilha(0))
        for maquina, mudancas in grupos[:MAX_LINHAS]:
            tipo, frase = tipo_na_tela(mudancas[0]), self._frase(mudancas)
            b = classes(Gtk.Button(), "abre", "mudanca")
            b.add(self._linha_mudanca(maquina, tipo, frase, 3))
            b.get_accessible().set_name(f"{maquina}, {TIPOS[tipo][0]}: {frase}")
            b.connect("clicked", lambda _, m=maquina: self._uma_maquina(comparacao, m))
            self.por(Gtk.Separator(), lista)
            self.por(b, lista)
        self._sobra(len(grupos) - MAX_LINHAS, "máquina", "máquinas", lista)

    def _acoes_comparacao(self, comparacao):
        """Copiar o resumo ou guardar no relatório."""
        linha = Gtk.Box(spacing=8)
        copiar = botao("Copiar resumo", lambda b: self.copiar(b, dois_scans.resumo(comparacao)))
        guardar = botao("Pôr no relatório", lambda b: self._comparacao_no_relatorio(comparacao, b))
        linha.pack_start(copiar, False, False, 0)
        linha.pack_start(guardar, False, False, 0)
        self.por(linha)

    def _comparacao_no_relatorio(self, comparacao, b):
        """Guarda na investigação aberta, ou explica como começar uma."""
        b.set_sensitive(False)
        if self.investigacao:
            item = self.investigacao.acrescentar_comparacao(comparacao)
            if item:
                self.guardar_no_relatorio(item)
            else:
                self.por(rotulo("Esta comparação já está no relatório.", "suave"))
        else:
            texto = "Comece uma e volte em Comparar dois scans. Os arquivos continuam escolhidos."
            caixa = self.caixa("Falta começar uma investigação", texto)
            self._botoes(("Começar investigação", self.comecar_investigacao, "forte"), onde=caixa)
        self.rolar_fim()

    def _uma_maquina(self, comparacao, maquina):
        """O antes e o depois de uma máquina, o que pode significar e como ver melhor."""
        mudancas = dois_scans.por_maquina(comparacao)[maquina]
        self._tela_comparar(maquina, ("O que mudou", lambda: self._o_que_mudou(comparacao)))
        achada = comparacao.depois.maquinas.get(maquina) or comparacao.antes.maquinas.get(maquina)
        if achada and achada.nome:
            self.por(curto(achada.nome, 2, "suave"))
        lista = self.por(pilha(0))
        for m in mudancas[:MAX_LINHAS]:
            texto = " → ".join(filter(None, (m.antes, m.depois))) or m.texto
            self.por(Gtk.Separator(), lista)
            self.por(self._linha_mudanca(m.porta or "Máquina inteira", tipo_na_tela(m), texto), lista)
        self._sobra(len(mudancas) - MAX_LINHAS, "mudança", "mudanças", lista)
        for titulo, texto, classe in dois_scans.explicar(mudancas):
            self.caixa(titulo, texto, classe)
        if passo := dois_scans.proximo(mudancas):
            titulo, comando = passo
            self.comando(self.caixa(titulo), comando)
