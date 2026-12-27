"""Parte do balão do laboratório: criar a máquina de mentira, mostrar as missões e apagar tudo no fim.

O balão nunca roda o comando da missão: quem roda é a pessoa, no terminal do laboratório.
"""

import atexit
import dataclasses
import math
import threading

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango  # noqa: E402

import estilo  # noqa: E402
import lab_fechado  # noqa: E402
import laboratorio  # noqa: E402
from estilo import botao, classes, pilha, rotulo  # noqa: E402

NO_SEU_COMPUTADOR = (
    "Nada é instalado.",
    "Ninguém na rede consegue ver.",
    "Nmap e curl, no terminal do laboratório, só chegam a esta máquina.",
    "Some ao terminar ou ao fechar o Reconta. Arquivos que você salvar ficam.",
)
COMO_CONFERIR = (
    "Rode o comando nessa janela, selecione o resultado e clique no ícone. Uma aba nova fica fora do"
    " laboratório."
)
APAGADO = "O laboratório foi apagado. Se você salvou algum arquivo, ele continua na sua pasta."
FEITO = "#2f9e62"


@dataclasses.dataclass
class Aberto:
    """O laboratório ligado e o que a tela da missão está mostrando."""

    jogo: object
    fechado: object
    texto: str = ""  # o último resultado conferido
    resposta: dict | None = None
    escondidos: tuple = ()
    cumpridas: list = dataclasses.field(default_factory=list)
    aviso: str = ""
    outro_alvo: bool = False
    dicas: int = 0  # quantas a pessoa já pediu na missão atual
    sem_terminal: bool = False


def _bolinha():
    """Ponto verde ao lado de "Laboratório ligado"."""
    peca = Gtk.DrawingArea(width_request=10, height_request=10, valign=Gtk.Align.CENTER)
    cor = Gdk.RGBA()
    cor.parse(FEITO)

    def desenhar(_, c):
        Gdk.cairo_set_source_rgba(c, cor)
        c.arc(5, 5, 5, 0, math.tau)
        c.fill()
        return False

    peca.connect("draw", desenhar)
    return peca


def _passos(atual, total):
    """Um traço por missão: verde o que foi feito, azul o atual, cinza o que falta."""
    peca = Gtk.DrawingArea(height_request=6, hexpand=True)

    def desenhar(w, c):
        temas = estilo.TEMAS[estilo.tema()]
        largura = (w.get_allocated_width() - 8 * (total - 1)) / total
        cor = Gdk.RGBA()
        for i in range(total):
            cor.parse(FEITO if i < atual else temas["botao" if i == atual else "linha"])
            Gdk.cairo_set_source_rgba(c, cor)
            x = i * (largura + 8)
            c.new_sub_path()
            c.arc(x + largura - 3, 3, 3, -math.pi / 2, math.pi / 2)
            c.arc(x + 3, 3, 3, math.pi / 2, 3 * math.pi / 2)
            c.fill()
        return False

    peca.connect("draw", desenhar)
    feitas = f"Missão {atual + 1} de {total}" if atual < total else f"{total} de {total} missões feitas"
    peca.get_accessible().set_name(feitas)
    return peca


def _com_endereco(texto, endereco):
    """Rótulo com o endereço em letra de terminal."""
    r = rotulo(texto)
    atributos = r.get_attributes()
    antes, achou, _ = texto.partition(endereco)
    if achou:
        letra = Pango.attr_family_new("monospace")
        letra.start_index = len(antes.encode())
        letra.end_index = letra.start_index + len(endereco.encode())
        atributos.insert(letra)
        r.set_attributes(atributos)
    return r


class PainelLaboratorio:
    """Métodos do laboratório usados pela classe Balao.

    O balão cria antes self.laboratorio, que começa como None.
    """

    _criando = None  # a máquina que está sendo ligada
    _fase = 0  # a escolhida por último
    _vez_criando = 0  # a tela que espera por ela

    def ver_laboratorio(self):
        """Mostra o que vem agora: a lista de laboratórios, a missão ou o aviso de que ele parou."""
        if self._criando:
            return self._antes_de_ligar()
        if not self.laboratorio:
            return self._escolher_fase()
        if not self.laboratorio.fechado.ligado:
            return self._lab_parou()
        self._missao()

    def encerrar_laboratorio(self):
        """Apaga o laboratório e volta para o início."""
        self._desligar_laboratorio()
        self.boas_vindas()

    def conferir_laboratorio(self, texto, r, escondidos):
        """Confere o resultado na missão atual. O mesmo texto de antes só mostra a tela de novo."""
        lab = self.laboratorio
        if not lab.fechado.ligado:
            return self._lab_parou()
        if texto != lab.texto:
            c = lab.jogo.conferir(texto, r)
            lab.texto, lab.resposta, lab.escondidos = texto, r, escondidos
            lab.cumpridas, lab.aviso, lab.outro_alvo = c.cumpridas, c.aviso, c.outro_alvo
            if c.cumpridas:
                lab.dicas = 0
        if lab.jogo.terminou:
            return self._fim_do_laboratorio()
        self._missao()

    def voltar_ao_laboratorio(self):
        """Botão no alto da explicação, para voltar à missão."""
        b = self.por(botao("◂ Voltar ao laboratório", lambda *_: self.ver_laboratorio(), "link"))
        b.set_halign(Gtk.Align.START)

    def _desligar_laboratorio(self):
        lab, self.laboratorio = self.laboratorio, None
        if lab:
            lab.fechado.desligar()
            atexit.unregister(lab.fechado.desligar)

    def _tela_do_laboratorio(self, titulo=None):
        """Limpa o balão. As faixas da investigação e do alvo não aparecem aqui."""
        self.limpar()
        self.mostrar_faixa(False)
        self.faixa_alvo.hide()
        self.mostrar_campo(False)
        self.rolagem.get_vadjustment().set_value(0)
        if titulo:
            self.por(rotulo(titulo, "resumo"))

    def _escolher_fase(self):
        """Os laboratórios, do mais fácil ao mais difícil."""
        self._tela_do_laboratorio("Laboratório")
        self.por(rotulo("Pratique em uma máquina de mentira, só no seu computador."))
        for n, fase in enumerate(laboratorio.FASES):
            self.por(Gtk.Separator())
            linha = Gtk.Box(spacing=8)
            nomes = pilha(3)
            nomes.pack_start(rotulo(f"{n + 1}. {fase['titulo']}", "nome"), False, False, 0)
            nomes.pack_start(rotulo(fase["resumo"], "suave"), False, False, 0)
            linha.pack_start(nomes, True, True, 0)
            tipo = ("forte",) if n == 0 else ()
            b = botao("Começar", lambda *_, n=n: self._abrir_fase(n), *tipo)
            b.set_valign(Gtk.Align.CENTER)
            b.get_accessible().set_name(f"Começar {fase['titulo']}")
            linha.pack_end(b, False, False, 0)
            self.por(linha)
        self._botoes(("Voltar", lambda: self.boas_vindas()))

    def _abrir_fase(self, fase):
        self._fase = fase
        self._antes_de_ligar()

    def _antes_de_ligar(self, falha=""):
        maquina = self._criando or laboratorio.sortear(fase=self._fase)
        self._tela_do_laboratorio(laboratorio.FASES[self._fase]["titulo"])
        frase = f"Uma máquina de mentira aparece no endereço {maquina['endereco']}."
        self.por(_com_endereco(frase, maquina["endereco"]))
        self.caixa("No seu computador", "\n".join(NO_SEU_COMPUTADOR))
        if falha:
            self.caixa("O laboratório não foi criado", falha, "aviso")
        nome = "Criando…" if self._criando else "Criar laboratório"
        linha = self._botoes((nome, lambda: self._criar(maquina), "forte"), ("Voltar", self.ver_laboratorio))
        if self._criando:
            self._vez_criando = self.vez
            for b in linha.get_children():
                b.set_sensitive(False)

    def _criar(self, maquina):
        """Liga em segundo plano, para a tela não travar."""
        self._criando = maquina
        self._antes_de_ligar()

        def trabalho():
            try:
                jogo, fechado = laboratorio.Jogo(maquina), lab_fechado.Fechado(maquina)
                fechado.ligar()
            except lab_fechado.FalhaLab as e:
                GLib.idle_add(pronto, None, str(e))
            except Exception as e:  # nunca deixar o botão preso em "Criando"
                GLib.idle_add(pronto, None, f"Defeito do Reconta: {type(e).__name__}: {e}")
            else:
                GLib.idle_add(pronto, Aberto(jogo, fechado), "")

        def pronto(aberto, falha):
            self._criando = None
            if aberto:
                self.laboratorio = aberto
                atexit.register(aberto.fechado.desligar)
            if self.vez != self._vez_criando:  # a pessoa foi para outra tela: não tirar dela
                return False
            if aberto:
                self.ver_laboratorio()
            else:
                self._antes_de_ligar(falha)
            return False

        threading.Thread(target=trabalho, daemon=True).start()

    def _lab_parou(self):
        self._desligar_laboratorio()
        self._tela_do_laboratorio("O laboratório parou")
        self.por(rotulo("A máquina de mentira não está mais ligada. Crie outra para continuar praticando."))
        self._botoes(("Criar outro", self._antes_de_ligar, "forte"), ("Início", lambda: self.boas_vindas()))

    def _faixa_do_laboratorio(self):
        caixa = classes(Gtk.Box(spacing=8), "caixa", "ok")
        caixa.pack_start(_bolinha(), False, False, 0)
        caixa.pack_start(rotulo("Laboratório ligado", "nome"), True, True, 0)
        terminar = botao("Terminar", lambda *_: self.encerrar_laboratorio(), "link")
        terminar.get_accessible().set_name("Terminar e apagar o laboratório")
        caixa.pack_end(terminar, False, False, 0)
        self.por(caixa)

    def _missao(self):
        """A missão atual. Acima dela, o que o último resultado cumpriu ou o que ainda falta."""
        lab = self.laboratorio
        jogo, missao = lab.jogo, lab.jogo.missao()
        self._tela_do_laboratorio()
        self._faixa_do_laboratorio()
        self.por(_passos(jogo.atual, jogo.total))
        self._cumpridas(lab.cumpridas)
        if lab.aviso:
            titulo = "Este não é o alvo" if lab.outro_alvo else "Ainda não"
            self.caixa(titulo, lab.aviso, "aviso")
        self.por(rotulo(f"Missão {jogo.atual + 1} de {jogo.total}", "suave"))
        self.por(rotulo(missao["titulo"], "resumo"))
        self.por(_com_endereco(missao["texto"], jogo.endereco))
        self._terminal()
        dicas = self.por(pilha(10))
        for n in range(lab.dicas):
            self._dica(n, missao, dicas)
        self._botoes_da_missao(missao, dicas)

    def _cumpridas(self, cumpridas):
        for c in cumpridas:
            texto = f"{c['frase']}\nPor que isso importa: {c['importa']}"
            self.caixa(f"Missão {c['numero']} cumprida", texto, "ok")

    def _terminal(self):
        lab = self.laboratorio
        area = pilha(10)

        def sem_terminal():
            texto = "Abra um terminal e cole este comando para entrar no laboratório."
            caixa = self.caixa("Não achei um programa de terminal", texto, "aviso", area)
            self.comando(caixa, lab.fechado.comando_terminal)

        def abrir(*_):
            if not lab.fechado.ligado:
                return self._lab_parou()
            if not lab.fechado.abrir_terminal() and not lab.sem_terminal:
                lab.sem_terminal = True
                sem_terminal()

        b = botao("Abrir terminal do laboratório", abrir, "forte")
        b.set_halign(Gtk.Align.START)
        self.por(b)
        self.por(area)
        if lab.sem_terminal:
            sem_terminal()
        caixa = self.por(classes(pilha(0), "caixa"))
        self.por(rotulo(COMO_CONFERIR), caixa)

    def _dica(self, n, missao, onde):
        texto, comando = missao["dicas"][n], missao["comando"]
        if n == 2:  # o comando vai abaixo, com o botão Copiar, e não se repete na frase
            texto = texto.removesuffix(comando).strip()
        caixa = self.caixa(f"Dica {n + 1}", texto, onde=onde)
        if n == 2:
            self.comando(caixa, comando)

    def _botoes_da_missao(self, missao, dicas):
        lab = self.laboratorio
        linha = Gtk.Box(spacing=8)

        def pedir(b):
            self._dica(lab.dicas, missao, dicas)
            lab.dicas += 1
            if lab.dicas == 2:
                b.set_label("Mostrar o comando")
            elif lab.dicas == 3:
                linha.remove(b)
            self.rolar_fim()

        if missao["dica_depois"] and not (lab.dicas or lab.aviso):
            self.por(rotulo("Nesta fase, a dica aparece depois da primeira tentativa.", "suave"))
        elif lab.dicas < 3:
            nome = "Mostrar o comando" if lab.dicas == 2 else "Dica"
            linha.pack_start(botao(nome, pedir), False, False, 0)
        if lab.aviso:
            linha.pack_start(botao("Acho que acertei", lambda *_: self._acertei()), False, False, 0)
        if lab.cumpridas and lab.resposta:
            b = botao("Ver a explicação do scan", lambda *_: self._explicar_o_scan())
            linha.pack_start(b, False, False, 0)
        self.por(linha)

    def _explicar_o_scan(self):
        lab = self.laboratorio
        self.mostrar(lab.texto, lab.resposta, lab.escondidos)

    def _acertei(self):
        """A pessoa diz que acertou: a missão conta, marcada por ela."""
        lab = self.laboratorio
        if not lab.fechado.ligado:
            return self._lab_parou()
        numero, importa = lab.jogo.atual + 1, lab.jogo.missao()["importa"]
        lab.jogo.aceitar(lab.texto, lab.resposta)
        lab.cumpridas = [{"numero": numero, "frase": "Marcada por você.", "importa": importa}]
        lab.aviso, lab.outro_alvo, lab.dicas = "", False, 0
        if lab.jogo.terminou:
            return self._fim_do_laboratorio()
        self._missao()

    def _fim_do_laboratorio(self):
        """Apaga o laboratório antes de dizer que apagou, e resume o que foi feito."""
        jogo, cumpridas = self.laboratorio.jogo, self.laboratorio.cumpridas
        self._desligar_laboratorio()
        self._tela_do_laboratorio("Fase concluída")
        self.por(_passos(jogo.total, jogo.total))
        self._cumpridas(cumpridas)
        self.por(rotulo("Agora você sabe", "nome"))
        self.por(rotulo("\n".join(jogo.aprendeu)))
        for item in jogo.resumo():
            self._como_fez(item)
        caixa = self.por(classes(pilha(0), "caixa", "ok"))
        self.por(rotulo(APAGADO), caixa)
        opcoes = [("Jogar de novo", self._antes_de_ligar), ("Início", lambda: self.boas_vindas())]
        if self._fase + 1 < len(laboratorio.FASES):
            opcoes.insert(0, ("Próximo", lambda: self._abrir_fase(self._fase + 1), "forte"))
        self._botoes(*opcoes)

    def _como_fez(self, item):
        """O comando que a pessoa usou ao lado de outro jeito de fazer."""
        area = self.por(pilha(3))
        self.por(Gtk.Separator(), area)
        self.por(rotulo(item["titulo"], "nome"), area)
        if item["marcada"]:
            self.por(rotulo("Marcada por você", "suave"), area)
        elif not item["seu"]:
            self.por(rotulo("Você usou: a seleção não trouxe a linha do comando", "suave"), area)
        else:
            self.por(rotulo("Você usou", "suave"), area)
        if item["seu"]:
            self.por(rotulo(item["seu"], "mono"), area)
        self.por(rotulo("Outro jeito", "suave"), area)
        self.por(rotulo(item["outro"], "mono"), area)
