"""Parte do balão que fixa o alvo estudado, mostra a faixa dele e avisa quando um comando é para outro."""

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk, Pango  # noqa: E402

import alvo_fixo  # noqa: E402
from estilo import botao, classes, pilha, rotulo  # noqa: E402

MAX_LETRAS_NOME = 48  # um nome maior aparece com reticências no meio
AUTORIZACAO = "Para testar as portas dele, use Montar um comando, que confere se você tem autorização."


def encurtar(nome, maximo=MAX_LETRAS_NOME):
    """Nome que cabe na tela. O começo e o fim ficam: é neles que dois nomes costumam mudar."""
    if len(nome) <= maximo:
        return nome
    metade = maximo // 2
    return f"{nome[:metade]}…{nome[-metade:]}"


def frase(texto, *nomes):
    """Rótulo com os nomes em negrito nos lugares marcados com {}."""
    r = rotulo("")
    r.set_markup(texto.format(*(f"<b>{GLib.markup_escape_text(encurtar(n))}</b>" for n in nomes)))
    return r


def citar(alvos):
    """(texto com {}, nomes) para citar até dois alvos, e quantos faltam se houver mais."""
    citados = alvos if len(alvos) == 2 else alvos[:1]
    texto = " e ".join("{}" if alvo_fixo.e_rede(a) else "a {}" for a in citados)
    sobra = len(alvos) - len(citados)
    return texto + (f" e mais {sobra}" if sobra else ""), citados


def nome_curto(outro, fixo):
    """.110 quando só o último número muda. Um nome ou um IP de outra rede não cabe no botão."""
    comeco, ponto, fim = outro.rpartition(".")
    perto = fim.isdigit() and comeco == fixo.rpartition(".")[0]
    return ponto + fim if perto else "outra"


class PainelAlvo:
    """Métodos do alvo fixo usados pela classe Balao.

    O balão cria antes self.faixa_alvo, que fica acima da resposta, e self.alvo, que começa como None.
    """

    _areas = ()  # (caixa, função que a preenche) do que muda na tela quando o alvo muda
    _aceitos = frozenset()  # outras máquinas que a pessoa já disse que estão certas
    _area_aviso = None  # caixa do aviso desta resposta
    _botao_fixar = None  # o da oferta "Estudar só a", se ela estiver na tela
    _manchete = None  # frase principal da resposta, que diminui quando há um aviso acima dela

    def mostrar_alvo(self):
        """Refaz a faixa "Alvo 192.168.56.101 Soltar". Sem alvo, ela fica escondida."""
        for w in self.faixa_alvo.get_children():
            self.faixa_alvo.remove(w)
        if self.alvo:
            nome = classes(Gtk.Label(label=self.alvo, xalign=0, max_width_chars=8), "mono")
            nome.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
            nome.set_tooltip_text(self.alvo)
            soltar = botao("Soltar", lambda *_: self.fixar_alvo(None), "link")
            soltar.get_accessible().set_name(f"Soltar o alvo {self.alvo}")
            self.faixa_alvo.pack_start(classes(Gtk.Label(label="Alvo"), "suave"), False, False, 0)
            self.faixa_alvo.pack_start(nome, True, True, 0)
            self.faixa_alvo.pack_end(soltar, False, False, 0)
            for w in self.faixa_alvo.get_children():
                w.show_all()
        self.faixa_alvo.set_visible(bool(self.alvo))
        self.mudou()

    def fixar_alvo(self, alvo):
        """Fixa, troca ou, com None, solta o alvo. A resposta que está na tela continua nela."""
        self.alvo, self._aceitos = alvo, frozenset()
        self.mostrar_alvo()
        self._refazer_areas()
        if alvo:  # o botão clicado sumiu: quem usa o teclado continua daqui
            self.faixa_alvo.get_children()[-1].grab_focus()
        else:
            self._focar_resposta()

    def _focar_resposta(self):
        """Leva o teclado ao botão Fixar, se ele estiver na tela, ou ao primeiro da resposta."""
        fixar = self._botao_fixar
        if fixar and self.saida.get_visible() and fixar.get_toplevel() is self:
            fixar.grab_focus()
        elif not self.saida.get_visible() or not self.saida.child_focus(Gtk.DirectionType.TAB_FORWARD):
            self.corpo.child_focus(Gtk.DirectionType.TAB_FORWARD)

    def _area(self, preencher):
        """Parte da tela que é refeita quando o alvo muda. Vazia, não ocupa espaço."""
        area = self.por(pilha(10))
        self._areas = [(a, p) for a, p in self._areas if a.get_parent()] + [(area, preencher)]
        self._refazer(area, preencher)
        return area

    def _refazer(self, area, preencher):
        for w in area.get_children():
            area.remove(w)
        preencher(area)
        area.set_visible(bool(area.get_children()))
        self.mudou()

    def _refazer_areas(self):
        """Refaz as partes que dependem do alvo e ainda estão na tela."""
        self._areas = [(a, p) for a, p in self._areas if a.get_parent()]
        for area, preencher in self._areas:
            self._refazer(area, preencher)
        self._ajustar_manchete()

    def comandos_do_alvo(self):
        """Na tela inicial, os comandos prontos para o alvo fixo. Sem alvo, não mostra nada."""

        def preencher(area):
            prontos = alvo_fixo.comandos(self.alvo) if self.alvo else []
            publico = bool(self.alvo) and alvo_fixo.publico(self.alvo)
            if publico:  # como em Montar um comando, testar a máquina de outro pede autorização antes
                prontos = [p for p in prontos if p[2] != "ativo"]
            if prontos or publico:
                self.por(rotulo("O que quer descobrir?", "resumo"), area)
            if publico:
                self.caixa("Este alvo pode ser da internet", AUTORIZACAO, "aviso", area)
            for n, (titulo, comando, _) in enumerate(prontos, 1):
                self.comando(self.caixa(f"{n}. {titulo}", onde=area), comando)
            if self.alvo:
                self.por(rotulo("O alvo some quando você fecha o Reconta.", "suave"), area)

        self._area(preencher)

    def avisar_outro_alvo(self, texto, r):
        """Se o comando for para outra máquina, avisa e mostra o comando com o alvo fixo."""

        def preencher(area):
            outros = alvo_fixo.outros(self.alvo, r)
            if not self._aceitos.issuperset(outros):
                self._aviso_do_alvo(texto, r, outros, area)

        self._manchete, self._area_aviso = None, self._area(preencher)

    def _aviso_do_alvo(self, texto, r, outros, area):
        """O aviso, o comando com o alvo certo e as duas saídas. Não bloqueia nada."""
        meu, outro = self.alvo, outros[0]
        ip = next(iter(getattr(meu, "enderecos", ())), None)
        fim = "Pode ter sido um erro de digitação."
        if any(map(alvo_fixo.e_rede, outros)):
            titulo = "Este comando não inclui o seu alvo"
        elif any(alvo_fixo.sao_nomes(meu, o) for o in outros):
            titulo, fim = "Este comando usa outro nome", "Podem ser máquinas diferentes."
        elif len(outros) > 1:
            titulo = "Este comando é para outras máquinas"
        else:
            titulo = "Este comando é para outra máquina"
        self.por(rotulo(titulo, "resumo"), area)
        caixa = self.caixa("Confira antes de rodar", classe="aviso", onde=area)
        comeco = f"Seu alvo é a {{}} ({ip})" if ip else "Seu alvo é a {}"
        lista, citados = citar(outros)
        self.por(frase(f"{comeco}, mas o comando aponta para {lista}. {fim}", meu, *citados), caixa)
        if novo := alvo_fixo.trocar(alvo_fixo.comando_de(texto), outro, meu):
            if r["nivel"] == "ativo" and alvo_fixo.publico(meu):
                self.caixa("Seu alvo pode ser da internet", AUTORIZACAO, onde=area)
            else:
                self.comando(self.caixa("Comando com o seu alvo", onde=area), novo)
        botoes = []
        if (possivel := alvo_fixo.fixavel(r)) == outro:
            botoes.append((f"Fixar a {nome_curto(outro, meu)}", lambda: self.fixar_alvo(possivel)))
        linha = self._botoes(*botoes, ("Está certo assim", lambda: self._aceitar(outros)), onde=area)
        if botoes:
            linha.get_children()[0].get_accessible().set_name(f"Fixar a {outro}")

    def _aceitar(self, outros):
        """A pessoa quis mesmo a outra máquina: não aviso de novo até o alvo mudar."""
        self._aceitos |= set(outros)
        self._refazer_areas()
        self._focar_resposta()

    def com_o_alvo(self, titulo, r):
        """O título de um comando pronto, com o alvo dele quando não é o fixo."""
        outros = alvo_fixo.outros(self.alvo, r)
        if not outros:
            return titulo
        lista, citados = citar(outros)
        return f"{titulo}, para {lista.format(*map(encurtar, citados))}"

    def oferecer_alvo(self, r):
        """Oferece fixar a máquina desta resposta, se nenhum alvo estiver fixo."""
        possivel = alvo_fixo.fixavel(r) if r["resultado"] else None

        def preencher(area):
            self._botao_fixar = None
            if self.alvo or not possivel:
                return
            linha = classes(Gtk.Box(spacing=8), "faixa", "alvo")
            linha.pack_start(frase("Estudar só a {}?", possivel), True, True, 0)
            b = botao("Fixar", lambda *_: self.fixar_alvo(possivel), "fixar")
            b.get_accessible().set_name(f"Fixar o alvo {possivel}")
            linha.pack_end(b, False, False, 0)
            self.por(linha, area)
            self._botao_fixar = b

        self._area(preencher)
        frases = [w for w in self.saida.get_children() if w.get_style_context().has_class("resumo")]
        self._manchete = frases[0] if frases else None
        self._ajustar_manchete()

    def _ajustar_manchete(self):
        """Com o aviso na tela, o título é o dele. A frase da explicação fica menor."""
        if self._manchete:
            avisando = bool(self._area_aviso and self._area_aviso.get_children())
            contexto = self._manchete.get_style_context()
            contexto.remove_class("resumo" if avisando else "nome")
            contexto.add_class("nome" if avisando else "resumo")
