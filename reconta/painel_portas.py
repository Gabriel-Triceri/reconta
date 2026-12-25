"""Parte do balão com a aba Portas, que pode ser vista por máquina ou por serviço."""

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

import por_servico  # noqa: E402
from estilo import botao, classes, pilha, rotulo  # noqa: E402
from investigacao import SEM_ALVO  # noqa: E402
from painel_comparar import contar, curto  # noqa: E402

POR_VEZ = 30  # linhas criadas de uma vez, para um resultado enorme não travar a tela
MAX_NA_LINHA = 8  # portas citadas embaixo do endereço ou do serviço
POR_EXTENSO = dict(enumerate("duas três quatro cinco seis sete oito nove dez".split(), 2))
NAO_VULNERAVEL = (
    "Mais antiga não quer dizer vulnerável. O sistema pode já ter corrigido as falhas sem mudar o número."
)

AUTORIZACAO = "Só em alvo seu ou com autorização por escrito."
SO_O_COMECO = "O texto era grande demais. A contagem é só do que foi lido."


def frase_das_portas(portas):
    """ "Porta 445" ou "Portas 139 e 445"."""
    numeros = [por_servico.numero(p) for p in sorted(set(portas), key=por_servico.ordem_porta)]
    if len(numeros) == 1:
        return f"Porta {numeros[0]}"
    if len(numeros) > MAX_NA_LINHA:
        numeros = [*numeros[:MAX_NA_LINHA], f"mais {len(numeros) - MAX_NA_LINHA}"]
    return f"Portas {', '.join(numeros[:-1])} e {numeros[-1]}"


def frase_da_maquina(portas):
    """ "22 SSH, 80 site, 445 SMB". As que não estão abertas entram só na conta."""
    abertas = [(p, b) for p, b in portas.items() if b["estado"] == "open"]
    textos = [f"{por_servico.numero(p)} {por_servico.nome_curto(b)}".strip() for p, b in abertas]
    if len(textos) > MAX_NA_LINHA:
        textos = [*textos[:MAX_NA_LINHA], f"e mais {len(textos) - MAX_NA_LINHA}"]
    outras = len(portas) - len(abertas)
    if not textos:
        return "Nenhuma confirmada como aberta"
    return ", ".join(textos) + (f", mais {outras} em outro estado" if outras else "")


def titulo_do_comando(n, total):
    """ "Ver a versão nas três", ou quantas entraram, se não couberem todas."""
    if n < total:
        return f"Ver a versão em {n} das {total} máquinas"
    if n == 1:
        return "Ver a versão nesta máquina"
    return f"Ver a versão nas {POR_EXTENSO.get(n, f'{n} máquinas')}"


class PainelPortas:
    """Métodos da aba Portas usados pela classe Balao."""

    def mostrar_portas(self, r, onde):
        """Lista as portas. Com duas máquinas ou mais, põe no topo o seletor Por máquina e Por serviço."""
        maquinas = por_servico.portas_por_maquina(r)
        if por_servico.cortado(r):
            self.por(rotulo(SO_O_COMECO, "suave"), onde)
        if not por_servico.ha_varias(maquinas):
            return self.lista_portas(r["blocos"], self.por(pilha(0), onde))
        area = self.por(pilha(10), onde)
        seletor = classes(Gtk.Box(homogeneous=True), "seletor")
        self.por(seletor, area)
        nomes = por_servico.nomes_das_maquinas(r)
        vistas = (
            ("Por máquina", lambda d: self._por_maquina(maquinas, nomes, d)),
            ("Por serviço", lambda d: self._por_servico(r, SEM_ALVO in maquinas, d, onde)),
        )
        primeiro, paginas = None, []
        for nome, montar in vistas:
            pagina = pilha(8, no_show_all=True)
            area.pack_start(pagina, False, False, 0)
            paginas.append(pagina)
            b = Gtk.RadioButton.new_with_label_from_widget(primeiro, nome)
            b.set_mode(False)  # aparece como botão, e o leitor de tela diz qual está marcado
            b.get_accessible().set_name(nome)
            primeiro = primeiro or b

            def trocar(b, pagina=pagina, montar=montar):
                if b.get_active():
                    if not pagina.get_children():  # cada vista só é criada na primeira vez
                        montar(pagina)
                    for outra in paginas:
                        outra.set_visible(outra is pagina)
                    self.mudou()

            b.connect("toggled", trocar)
            self.por(b, seletor)
            seletor.child_set_property(b, "expand", True)
            seletor.child_set_property(b, "fill", True)
            if b is primeiro:
                trocar(b)

    def lista_portas(self, blocos, onde):
        """Uma linha que abre para cada porta, separadas por máquina."""
        varios = sum(b["tipo"] == "secao" and b["titulo"].startswith("Resultado de") for b in blocos) > 1
        for b in blocos:
            if varios and b["tipo"] == "secao":
                self.por(rotulo(b["titulo"], "nome"), onde)
            elif b["tipo"] == "porta" and "/" in b["titulo"]:
                self._linha_porta(b, onde)

    def _linha_porta(self, b, onde):
        """Uma porta. A explicação aparece ao abrir."""
        num = b["titulo"].split()[0]
        num = num[:-4] if num.endswith("/tcp") else num
        self.abre(
            b["titulo"],
            lambda d: self.por(rotulo(b["texto"]), d),
            onde=onde,
            colunas=[(num, 48), (b["estado"], 78), (b.get("servico") or "", 0)],
        )

    def _aos_poucos(self, itens, montar, onde, comeco=0):
        """Chama montar(item, onde) para os primeiros itens e põe um botão para mostrar os outros."""
        for item in itens[comeco : comeco + POR_VEZ]:
            montar(item, onde)
        fim = comeco + POR_VEZ
        if (faltam := len(itens) - fim) <= 0:
            return

        def mais(b):
            onde.remove(b)
            self._aos_poucos(itens, montar, onde, fim)
            # quem usa o teclado continua na primeira linha nova
            any(w.child_focus(Gtk.DirectionType.TAB_FORWARD) for w in onde.get_children()[antes:])

        antes = len(onde.get_children())
        texto = f"Mostrar mais {min(faltam, POR_VEZ)}"
        self.por(botao(f"{texto} (faltam {faltam})" if faltam > POR_VEZ else texto, mais, "link"), onde)

    @staticmethod
    def _duas_linhas(titulo, direita, texto, marca="", mono=False):
        """Título, etiqueta e texto da direita em cima, e a explicação embaixo."""
        dentro, topo = pilha(3), Gtk.Box(spacing=8)
        topo.pack_start(curto(titulo, 2, "mono" if mono else "nome"), True, True, 0)
        topo.pack_end(direita, False, False, 0)
        if marca:
            etiqueta = classes(Gtk.Label(label=marca, valign=Gtk.Align.CENTER), "etiqueta", "aviso")
            topo.pack_end(etiqueta, False, False, 0)
        dentro.pack_start(topo, False, False, 0)
        dentro.pack_start(curto(texto, 3, "suave"), False, False, 0)
        return dentro

    # ---- Por máquina ----

    def _por_maquina(self, maquinas, nomes, onde):
        """Uma linha para cada máquina, que abre as portas dela."""
        lista = self.por(pilha(0), onde)
        self._aos_poucos(
            list(maquinas.items()), lambda m, d: self._uma_maquina_aberta(*m, nomes.get(m[0], ""), d), lista
        )
        abertas = (b for portas in maquinas.values() for b in portas.values() if b["estado"] == "open")
        if any(por_servico.nome_curto(b).endswith("?") for b in abertas):
            self.por(rotulo("O ? marca um palpite pelo número da porta.", "suave"), onde)
        if sem_portas := [(m, nome) for m, nome in nomes.items() if m not in maquinas]:
            titulo = f"{contar(len(sem_portas), 'máquina', 'máquinas')} sem porta na lista"
            self.abre(titulo, lambda d: self._sem_portas(sem_portas, d), onde=onde)

    def _sem_portas(self, sem_portas, onde):
        """Os endereços das máquinas que o resultado cita sem mostrar nenhuma porta."""
        texto = "O resultado não mostra portas aqui. Elas podem estar fechadas, sem resposta ou sem teste."
        self.por(rotulo(texto, "suave"), onde)
        self._aos_poucos(
            sem_portas,
            lambda m, d: self.por(curto(" ".join(filter(None, m)), 2, "mono"), d),
            self.por(pilha(3), onde),
        )

    def _uma_maquina_aberta(self, endereco, portas, nome, onde):
        quantas, frase = contar(len(portas), "porta", "portas"), frase_da_maquina(portas)
        direita = classes(Gtk.Label(label=f"{quantas} ▸"), "suave")
        b = classes(Gtk.Button(), "abre")
        b.add(self._duas_linhas(endereco, direita, frase, mono=True))
        b.get_accessible().set_name(f"{endereco}, {quantas}: {frase}")
        dentro = pilha(0, margin_start=12, margin_bottom=6, no_show_all=True)

        def alternar(*_):
            abrir = not dentro.get_visible()
            if abrir and not dentro.get_children():
                if nome:
                    self.por(curto(nome, 2, "suave"), dentro)
                self._aos_poucos(list(portas.values()), self._linha_porta, self.por(pilha(0), dentro))
            dentro.set_visible(abrir)
            direita.set_text(f"{quantas} {'▾' if abrir else '▸'}")
            self.mudou()

        b.connect("clicked", alternar)
        for w in (Gtk.Separator(), b, dentro):
            self.por(w, onde)

    # ---- Por serviço ----

    def _por_servico(self, r, sobraram, onde, aba):
        """Uma linha para cada serviço, que leva à tela dele."""
        servicos = por_servico.agrupar(r)
        if not servicos:
            self.por(rotulo("Nenhuma porta foi confirmada como aberta."), onde)
        lista = self.por(pilha(0), onde)
        self._aos_poucos(servicos, lambda s, d: self._linha_servico(r, s, d, aba), lista)
        if sobraram:
            texto = "Algumas portas vieram sem o endereço da máquina e não entraram aqui."
            self.por(rotulo(texto, "suave"), onde)

    def _linha_servico(self, r, s, onde, aba):
        quantas = contar(len(s.enderecos), "máquina", "máquinas")
        frase = f"{s.texto}. " if s.texto else ""
        frase += frase_das_portas(m.porta for m in s.maquinas)
        if all(m.palpite for m in s.maquinas):
            frase += ". É um palpite pelo número da porta"
        marca = "cuidado" if s.cuidado else ""
        b = classes(Gtk.Button(), "abre")
        direita = classes(Gtk.Label(label=f"{quantas} ▸"), "suave")
        b.add(self._duas_linhas(s.nome, direita, frase, marca))
        b.get_accessible().set_name(", ".join(filter(None, (s.nome, marca, quantas))) + f": {frase}")
        b.connect("clicked", lambda b: self._abrir_servico(r, s, aba, b))
        self.por(Gtk.Separator(), onde)
        self.por(b, onde)

    def _abrir_servico(self, r, s, aba, linha):
        """Troca o conteúdo da aba pela tela do serviço. Voltar devolve a lista no mesmo lugar."""
        escondidos = [w for w in aba.get_children() if w.get_visible()]
        rolagem = self.rolagem.get_vadjustment()
        altura = rolagem.get_value()
        for w in escondidos:
            w.hide()
        tela = self.por(pilha(10), aba)

        def voltar(*_):
            aba.remove(tela)
            for w in escondidos:
                w.show()
            linha.grab_focus()
            self.mudou()
            GLib.idle_add(lambda: rolagem.set_value(altura) and False)

        b = self.por(botao("◂ Por serviço", voltar, "link"), tela)
        b.set_halign(Gtk.Align.START)
        b.get_accessible().set_name("Voltar para Por serviço")
        self._tela_do_servico(r, s, tela)
        b.grab_focus()
        rolagem.set_value(0)

    def _tela_do_servico(self, r, s, onde):
        """Quem tem o serviço, com qual programa, para que ele serve e o comando para olhar todas."""
        total = len(s.enderecos)
        self.por(curto(f"{s.nome} em {contar(total, 'máquina', 'máquinas')}", 3, "resumo"), onde)
        if por_servico.cortado(r):
            self.por(rotulo(SO_O_COMECO, "suave"), onde)
        self._aos_poucos(s.maquinas, self._porta_do_servico, self.por(pilha(0), onde))
        if any(m.antiga for m in s.maquinas):
            self.por(rotulo(NAO_VULNERAVEL, "suave"), onde)
        if s.para_que:
            titulo = "O que isso quer dizer" if s.nome in por_servico.SEM_SERVICO else "Para que serve"
            self.caixa(titulo, s.para_que, onde=onde)
        if comando := por_servico.comando_do_resultado(r, s):
            titulo = titulo_do_comando(por_servico.quantas_no_comando(s), total)
            caixa = self.caixa(titulo, onde=onde)
            if por_servico.tem_publico(s):
                self.caixa(AUTORIZACAO, classe="aviso", onde=caixa)
            self.comando(caixa, comando)

    def _porta_do_servico(self, m, onde):
        if m.protocolo:
            sem_programa = f"Versão {m.protocolo} do protocolo"
        else:
            sem_programa = "Palpite pelo número da porta" if m.palpite else "Versão não identificada"
        direita = classes(Gtk.Label(label=por_servico.numero(m.porta)), "suave")
        marca = "mais antiga" if m.antiga else ""
        linha = self._duas_linhas(m.endereco, direita, m.programa or sem_programa, marca, mono=True)
        linha.set_margin_top(7)
        linha.set_margin_bottom(7)
        self.por(Gtk.Separator(), onde)
        self.por(linha, onde)
        if m.palpite and m.programa:
            self.por(rotulo("O nome do serviço é um palpite pelo número da porta.", "suave"), onde)
