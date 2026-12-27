"""Parte da ficha de domínio com a lista única de nomes, os serviços de fora e o que falta antes do scan."""

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk  # noqa: E402

import superficie  # noqa: E402
from dominio import FALHOU  # noqa: E402
from estilo import botao, classes, pilha, rotulo  # noqa: E402
from superficie import FORA, INTERNO, OK, PODE, quantos  # noqa: E402

MAX_ABERTOS = 8  # nomes mostrados com detalhe
MAX_RESTO = 60  # nomes mostrados ao abrir "Mais"
# estado: (marca, classe de estilo)
MARCAS = {
    superficie.OK: ("✓", "conferido"),
    superficie.FALTA: ("!", "pendente"),
    superficie.ESPERANDO: ("…", "esperando"),
}


class PainelSuperficie:
    """Métodos usados pelo PainelDominio, que guarda as respostas em self.resposta."""

    # ---- Aba Nomes ----

    def _ficha_nomes(self, nome, d):
        r = self.resposta
        juntos = superficie.nomes(nome, r)
        if not juntos:
            if self._pronta("nomes", d):
                texto = "Nenhum subdomínio apareceu em certificados. Não quer dizer que não exista."
                self.por(rotulo(texto), d)
                self._pedir_mais_nomes(nome, d)
            return
        self.por(rotulo(f"{quantos(len(juntos), 'nome')}, sem repetir", "nome"), d)
        contagem = [f"{fonte} {n}" for fonte, n in superficie.por_fonte(juntos).items()]
        self.por(rotulo(", ".join(contagem).capitalize() + ".", "suave"), d)
        if r.get("nomes") == FALHOU or "nomes" not in r:
            self._pronta("nomes", d)
        com, sem, sem_consulta = superficie.separar(nome, r)
        if "enderecos" not in r:
            self.por(rotulo("Consultando os endereços…", "suave"), d)
            self._lista_de_nomes(nome, juntos, sem_consulta, d)
        else:
            if r["enderecos"] != FALHOU and r["enderecos"]["coringa"]:
                texto = (
                    "Ele dá um endereço até para nomes inventados. Ter endereço não prova que o nome existe."
                )
                self.caixa("Este domínio responde a qualquer nome", texto, "aviso", d)
            grupos = (
                ("Com endereço", com),
                ("Sem endereço", sem),
                ("Não consultei", sem_consulta),
            )
            self._grupos_de_nomes(nome, juntos, [g for g in grupos if g[1]], d)
        self._pedir_mais_nomes(nome, d)
        self.por(rotulo("O nome sugere o uso, mas não confirma.", "suave"), d)

    def _grupos_de_nomes(self, nome, juntos, grupos, d):
        """Um botão para cada grupo. Clicar troca a lista de baixo."""
        linha, lista = Gtk.Box(spacing=6), pilha(0)
        botoes = {}

        def mostrar(titulo):
            for w in lista.get_children():
                lista.remove(w)
            for outro, b in botoes.items():
                contexto = b.get_style_context()
                (contexto.add_class if outro == titulo else contexto.remove_class)("forte")
            self._lista_de_nomes(nome, juntos, dict(grupos)[titulo], lista)

        for titulo, quais in grupos:
            botoes[titulo] = botao(f"{titulo} {len(quais)}", lambda *_, t=titulo: mostrar(t), "filtro")
            linha.pack_start(botoes[titulo], False, False, 0)
        self.por(linha, d)
        self.por(lista, d)
        mostrar(grupos[0][0])

    def _lista_de_nomes(self, principal, juntos, quais, d):
        for nome in quais[:MAX_ABERTOS]:
            self._um_nome(principal, nome, juntos[nome], d)
        resto = quais[MAX_ABERTOS:]
        if resto:
            texto = "\n".join(resto[:MAX_RESTO])
            if len(resto) > MAX_RESTO:
                texto += f"\ne mais {len(resto) - MAX_RESTO}. Copiar ficha, no Resumo, traz todos."
            titulo = f"Mais {quantos(len(resto), 'nome')}"
            self.abre(titulo, lambda x: self.por(rotulo(texto, "mono"), x), onde=d)

    def _um_nome(self, principal, nome, fontes, d):
        """O nome, o endereço dele, quem o achou e o que ele sugere."""
        r, detalhes = self.resposta, [f"Achado por: {', '.join(fontes)}"]
        enderecos = r.get("enderecos")
        dados = enderecos["nomes"].get(nome, FALHOU) if isinstance(enderecos, dict) else FALHOU
        if dados != FALHOU and dados["ips"]:
            detalhes[0] = f"{', '.join(dados['ips'][:3])}. {detalhes[0]}"
            if superficie.so_coringa(nome, r):
                detalhes.append("Mesmo endereço de um nome inventado")
        self._linha_de_nome(nome, detalhes, d, superficie.sugere(nome, principal))

    def _linha_de_nome(self, nome, detalhes, d, pista=None):
        """O nome em cima e os detalhes embaixo, em letra menor."""
        peca = classes(pilha(1), "linha-nome")
        peca.pack_start(rotulo(nome, "mono"), False, False, 0)
        for detalhe in detalhes:
            peca.pack_start(rotulo(detalhe, "suave"), False, False, 0)
        if pista:
            peca.pack_start(rotulo(f"Pista: {pista}", "suave", "pista"), False, False, 0)
        self.por(peca, d)

    def _pedir_mais_nomes(self, nome, d):
        """Ensina a juntar o resultado das ferramentas."""
        if superficie.anotados(nome):
            return
        self.passo(("Achar mais nomes", f"subfinder -d {nome}", "passivo"), d)
        self.por(rotulo("Rode, selecione o resultado, e os nomes entram nesta lista.", "suave"), d)

    # ---- Aba Serviços ----

    def _ficha_servicos(self, nome, d):
        if not self._pronta("dns", d):
            return
        r = self.resposta
        quem = superficie.quem_cuida_do_dns(nome, r["dns"]) or "não consegui descobrir"
        self._dado("Quem cuida do DNS", quem, self.por(pilha(0), d))
        self.por(rotulo("Quem entra nessa conta muda para onde o site aponta.", "suave"), d)
        if regra := superficie.quem_emite(r["dns"]):
            titulo, texto, classe = regra
            self.caixa(titulo, texto, classe or None, d)
        if ligadas := superficie.contas(r["dns"]):
            self.caixa("Contas ligadas ao domínio", ", ".join(ligadas) + ".", onde=d)
        self.por(rotulo("Serviços de fora", "nome"), d)
        if "enderecos" not in r:
            self.por(rotulo("Consultando…", "suave"), d)
        elif r["enderecos"] == FALHOU:
            self.por(rotulo("O DNS do Google não respondeu. Tente de novo na aba Resumo.", "suave"), d)
        else:
            self._lista_de_servicos(superficie.servicos(nome, r), d)
        self.por(rotulo("Fonte: DNS do Google.", "suave"), d)

    def _lista_de_servicos(self, servicos, d):
        lista = self.por(pilha(0), d)
        if not servicos:
            self.por(rotulo("Nenhum nome da lista aponta para outra empresa.", "suave"), lista)
        for nome, servico, existe in servicos:
            if existe:
                self._linha_de_nome(nome, [servico], lista)
        for nome, servico, existe in servicos:
            if not existe:
                texto = (
                    f"{nome} aponta para um nome que não existe mais ({servico})."
                    " Avise quem cuida do DNS para apagar ou corrigir."
                )
                self.caixa("Um apelido sem destino", texto, "aviso", d)

    # ---- Antes do primeiro scan ----

    def _falta_antes_do_scan(self, nome, d):
        """No Resumo: quantas coisas já se sabe, e o botão para ver o resto."""
        r = self.resposta
        if not superficie.completo(r):
            return
        itens = superficie.antes_do_scan(nome, r)
        prontos = sum(i.estado == OK for i in itens)
        texto = f"{prontos} de {len(itens)} conferidos."
        falta = [i.titulo for i in itens if i.estado != OK]
        if falta:
            texto += f" Veja: {', '.join(falta)}."
        caixa = self.caixa("Antes do primeiro scan", texto, onde=d)
        b = botao("Ver antes de escanear", lambda *_: self.ver_antes_do_scan(nome), "forte")
        b.set_halign(Gtk.Align.START)
        self.por(b, caixa)

    def ver_antes_do_scan(self, nome):
        """O que já se sabe sem tocar no alvo, o que é de outra empresa e o comando só com o resto."""
        r = self.resposta
        self.limpar("ativo")
        self.mostrar_campo(False)
        self.trocavel = True
        self.por(rotulo("Antes do primeiro scan", "resumo"))
        self.por(rotulo(f"{nome}. Preenchido com o que já foi descoberto.", "suave"))
        lista = self.por(pilha(6))
        for item in superficie.antes_do_scan(nome, r):
            self._item(item, lista)
        grupos = superficie.alvos(nome, r)
        if grupos[INTERNO]:
            ips = ", ".join(ip for ip, _, _ in grupos[INTERNO])
            self.caixa("IP interno no DNS público", f"{ips}. Só funciona de dentro da rede do cliente.")
        if comando := superficie.comando(nome, r):
            caixa = self.caixa("Pode entrar no scan, se estiver autorizado", classe="ok")
            for ip, empresa, _ in grupos[PODE]:
                self.por(rotulo(f"{ip}: {empresa}"), caixa)
            aviso = "A empresa é a dona da rede, e pode ser só o provedor. Confira na lista do cliente."
            self.por(rotulo(aviso, "suave"), caixa)
            self.passo(("Portas e versões", comando, "ativo"))
        else:
            motivo = "Os IPs achados são de outras empresas ou estão sem dono conhecido."
            if not any(grupos.values()):
                motivo = "Não achei nenhum IP."
            texto = f"{motivo} Peça ao cliente a lista por escrito."
            self.caixa("Nenhum IP pronto para o scan", texto, "aviso" if grupos[FORA] else None)
        self.por(rotulo("Tenha a autorização por escrito antes de rodar.", "suave"))
        self.por(botao("Voltar para a ficha", lambda *_: self.abrir_ficha(nome)))

    def _item(self, item, onde):
        """Uma linha da conferência, com a marca, o título e o detalhe."""
        sinal, classe = MARCAS[item.estado]
        linha = classes(Gtk.Box(spacing=10), "item", classe)
        marca = classes(Gtk.Label(label=sinal, valign=Gtk.Align.START), "marca")
        linha.pack_start(marca, False, False, 0)
        textos = pilha(1)
        textos.pack_start(rotulo(item.titulo, "nome"), False, False, 0)
        textos.pack_start(rotulo(item.texto), False, False, 0)
        linha.pack_start(textos, True, True, 0)
        self.por(linha, onde)
