"""Parte do balão que investiga um domínio e mostra a ficha dele em abas."""

import threading

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

import dominio  # noqa: E402
import ia  # noqa: E402
from estilo import botao, classes, pilha, rotulo  # noqa: E402
from painel_secoes import RESUMO, Secao  # noqa: E402

MAX_OUTROS = 60  # nomes sem pista mostrados


class PainelDominio:
    """Métodos da investigação de domínio usados pela classe Balao.

    O balão cria antes self.nome_ficha, o título que fica acima das abas.
    """

    def oferecer_dominio(self, nome):
        """Caixa com o botão Investigar. Nada é enviado antes do clique."""
        texto = "Junta registro, nomes, IPs e e-mail, só com fontes públicas. Não toca no site."
        caixa = self.caixa("Investigar este domínio", texto, "ok")
        b = botao("Investigar", lambda *_: self.investigar(nome), "forte")
        b.set_halign(Gtk.Align.START)
        self.por(b, caixa)
        envio = (
            f"Envia só o nome {nome} ao órgão de registro, ao DNS do Google e ao Cert Spotter (ou crt.sh)."
            " Os IPs achados vão ao RIPEstat."
        )
        self.por(rotulo(envio, "suave"))

    def investigar(self, nome):
        """Abre a ficha e consulta todas as fontes ao mesmo tempo."""
        self.limpar("passivo")
        self.mostrar_campo(False)
        self.trocavel = True
        self.nome_ficha.set_text(nome)
        self.nome_ficha.show()
        self.resposta = {}
        self.secoes_ficha = {
            s.nome: s
            for s in (
                Secao(RESUMO, "", lambda d: self._ficha_resumo(nome, d)),
                Secao("Nomes", "", lambda d: self._ficha_nomes(nome, d)),
                Secao("IPs", "", self._ficha_ips),
                Secao("E-mail", "", self._ficha_email),
            )
        }
        for s in self.secoes_ficha.values():
            self._aba(s.nome, s)
        self.abrir_secao(self.secoes_ficha[RESUMO])
        self._buscar(nome, dominio.FONTES)

    def _buscar(self, nome, fontes):
        """Consulta em segundo plano e redesenha a ficha a cada resposta."""
        vez = self.vez

        def chegou(fonte, dados):
            if vez == self.vez:
                self.resposta[fonte] = dados
                self._redesenhar()
            return False

        def trabalho(fonte):
            dados = dominio.consultar(fonte, nome)
            GLib.idle_add(chegou, fonte, dados)
            if fonte == "dns":  # só depois dele se sabe quais são os IPs
                GLib.idle_add(chegou, "donos", dominio.donos(dados))

        for fonte in fontes:
            threading.Thread(target=trabalho, args=(fonte,), daemon=True).start()

    def _redesenhar(self):
        """Refaz as abas que já foram abertas."""
        for nome, pagina in self.paginas.items():
            for w in pagina.get_children():
                pagina.remove(w)
            self.secoes_ficha[nome].preencher(pagina)

    def _tentar_de_novo(self, nome):
        """Repete só o que falhou."""
        fontes = {"dns" if f == "donos" else f for f in dominio.falhas(self.resposta)}
        for f in fontes:
            self.resposta.pop(f, None)
        if "dns" in fontes:
            self.resposta.pop("donos", None)
        self._redesenhar()
        self._buscar(nome, fontes)

    # ---- Abas ----

    def _ficha_resumo(self, nome, d):
        r = self.resposta
        if dominio.nao_existe(r):
            self.caixa(
                "Não achei este domínio", "Ele não tem registro nem DNS. Confira a digitação.", "aviso", d
            )
            return
        self._quadros(r, d)
        lista = self.por(pilha(0), d)
        for titulo, valor in dominio.linhas(r):
            self._dado(titulo, valor, lista)
        dns = r.get("dns")
        if isinstance(dns, dict) and (selo := dominio.selo_email(dns))[2] == "aviso":
            comeco = "Falta proteção" if selo[0] == "falta" else "Proteção fraca"
            self.caixa(f"{comeco} contra e-mail falso", "Veja a aba E-mail.", "aviso", d)
        if not dominio.completo(r):
            self.por(rotulo("Consultando…", "suave"), d)
        elif falhas := dominio.falhas(r):
            self._aviso_falha(nome, falhas, d)
        if comando := dominio.comando_sites(nome, r):
            self.passo(("Ver quais sites respondem", comando, "leve"), d)
        if dominio.completo(r):
            if self.investigacao:
                self.guardar_no_relatorio(self.investigacao.acrescentar_ficha(nome, r), d)
            self._rodape_ficha(nome, d)

    def _quadros(self, r, d):
        """Os três números principais. Cada um abre a aba dele."""

        def numero(fonte, contar):
            if fonte not in r:
                return "…"
            return "?" if r[fonte] == dominio.FALHOU else str(contar(r[fonte]))

        nomes = numero("nomes", lambda x: len(x["nomes"]))
        ips = numero("dns", lambda x: len(x["ips"]))
        dns = r.get("dns")
        email = dominio.selo_email(dns) if isinstance(dns, dict) else (ips, "e-mail", "")
        grade = Gtk.Grid(column_spacing=6, column_homogeneous=True)
        quadros = (
            ("Nomes", nomes, "nome" if nomes == "1" else "nomes", ""),
            ("IPs", ips, "IP" if ips == "1" else "IPs", ""),
            ("E-mail", *email),
        )
        for i, (aba, destaque, legenda, cor) in enumerate(quadros):
            b = classes(Gtk.Button(hexpand=True), "quadro", *([cor] if cor else []))
            dentro = pilha(0)
            dentro.pack_start(classes(Gtk.Label(label=destaque), "numero"), False, False, 0)
            dentro.pack_start(classes(Gtk.Label(label=legenda), "legenda"), False, False, 0)
            b.add(dentro)
            b.get_accessible().set_name(f"{aba}: {destaque} {legenda}")
            b.connect("clicked", lambda _, aba=aba: self.abrir_secao(self.secoes_ficha[aba]))
            grade.attach(b, i, 0, 1, 1)
        self.por(grade, d)

    def _aviso_falha(self, nome, falhas, d):
        """Diz o que faltou e oferece tentar de novo."""
        textos = dominio.DADOS["falhas"]
        titulo = "Não consegui buscar " + ", ".join(textos[f][0] for f in falhas)
        texto = " ".join(textos[f][1] for f in falhas)
        if len(falhas) == 1:
            texto += " O resto da ficha está completo."
        caixa = self.caixa(titulo, texto, onde=d)
        b = botao("Tentar de novo", lambda *_: self._tentar_de_novo(nome), "forte")
        b.set_halign(Gtk.Align.START)
        self.por(b, caixa)

    def _rodape_ficha(self, nome, d):
        """Botões Copiar ficha e Isso não ajudou."""

        def guardar(b):
            try:
                ia.nao_ajudou(nome, "investigar domínio")
                b.set_label("Anotado neste computador")
            except OSError:
                b.set_label("Não consegui anotar")
            b.set_sensitive(False)

        linha = Gtk.Box(spacing=10)
        copiar = botao("Copiar ficha", lambda b: self.copiar(b, dominio.ficha(nome, self.resposta)))
        linha.pack_start(copiar, False, False, 0)
        linha.pack_start(botao("Isso não ajudou", guardar, "link"), False, False, 0)
        self.por(linha, d)

    def _pronta(self, fonte, d):
        """Diz se a fonte respondeu. Se não, explica na aba."""
        if fonte not in self.resposta:
            self.por(rotulo("Consultando…", "suave"), d)
        elif self.resposta[fonte] == dominio.FALHOU:
            o_que, motivo = dominio.DADOS["falhas"][fonte]
            self.caixa(f"Não consegui buscar {o_que}", f"{motivo} Tente de novo na aba Resumo.", onde=d)
        else:
            return True
        return False

    def _ficha_nomes(self, nome, d):
        if not self._pronta("nomes", d):
            return
        dados = self.resposta["nomes"]
        com_pista, outros = dominio.separar(dados["nomes"], nome)
        if not dados["nomes"]:
            self.por(rotulo("Nenhum subdomínio apareceu em certificados. Não quer dizer que não exista."), d)
        if com_pista:
            n = len(com_pista)
            caixa = self.caixa(
                f"{n} nomes que dão pistas" if n > 1 else "1 nome que dá pista", classe="aviso", onde=d
            )
            for completo, sugere in com_pista:
                self.por(rotulo(completo, "mono"), caixa)
                self.por(rotulo(sugere, "suave"), caixa)
        if outros:
            self.por(rotulo(f"Outros {len(outros)}" if com_pista else f"{len(outros)} no total", "nome"), d)
            resto = len(outros) - MAX_OUTROS
            lista = ", ".join(outros[:MAX_OUTROS]) + (f" e mais {resto}" if resto > 0 else "")
            self.por(rotulo(lista, "mono"), d)
            if resto > 0:
                self.por(rotulo("Copiar ficha, no Resumo, traz a lista inteira.", "suave"), d)
        if dados["nomes"]:
            aviso = "O nome sugere o uso, mas não confirma. Pode haver nomes que já não existem."
            self.por(rotulo(aviso, "suave"), d)
        self.por(rotulo(f"Fonte: certificados públicos, pelo {dados['fonte']}.", "suave"), d)

    def _ficha_ips(self, d):
        if not self._pronta("dns", d):
            return
        r = self.resposta
        ips = list(r["dns"]["ips"].items())
        if not ips:
            self.por(rotulo("O DNS não tem um IPv4 para este domínio nem para o www."), d)
        for ip, usam in ips[: dominio.MAX_IPS]:
            caixa = self.caixa(ip, dominio.empresa(ip, r), onde=d, mono=True)
            self.por(rotulo(f"Usado por {' e '.join(usam)}", "suave"), caixa)
        if len(ips) > dominio.MAX_IPS:
            self.por(rotulo(f"Mostro {dominio.MAX_IPS} de {len(ips)}.", "suave"), d)
        if frente := dominio.cdn(r):
            texto = f"Na frente dele fica uma CDN: {frente}"
            self.caixa("Provavelmente não é o servidor do site", texto, "aviso", d)
        self.por(rotulo("Fontes: DNS do Google e RIPEstat.", "suave"), d)

    def _ficha_email(self, d):
        if not self._pronta("dns", d):
            return
        dns = self.resposta["dns"]
        self._dado("Quem cuida", dominio.quem_cuida_do_email(dns), self.por(pilha(0), d))
        for titulo, texto, classe in dominio.protecao(dns).values():
            self.caixa(titulo, texto, classe, d)
        self.por(rotulo("DKIM não dá para conferir de fora sem saber o nome da chave.", "suave"), d)
        self.por(rotulo("Fonte: DNS do Google.", "suave"), d)
