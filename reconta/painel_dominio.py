"""Parte do balão que investiga um domínio e mostra a ficha dele em abas."""

import threading

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

import dominio  # noqa: E402
import ia  # noqa: E402
import superficie  # noqa: E402
from estilo import botao, classes, pilha, rotulo  # noqa: E402
from painel_secoes import RESUMO, Secao  # noqa: E402
from painel_superficie import PainelSuperficie  # noqa: E402

MAX_IPS = 12  # mostrados na aba IPs


class PainelDominio(PainelSuperficie):
    """Métodos da investigação de domínio usados pela classe Balao.

    O balão cria antes self.nome_ficha, o título que fica acima das abas.
    """

    def oferecer_dominio(self, nome, novos=0):
        """Caixa com o botão Investigar. Nada é enviado antes do clique.

        novos diz quantos nomes deste resultado ainda não estavam na lista do domínio.
        """
        texto = "Junta registro, nomes, IPs, e-mail e serviços, só com fontes públicas. Não toca no site."
        titulo = "Investigar este domínio"
        if novos:
            titulo = f"{superficie.quantos(novos, 'nome')} para a ficha de {nome}"
            texto = "Junto com os que já achei e mostro quem achou cada um. Não toca no site."
        caixa = self.caixa(titulo, texto, "ok")
        b = botao("Investigar", lambda *_: self.investigar(nome), "forte")
        b.set_halign(Gtk.Align.START)
        self.por(b, caixa)
        envio = (
            f"Envia o nome {nome} ao órgão de registro, ao DNS do Google e ao Cert Spotter (ou crt.sh)."
            f" Até {superficie.MAX_CONSULTAS} subdomínios vão ao DNS do Google, e os IPs, ao RIPEstat."
        )
        self.por(rotulo(envio, "suave"))

    def investigar(self, nome):
        """Abre a ficha e consulta todas as fontes ao mesmo tempo."""
        self.resposta = {}
        self.abrir_ficha(nome)
        self._buscar(nome, dominio.FONTES)

    def abrir_ficha(self, nome):
        """Monta as abas com o que já está em self.resposta. Não consulta nada."""
        self.limpar("passivo")
        self.mostrar_campo(False)
        self.trocavel = True
        self.nome_ficha.set_text(nome)
        self.nome_ficha.show()
        self.secoes_ficha = {
            s.nome: s
            for s in (
                Secao(RESUMO, "", lambda d: self._ficha_resumo(nome, d)),
                Secao("Nomes", "", lambda d: self._ficha_nomes(nome, d)),
                Secao("IPs", "", lambda d: self._ficha_ips(nome, d)),
                Secao("E-mail", "", self._ficha_email),
                Secao("Serviços", "", lambda d: self._ficha_servicos(nome, d)),
            )
        }
        for s in self.secoes_ficha.values():
            self._aba(s.nome, s)
        self.abrir_secao(self.secoes_ficha[RESUMO])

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

        def dos_nomes(antes):
            """Os endereços dependem da lista de nomes, e os donos deles, dos endereços."""
            for outra in antes:
                outra.join()
            r = dict(self.resposta)
            for fonte in dominio.FONTES:  # a tela pode ainda não ter recebido
                r[fonte] = r[fonte] if fonte in r else dominio.consultar(fonte, nome)
            r["enderecos"] = superficie.enderecos(nome, superficie.nomes(nome, r))
            GLib.idle_add(chegou, "enderecos", r["enderecos"])
            r["donos"] = r.get("donos") or dominio.donos(r["dns"])
            GLib.idle_add(chegou, "outros_donos", superficie.outros_donos(r))

        consultas = [threading.Thread(target=trabalho, args=(fonte,), daemon=True) for fonte in fontes]
        for consulta in consultas:
            consulta.start()
        threading.Thread(target=dos_nomes, args=(consultas,), daemon=True).start()

    def _redesenhar(self):
        """Refaz as abas que já foram abertas."""
        for nome, pagina in self.paginas.items():
            for w in pagina.get_children():
                pagina.remove(w)
            self.secoes_ficha[nome].preencher(pagina)

    def _tentar_de_novo(self, nome):
        """Repete só o que falhou."""
        fontes = {"dns" if f == "donos" else f for f in superficie.falhas(self.resposta)} - {"enderecos"}
        for f in (*fontes, "enderecos", "outros_donos"):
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
        self._quadros(nome, r, d)
        lista = self.por(pilha(0), d)
        for titulo, valor in [*dominio.linhas(r), *superficie.linhas(nome, r)]:
            self._dado(titulo, valor, lista)
        dns = r.get("dns")
        if isinstance(dns, dict) and (selo := dominio.selo_email(dns))[2] == "aviso":
            comeco = "Falta proteção" if selo[0] == "falta" else "Proteção fraca"
            self.caixa(f"{comeco} contra e-mail falso", "Veja a aba E-mail.", "aviso", d)
        if not superficie.completo(r):
            self.por(rotulo("Consultando…", "suave"), d)
        elif falhas := superficie.falhas(r):
            self._aviso_falha(nome, falhas, d)
        self._falta_antes_do_scan(nome, d)
        if comando := dominio.comando_sites(nome, r):
            self.passo(("Ver quais sites respondem", comando, "leve"), d)
        if superficie.completo(r):
            if self.investigacao:
                self.guardar_no_relatorio(self.investigacao.acrescentar_ficha(nome, r), d)
            self._rodape_ficha(nome, d)

    def _quadros(self, nome, r, d):
        """Os três números principais. Cada um abre a aba dele."""

        def numero(fonte, contar):
            if fonte not in r:
                return "…"
            return "?" if r[fonte] == dominio.FALHOU else str(contar(r[fonte]))

        nomes = numero("nomes", lambda x: len(superficie.nomes(nome, r)))
        ips = numero("dns", lambda _: len(superficie.ips(nome, r)))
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
        copiar = botao("Copiar ficha", lambda b: self.copiar(b, superficie.ficha(nome, self.resposta)))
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

    def _sem_dono_ainda(self, ip):
        r = self.resposta
        return "outros_donos" not in r and ip not in (r.get("donos") or {})

    def _ficha_ips(self, nome, d):
        if not self._pronta("dns", d):
            return
        r = self.resposta
        todos = {**r, "donos": superficie.donos(r)}
        ips = list(superficie.ips(nome, r).items())
        if not ips:
            self.por(rotulo("O DNS não tem um IPv4 para este domínio nem para os nomes dele."), d)
        for ip, usam in ips[:MAX_IPS]:
            empresa = "Consultando…" if self._sem_dono_ainda(ip) else dominio.empresa(ip, todos)
            caixa = self.caixa(ip, empresa, onde=d, mono=True)
            mais = f" e mais {len(usam) - 3}" if len(usam) > 3 else ""
            self.por(rotulo(f"Usado por {', '.join(usam[:3])}{mais}", "suave"), caixa)
        if len(ips) > MAX_IPS:
            self.por(rotulo(f"Mostro {MAX_IPS} de {len(ips)}.", "suave"), d)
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
