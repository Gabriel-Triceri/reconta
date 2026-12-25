"""Parte do balão que consulta e mostra as falhas conhecidas."""

import threading

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

import falhas  # noqa: E402
from estilo import botao, pilha, rotulo  # noqa: E402


class PainelFalhas:
    """Métodos de falhas conhecidas usados pela classe Balao."""

    def lista_versoes(self, versoes, onde):
        """Explica o que será enviado e espera a pessoa pedir a consulta de cada programa."""
        self.por(
            rotulo(
                "A consulta envia ao NVD só o nome e a versão do programa, e depois busca a chance de"
                " exploração no EPSS.",
                "suave",
            ),
            onde,
        )
        for v in versoes:
            area = self.caixa(f"{v['nome']} {v['versao']}", onde=onde)
            area = self.por(pilha(8), area)
            b = botao("Consultar na internet", lambda b, a=area, v=v: self.consultar(b, a, v), "forte")
            b.set_halign(Gtk.Align.START)
            self.por(b, area)

    def consultar(self, b, area, v):
        """Consulta em segundo plano e mostra a resposta ou o erro."""
        b.set_sensitive(False)
        b.set_label("Consultando…")
        vez = self.vez

        def trabalho():
            try:
                res, erro = falhas.consultar(v["cpe"], v["versao"]), None
            except falhas.FalhaConsulta as e:
                res, erro = None, str(e)
            except Exception as e:  # nunca deixar o botão travado
                res, erro = None, f"Erro inesperado na consulta: {type(e).__name__}"
            GLib.idle_add(pronto, res, erro)

        def pronto(res, erro):
            if vez == self.vez:
                for w in area.get_children()[1:]:
                    area.remove(w)
                if erro:
                    b.set_sensitive(True)
                    b.set_label("Tentar de novo")
                    self.por(rotulo(erro), area)
                else:
                    for w in area.get_children():
                        area.remove(w)
                    self.mostrar_falhas(area, v, res)
            return False

        threading.Thread(target=trabalho, daemon=True).start()

    def mostrar_falhas(self, area, v, lista):
        """Separa as falhas usadas em ataques reais das outras."""
        if not lista:
            self.por(rotulo("Nenhuma falha encontrada nesta base. Isso não significa que é seguro."), area)
        else:
            t = (
                "Possivelmente afetado. A versão sozinha não prova a falha: ela pode depender da configuração"
                " ou já ter sido corrigida."
            )
            if v["distro"]:
                t += (
                    " Aqui isso é ainda mais provável: o programa veio de uma distribuição, que costuma"
                    " corrigir falhas sem mudar o número principal da versão."
                )
            self.por(rotulo(t), area)
            reais, outras = [f for f in lista if f["ataques"]], [f for f in lista if not f["ataques"]]
            if reais:
                self.abre(
                    "Usadas em ataques reais",
                    lambda d: self.lista_falhas(reais, d),
                    str(len(reais)),
                    area,
                    True,
                )
            else:
                self.por(rotulo("Nenhuma consta como usada em ataques reais."), area)
            if outras:
                self.abre("Outras falhas", lambda d: self.lista_falhas(outras, d), str(len(outras)), area)
        self.por(rotulo(falhas.AVISO_NVD, "suave"), area)

    def lista_falhas(self, lista, onde):
        """Lista as falhas aos poucos: 5 primeiro, depois de 10 em 10."""
        area = self.por(pilha(0), onde)
        ver = botao("", lambda *_: mais(10))
        mostradas = [0]

        def mais(n):
            for f in lista[mostradas[0] : mostradas[0] + n]:
                nota = f" {f['nota']}" if f["nota"] is not None else ""
                self.abre(f["id"], lambda d, f=f: self.falha(f, d), f"{f['gravidade']}{nota}", area)
                mostradas[0] += 1
            resta = len(lista) - mostradas[0]
            ver.set_label(f"Ver mais ({resta})")
            ver.set_visible(resta > 0)
            self.mudou()

        self.por(ver, onde)
        mais(5)

    def falha(self, f, onde):
        """Detalhes de uma falha."""
        orig = f["original"][:420] + ("…" if len(f["original"]) > 420 else "")
        self.por(rotulo(f["resumo"] or "Ainda sem explicação em português. Texto original: " + orig), onde)
        fatos = [f["condicao"]] if f["condicao"] else []
        fatos.append(f"Exploit público: {'sim' if f['exploit'] else 'não consta'}")
        if f["epss"] is not None:
            p = f["epss"] * 100
            fatos.append(
                "Chance de exploração em 30 dias (EPSS): "
                + ("menos de 1%" if p < 1 else "mais de 99%" if p > 99 else f"{p:.0f}%")
            )
        fatos.append("Correção: " + (f["correcao"] or "veja a descrição no NVD"))
        if f["contestada"]:
            fatos.append("Esta falha é contestada: nem todos concordam que é um problema.")
        self.por(rotulo("\n".join(fatos)), onde)
