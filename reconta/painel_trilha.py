"""Parte do balão que mostra a trilha do reconhecimento."""

import gi

gi.require_version("Gtk", "3.0")

import trilha  # noqa: E402
from estilo import pilha, rotulo  # noqa: E402


class PainelTrilha:
    """Métodos da trilha usados pela classe Balao."""

    def linha_trilha(self, t, onde):
        """Linha que abre e mostra a etapa atual, a próxima e a lista completa."""
        total = len(t["etapas"])
        self.abre("Trilha", lambda d: self.mostrar_trilha(t, d), f"etapa {t['atual'] + 1} de {total}", onde)

    def trilha_inteira(self):
        """Trilha completa, para quem não sabe por onde começar."""
        self.limpar()
        self.mostrar_campo(False)
        self.por(rotulo("Trilha do reconhecimento", "resumo"))
        self.por(rotulo("Siga na ordem. No laboratório, sem um domínio, comece na etapa 4.", "suave"))
        self.mostrar_trilha(trilha.montar(), self.por(pilha(8)))

    def mostrar_trilha(self, t, onde):
        """Mostra a próxima etapa em destaque e uma linha que abre para cada etapa."""
        if t["atual"] is not None:
            self._proxima(t, onde)
        lista = self.por(pilha(0), onde)
        for i, etapa in enumerate(t["etapas"]):
            marca = {t["atual"]: "você está aqui", t["proxima"]: "próxima"}.get(i, "")
            if t["atual"] is None:
                marca = ""
            self.abre(f"{i + 1}. {etapa['nome']}", lambda d, e=etapa: self._etapa(e, d), marca, lista)

    def _proxima(self, t, onde):
        if t["proxima"] is None:
            self.por(rotulo(trilha.TRILHA["fim"]), onde)
            return
        etapa = t["etapas"][t["proxima"]]
        if etapa["nivel"] == "ativo" and t["etapas"][t["atual"]]["nivel"] != "ativo":
            self.caixa("Precisa de autorização", trilha.TRILHA["autorizacao"], "aviso", onde)
        self.passo(self._sugestao(f"Próxima etapa: {etapa['nome']}", etapa), onde)

    def _etapa(self, etapa, onde):
        self.por(rotulo(f"{etapa['faz']}\nAnote: {etapa['anote']}"), onde)
        self.passo(self._sugestao("Comando" if etapa["comando"] else "Exemplo", etapa), onde)

    @staticmethod
    def _sugestao(titulo, etapa):
        """(título, comando, nível) para a caixa com o botão Copiar."""
        if not etapa["comando"] and not titulo.startswith("Exemplo"):
            titulo += " (exemplo)"
        return titulo, etapa["comando"] or etapa["exemplo"], etapa["nivel"]
