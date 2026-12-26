"""Parte do balão que responde perguntas simples, como "o que é porta"."""

import gi

gi.require_version("Gtk", "3.0")
from estilo import rotulo  # noqa: E402


class PainelPerguntas:
    """Métodos das perguntas usados pela classe Balao."""

    def mostrar_conceito(self, b):
        """A resposta em duas frases, os exemplos e outras perguntas parecidas."""
        self.por(rotulo(b["titulo"], "resumo"))
        self.por(rotulo(b["texto"]))
        for titulo, texto in b["caixas"]:
            self.caixa(titulo, texto)
        if b["veja"]:
            self.por(rotulo("Veja também", "suave"))
        for i in range(0, len(b["veja"]), 2):
            pares = b["veja"][i : i + 2]
            self._botoes(*((nome.capitalize(), lambda nome=nome: self.perguntar(nome)) for nome in pares))
        self.mostrar_campo(True)

    def perguntar(self, nome):
        """O mesmo que escrever a pergunta e clicar em Explicar."""
        self.explicar_texto(f"o que é {nome}")
