#!/bin/bash
# Remove o Reconta, as preferências e a chave da IA. As anotações ficam.
DADOS="$HOME/.local/share"
CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}"

python3 "$DADOS/reconta/atalho.py" --desligar 2>/dev/null   # só remove o atalho se for o do Reconta
rm -rf "$DADOS/reconta" "$CONFIG/reconta" "$CONFIG/robozinho"   # robozinho era o nome até a versão 0.4
grep -qs "reconta/linha.py" "$HOME/.local/bin/reconta" && rm -f "$HOME/.local/bin/reconta"
rm -f "$DADOS/applications/reconta.desktop" "$CONFIG/autostart/reconta.desktop"
echo "Reconta removido, junto com a chave da IA."
NOTAS="${XDG_DATA_HOME:-$DADOS}/reconta-dados"
if [ -d "$NOTAS" ]; then
  echo "Suas anotações ficaram em $NOTAS. Apague se não quiser."
fi
