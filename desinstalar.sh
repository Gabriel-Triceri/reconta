#!/bin/bash
# Remove o Reconta, as preferências e a chave da IA. As anotações ficam.
DADOS="$HOME/.local/share"
CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}"

python3 "$DADOS/reconta/atalho.py" --desligar 2>/dev/null   # só remove o atalho se for o do Reconta
rm -rf "$DADOS/reconta" "$CONFIG/reconta"
grep -qs "reconta/linha.py" "$HOME/.local/bin/reconta" && rm -f "$HOME/.local/bin/reconta"
rm -f "$DADOS/applications/reconta.desktop" "$CONFIG/autostart/reconta.desktop"
echo "Reconta removido, junto com a chave da IA."
if [ -d "$DADOS/reconta-dados" ]; then
  echo "Suas anotações ficaram em $DADOS/reconta-dados. Apague se não quiser."
fi
