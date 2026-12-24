#!/bin/bash
python3 "$HOME/.local/share/robozinho/atalho.py" --desligar 2>/dev/null   # só remove o atalho se for o do robozinho
rm -rf "$HOME/.local/share/robozinho" "$HOME/.config/robozinho"
rm -f "$HOME/.local/share/applications/robozinho.desktop" "$HOME/.config/autostart/robozinho.desktop"
echo "Robozinho removido, junto com a chave da IA."
[ -d "$HOME/.local/share/robozinho-dados" ] && echo "Suas anotações ficaram em ~/.local/share/robozinho-dados. Apague se não quiser."
exit 0
