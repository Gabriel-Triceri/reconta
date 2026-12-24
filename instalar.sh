#!/bin/bash
# Instala o robozinho só para o seu usuário. Pede senha apenas se faltar algum pacote.
set -e
cd "$(dirname "$0")"
DESTINO="$HOME/.local/share/robozinho"
if ! /usr/bin/python3 -c 'import gi, cairo; gi.require_version("Gtk","3.0"); from gi.repository import Gtk' 2>/dev/null; then
  echo "Faltam pacotes da interface gráfica. Vou instalar com apt:"
  sudo apt update && sudo apt install -y python3-gi python3-gi-cairo gir1.2-gtk-3.0
fi
mkdir -p "$DESTINO" "$HOME/.local/share/applications"
cp robozinho.py motor.py ferramentas.py manual.py falhas.py ia.py atalho.py balao.py conhecimento.json ferramentas.json icone.svg testes.py "$DESTINO/"
cat > "$HOME/.local/share/applications/robozinho.desktop" <<FIM
[Desktop Entry]
Type=Application
Name=Robozinho
Comment=Explica comandos e resultados de reconhecimento
Exec=/usr/bin/python3 "$DESTINO/robozinho.py"
Icon=$DESTINO/icone.svg
Categories=Education;
FIM
faltam=""
for f in nmap whois dig subfinder theHarvester whatweb; do command -v "$f" >/dev/null || faltam="$faltam $f"; done
[ -n "$faltam" ] && echo "Ferramentas que não achei aqui (o robozinho funciona sem elas):$faltam"
echo "Pronto! Abra o menu do Kali e procure por Robozinho."
echo "Ou rode: python3 $DESTINO/robozinho.py"
