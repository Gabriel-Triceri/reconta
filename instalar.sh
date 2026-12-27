#!/bin/bash
# Instala ou atualiza o Reconta só para o seu usuário.
# Pede senha apenas se faltar algum pacote da interface gráfica.
set -e
cd "$(dirname "$0")"

DADOS="$HOME/.local/share"
CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}"
DESTINO="$DADOS/reconta"
APPS="$DADOS/applications"
COMANDOS="$HOME/.local/bin"

instalar_pacotes() {
  if ! /usr/bin/python3 -c 'import gi, cairo; gi.require_version("Gtk","3.0"); from gi.repository import Gtk' 2>/dev/null; then
    echo "Faltam pacotes da interface gráfica. Vou instalar com apt:"
    sudo apt update && sudo apt install -y python3-gi python3-gi-cairo gir1.2-gtk-3.0
  fi
}

copiar_programa() {
  mkdir -p "$DESTINO/dados" "$APPS"
  cp reconta/*.py reconta/icone.svg "$DESTINO/"
  cp reconta/dados/*.json "$DESTINO/dados/"
  cp -r reconta/dados/site_escola "$DESTINO/dados/"
  pwd > "$DESTINO/origem.txt"   # para o aviso de versão nova mostrar o comando certo
  cat > "$APPS/reconta.desktop" <<FIM
[Desktop Entry]
Type=Application
Name=Reconta
Comment=Explica comandos e resultados de reconhecimento
Exec=/usr/bin/python3 "$DESTINO/reconta.py"
Icon=$DESTINO/icone.svg
Categories=Education;
FIM
}

# Até a versão 0.4, o programa se chamava Robozinho. Traz as preferências, a chave e as anotações.
migrar_nome_antigo() {
  local velho="$DADOS/robozinho" atalho_ligado=""
  if [ -f "$velho/atalho.py" ] && python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import atalho; sys.exit(not atalho.ligado())' "$velho" 2>/dev/null; then
    atalho_ligado=1
    python3 "$velho/atalho.py" --desligar
  fi
  [ -d "$CONFIG/robozinho" ] && [ ! -e "$CONFIG/reconta" ] && mv "$CONFIG/robozinho" "$CONFIG/reconta"
  [ -d "$DADOS/robozinho-dados" ] && [ ! -e "$DADOS/reconta-dados" ] && mv "$DADOS/robozinho-dados" "$DADOS/reconta-dados"
  if [ -f "$CONFIG/autostart/robozinho.desktop" ]; then
    sed 's/^Name=.*/Name=Reconta/; s#^Exec=.*#Exec=/usr/bin/python3 "'"$DESTINO"'/reconta.py"#' "$CONFIG/autostart/robozinho.desktop" > "$CONFIG/autostart/reconta.desktop"
    rm -f "$CONFIG/autostart/robozinho.desktop"
  fi
  [ -n "$atalho_ligado" ] && python3 "$DESTINO/atalho.py" --ligar
  rm -rf "$velho"
  rm -f "$APPS/robozinho.desktop"
}

# Cria o comando "reconta", para usar no terminal.
criar_comando() {
  mkdir -p "$COMANDOS"
  if [ -e "$COMANDOS/reconta" ] && ! grep -q "reconta/linha.py" "$COMANDOS/reconta"; then
    echo "Já existe outro programa chamado reconta em $COMANDOS. Não mexi nele."
    return
  fi
  printf '#!/bin/sh\nexec /usr/bin/python3 "%s/linha.py" "$@"\n' "$DESTINO" > "$COMANDOS/reconta"
  chmod +x "$COMANDOS/reconta"
  case ":$PATH:" in
    *":$COMANDOS:"*) echo 'No terminal, use: reconta "nmap -sV 192.168.56.101"' ;;
    *) echo "Para usar o comando reconta no terminal, saia da sessão e entre de novo, ou rode: $COMANDOS/reconta" ;;
  esac
}

avisar_ferramentas() {
  local faltam
  faltam=$(python3 "$DESTINO/manual.py")
  if [ -n "$faltam" ]; then
    echo "Ferramentas que não achei aqui (o Reconta funciona sem elas): $faltam"
  fi
}

instalar_pacotes
copiar_programa
migrar_nome_antigo
criar_comando
avisar_ferramentas
echo "Pronto! Abra o menu do Kali e procure por Reconta."
echo "Ou rode: python3 $DESTINO/reconta.py"
