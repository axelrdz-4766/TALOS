#!/usr/bin/env bash
# install-tools.sh — instalador user-space por packs de TALOS (sin root).
#
# Los paquetes opcionales se instalan en TALOS_TOOLS_HOME (~/.local/share/talos
# por defecto) y los enlaces en ~/.local/bin. Con --dry-run no escribe nada.
set -uo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TOOLS_HOME="${TALOS_TOOLS_HOME:-$HOME/.local/share/talos}"
BIN_DIR="$HOME/.local/bin"
PACKS=""
DRY_RUN=0
SYSTEM_INSTALL=0
SHA256_FILE=""
INIT_ENV=0
TMP_DIR=""

usage() {
  cat <<'EOF'
uso:
  scripts/install-tools.sh --pack LIST [--tools-home DIR] [--dry-run]
                           [--init-env] [--sha256-file FILE] [--system]

packs (separados por coma):
  core     python3 >= 3.11, bash, curl y git; opcional --init-env
  re       Ghidra 12.2 (analyzeHeadless)
  browser  venv de Playwright + Chromium (o TALOS_CHROMIUM_BIN)
  jwt      jwt_tool en venv propio (wrapper jwt-tool)
  web      katana y httpx como httpx-pd (release estáticos amd64)
  pwn      pwntools en venv
  crypto   pycryptodome en venv (length-extension también está en taloslab)
  nth      name-that-hash vía pipx
  arjun    arjun vía pipx (repo AGPL-3.0; se invoca como proceso externo)
  ad       impacket, bloodhound, ldapdomaindump y certipy-ad (pipx por app; sin Neo4j)
  win      NetExec, Evil-WinRM, Impacket, certipy, BloodHound y kerbrute; stack RDP/CLI
           (xfreerdp, Xvfb, xdotool, tesseract, ffmpeg, xclip) con --system
  all      re, browser, jwt, pwn, crypto, nth, arjun y web (no incluye core, ad ni win)

opciones:
  --dry-run             imprime las acciones y no escribe ni descarga nada
  --tools-home DIR      override de TALOS_TOOLS_HOME
  --sha256-file FILE    verifica los zips descargados con líneas "<sha256>  <asset>"
  --system              permite usar pacman/apt-get con sudo (off por defecto)
  --init-env            con core: crea harness.env si no existe (nunca lo pisa)
  -h, --h, --help       esta ayuda
EOF
}

die() {
  echo "ERROR: $*" >&2
  exit 2
}

sq() {
  python3 -c 'import shlex,sys; sys.stdout.write(shlex.quote(sys.argv[1]))' "$1"
}

cleanup() {
  if [ -n "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --pack)
      [ $# -ge 2 ] || die "falta valor para --pack"
      PACKS="${PACKS:+$PACKS,}$2"
      shift 2
      ;;
    --pack=*) PACKS="${PACKS:+$PACKS,}${1#*=}"; shift ;;
    --tools-home)
      [ $# -ge 2 ] || die "falta valor para --tools-home"
      TOOLS_HOME="$2"
      shift 2
      ;;
    --tools-home=*) TOOLS_HOME="${1#*=}"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --system) SYSTEM_INSTALL=1; shift ;;
    --init-env) INIT_ENV=1; shift ;;
    --sha256-file)
      [ $# -ge 2 ] || die "falta valor para --sha256-file"
      SHA256_FILE="$2"
      shift 2
      ;;
    --sha256-file=*) SHA256_FILE="${1#*=}"; shift ;;
    -h|--h|--help) usage; exit 0 ;;
    -*) die "opción desconocida: $1" ;;
    *) die "argumento inesperado: $1" ;;
  esac
done

if [ -z "$PACKS" ]; then
  echo "ERROR: --pack es obligatorio (usá --help)" >&2
  exit 2
fi

IFS=',' read -ra REQUESTED_PACKS <<< "$PACKS"
VALID_PACKS="core re browser jwt web pwn crypto nth arjun ad win all"
for raw_pack in "${REQUESTED_PACKS[@]}"; do
  pack=$(printf '%s' "$raw_pack" | tr -d '[:space:]')
  [ -n "$pack" ] || continue
  case " $VALID_PACKS " in
    *" $pack "*) ;;
    *) echo "ERROR: pack desconocido '$pack'" >&2; exit 2 ;;
  esac
done

if [ "$DRY_RUN" -eq 0 ]; then
  TMP_DIR=$(mktemp -d) || { echo "ERROR: no se pudo crear el directorio temporal" >&2; exit 1; }
  trap cleanup EXIT
fi

ensure_dir() {
  [ "$DRY_RUN" -eq 1 ] && return 0
  mkdir -p "$1"
}

verify_sha256() {
  local asset="$1" file="$2" expected actual
  [ -z "$SHA256_FILE" ] && return 0
  expected=$(awk -v a="$asset" '$2==a {print $1; exit}' "$SHA256_FILE" 2>/dev/null || true)
  if [ -z "$expected" ]; then
    echo "ERROR: falta el hash de $asset en $SHA256_FILE" >&2
    return 1
  fi
  actual=$(sha256sum "$file" | awk '{print $1}')
  if [ "$actual" != "$expected" ]; then
    echo "ERROR: sha256 no coincide para $asset" >&2
    return 1
  fi
  return 0
}

download_file() {
  local url="$1" dest="$2" asset="${1##*/}"
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY-RUN: curl -fL --retry 2 --connect-timeout 15 -o $dest $url"
    return 0
  fi
  if ! curl -fL --retry 2 --connect-timeout 15 -o "$dest" "$url"; then
    echo "ERROR: descarga falló: $url" >&2
    return 1
  fi
  verify_sha256 "$asset" "$dest"
}

install_pack_core() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY-RUN: verificar python3 >= 3.11, bash, curl y git"
    if [ "$INIT_ENV" -eq 1 ]; then
      echo "DRY-RUN: crear harness.env desde config/harness.env.example si no existe"
    fi
    return 0
  fi
  local errors=0
  if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: falta python3" >&2
    errors=$((errors + 1))
  elif ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
    echo "ERROR: se requiere python3 >= 3.11" >&2
    errors=$((errors + 1))
  fi
  for req in bash curl git; do
    if ! command -v "$req" >/dev/null 2>&1; then
      echo "ERROR: falta $req" >&2
      errors=$((errors + 1))
    fi
  done
  if [ "$INIT_ENV" -eq 1 ]; then
    if [ -f "$REPO_ROOT/harness.env" ]; then
      echo "AVISO: harness.env ya existe; no se sobrescribe"
    elif cp "$REPO_ROOT/config/harness.env.example" "$REPO_ROOT/harness.env"; then
      echo "OK: harness.env creado"
    else
      echo "ERROR: no se pudo crear harness.env" >&2
      errors=$((errors + 1))
    fi
  fi
  return "$errors"
}

install_pack_re() {
  local url="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip"
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY-RUN: descargar Ghidra 12.2 en $TOOLS_HOME/ghidra y enlazar analyzeHeadless"
    return 0
  fi
  ensure_dir "$TOOLS_HOME"
  local zip="$TMP_DIR/ghidra.zip"
  download_file "$url" "$zip" || return 1
  ensure_dir "$TOOLS_HOME/ghidra"
  unzip -q "$zip" -d "$TOOLS_HOME/ghidra" || { echo "ERROR: unzip de Ghidra falló" >&2; return 1; }
  local headless
  headless=$(find "$TOOLS_HOME/ghidra" -maxdepth 3 -type f -path '*/support/analyzeHeadless' | head -n 1)
  if [ -z "$headless" ]; then
    echo "ERROR: no se encontró support/analyzeHeadless tras descomprimir" >&2
    return 1
  fi
  chmod +x "$headless"
  ensure_dir "$BIN_DIR"
  ln -sfn "$headless" "$BIN_DIR/analyzeHeadless"
  if command -v java >/dev/null 2>&1; then
    local props min_java
    props=$(find "$TOOLS_HOME/ghidra" -maxdepth 4 -type f -name application.properties -path '*/Ghidra/*' | head -n 1)
    if [ -n "$props" ]; then
      min_java=$(grep -E '^application\.java\.min=' "$props" | head -n 1 | cut -d= -f2- | tr -d '[:space:]' || true)
      if [ -n "$min_java" ]; then
        echo "INFO: Ghidra requiere Java >= $min_java; verificá 'java -version'."
      fi
    fi
  else
    echo "AVISO: java no está instalado; Ghidra requiere JDK (instalalo con tu gestor o --system)." >&2
  fi
  echo "OK: Ghidra instalado ($headless)"
}

install_pack_browser() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY-RUN: crear venv $TOOLS_HOME/venvs/browser e instalar playwright==1.66.1 + Chromium"
    return 0
  fi
  local venv="$TOOLS_HOME/venvs/browser"
  ensure_dir "$TOOLS_HOME/venvs"
  python3 -m venv "$venv" || { echo "ERROR: no se pudo crear el venv de browser" >&2; return 1; }
  "$venv/bin/python" -m pip install 'playwright==1.66.1' || {
    echo "ERROR: pip install playwright falló" >&2
    return 1
  }
  if [ -n "${TALOS_CHROMIUM_BIN:-}" ] && [ -x "${TALOS_CHROMIUM_BIN}" ]; then
    echo "INFO: usando TALOS_CHROMIUM_BIN=$TALOS_CHROMIUM_BIN (sin descargar Chromium)"
  elif "$venv/bin/playwright" install --help 2>/dev/null | grep -q -- '--only-shell'; then
    "$venv/bin/python" -m playwright install --only-shell chromium || return 1
  else
    "$venv/bin/python" -m playwright install chromium || return 1
  fi
  local info="$TOOLS_HOME/browser-info.json"
  python3 - "$info" "$venv/bin/python" "${TALOS_CHROMIUM_BIN:-}" <<'PY'
import json
import os
import sys

path, python_bin, chromium = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(os.path.dirname(path), exist_ok=True)
payload = {"python": python_bin, "chromium": chromium or None}
tmp = path + ".tmp"
with open(tmp, "w", encoding="utf-8") as handle:
    json.dump(payload, handle, indent=2)
    handle.write("\n")
os.replace(tmp, path)
PY
  if [ $? -ne 0 ]; then
    echo "ERROR: no se pudo escribir browser-info.json" >&2
    return 1
  fi
  echo "OK: Playwright venv listo: $venv/bin/python"
  echo "INFO: podés fijar TALOS_BROWSER_PYTHON=$venv/bin/python en harness.env"
}

install_pack_jwt() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY-RUN: clonar jwt_tool en $TOOLS_HOME/tools/jwt_tool, venv e instalar requirements"
    return 0
  fi
  local base="$TOOLS_HOME/tools/jwt_tool"
  ensure_dir "$TOOLS_HOME/tools"
  if [ -d "$base/.git" ]; then
    git -C "$base" pull --ff-only || echo "AVISO: pull de jwt_tool falló; se continúa con lo existente" >&2
  else
    git clone --depth 1 https://github.com/ticarpi/jwt_tool.git "$base" || {
      echo "ERROR: git clone de jwt_tool falló" >&2
      return 1
    }
  fi
  python3 -m venv "$base/.venv" || { echo "ERROR: no se pudo crear el venv de jwt_tool" >&2; return 1; }
  "$base/.venv/bin/python" -m pip install -r "$base/requirements.txt" colorama || {
    echo "ERROR: pip install de jwt_tool falló" >&2
    return 1
  }
  local runtime="$base/runtime"
  ensure_dir "$runtime"
  ensure_dir "$TOOLS_HOME/bin"
  local wrapper="$TOOLS_HOME/bin/jwt-tool"
  local venv_py script runtime_q
  venv_py=$(sq "$base/.venv/bin/python")
  script=$(sq "$base/jwt_tool.py")
  runtime_q=$(sq "$runtime")
  {
    echo '#!/usr/bin/env bash'
    echo 'set -uo pipefail'
    echo "mkdir -p $runtime_q"
    echo "cd $runtime_q || exit 1"
    echo "exec $venv_py $script \"\$@\""
  } > "$wrapper"
  chmod +x "$wrapper"
  ensure_dir "$BIN_DIR"
  ln -sfn "$wrapper" "$BIN_DIR/jwt-tool"
  echo "OK: jwt-tool listo ($wrapper)"
}

install_pack_pwn() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY-RUN: crear venv $TOOLS_HOME/venvs/pwn e instalar pwntools==4.15.1"
    return 0
  fi
  local venv="$TOOLS_HOME/venvs/pwn"
  ensure_dir "$TOOLS_HOME/venvs"
  python3 -m venv "$venv" || return 1
  "$venv/bin/python" -m pip install 'pwntools==4.15.1' || {
    echo "ERROR: pip install pwntools falló" >&2
    return 1
  }
  echo "OK: pwntools listo ($venv)"
}

install_pack_crypto() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY-RUN: crear venv $TOOLS_HOME/venvs/crypto e instalar pycryptodome==4.8.1"
    return 0
  fi
  local venv="$TOOLS_HOME/venvs/crypto"
  ensure_dir "$TOOLS_HOME/venvs"
  if ! python3 -m venv "$venv"; then
    echo "AVISO: pack crypto falló (compilación/wheel); el core sigue funcionando" >&2
    return 1
  fi
  if ! "$venv/bin/python" -m pip install 'pycryptodome==4.8.1'; then
    echo "AVISO: pack crypto falló (compilación/wheel); el core sigue funcionando" >&2
    return 1
  fi
  echo "INFO: length-extension SHA-256/512 también está en stdlib tools/taloslab/crypto.py"
  echo "OK: pycryptodome listo ($venv)"
}

require_pipx() {
  if ! command -v pipx >/dev/null 2>&1; then
    echo "ERROR: falta pipx. Instalalo en user-space (p. ej. 'python3 -m pip install --user pipx' o tu gestor) y reintentá." >&2
    return 1
  fi
  return 0
}

install_pack_nth() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY-RUN: pipx install name-that-hash==1.11.0"
    return 0
  fi
  require_pipx || return 1
  pipx install 'name-that-hash==1.11.0' || { echo "ERROR: pipx install name-that-hash falló" >&2; return 1; }
  echo "OK: nth instalado"
}

install_pack_arjun() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY-RUN: pipx install arjun==2.2.7"
    return 0
  fi
  require_pipx || return 1
  pipx install 'arjun==2.2.7' || { echo "ERROR: pipx install arjun falló" >&2; return 1; }
  echo "OK: arjun instalado (AGPL-3.0; se invoca como proceso CLI externo)"
}

install_pack_ad() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY-RUN: pipx install impacket==0.13.1"
    echo "DRY-RUN: pipx install bloodhound==1.9.0"
    echo "DRY-RUN: pipx install ldapdomaindump==0.10.0"
    echo "DRY-RUN: pipx install certipy-ad==5.1.0"
    return 0
  fi
  require_pipx || return 1
  local pipx_py=()
  if [ -n "${TALOS_AD_PYTHON:-}" ] && [ -x "${TALOS_AD_PYTHON}" ]; then
    pipx_py=(--python "$TALOS_AD_PYTHON")
  fi
  local rc=0
  local imp_bin="${PIPX_HOME:-$HOME/.local/pipx}/venvs/impacket/bin"
  pipx install "${pipx_py[@]}" 'impacket==0.13.1' || rc=1
  pipx install "${pipx_py[@]}" 'bloodhound==1.9.0' || rc=1
  pipx install "${pipx_py[@]}" 'ldapdomaindump==0.10.0' || rc=1
  # certipy-ad sin extra [bloodhound]: no instala neo4j.
  if ! pipx install "${pipx_py[@]}" 'certipy-ad==5.1.0'; then
    echo "AVISO: certipy-ad no pudo instalarse; impacket, bloodhound y ldapdomaindump siguen disponibles." >&2
  fi
  if [ -d "$imp_bin" ]; then
    ensure_dir "$TOOLS_HOME/bin/ad"
    local script
    for script in "$imp_bin"/*.py; do
      [ -f "$script" ] || continue
      ln -sfn "$script" "$TOOLS_HOME/bin/ad/$(basename "$script")"
    done
    echo "OK: scripts impacket en $TOOLS_HOME/bin/ad (agregá solo ese directorio a PATH)"
  fi
  return "$rc"
}

pipx_install_tool() {
  local spec="$1" bin_name="$2"
  if command -v "$bin_name" >/dev/null 2>&1; then
    echo "OK: $bin_name ya está instalado"
    return 0
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY-RUN: pipx install $spec"
    return 0
  fi
  require_pipx || return 1
  if pipx install "$spec"; then
    echo "OK: $bin_name instalado ($spec)"
    return 0
  fi
  echo "ERROR: pipx install $spec falló" >&2
  return 1
}

link_local_opt_tool() {
  local name="$1"
  local opt="$HOME/.local/opt/usr"
  local target="$opt/bin/$name"
  local libdir="$opt/lib"
  if ! command -v "$name" >/dev/null 2>&1; then
    if [ ! -x "$target" ]; then
      return 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "DRY-RUN: wrapper $BIN_DIR/$name -> $target (LD_LIBRARY_PATH=$libdir)"
      return 0
    fi
    ensure_dir "$BIN_DIR"
    {
      printf '#!/bin/sh\n'
      printf 'export LD_LIBRARY_PATH="%s${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"\n' "$libdir"
      printf 'exec "%s" "$@"\n' "$target"
    } > "$BIN_DIR/$name"
    chmod 0755 "$BIN_DIR/$name"
    echo "OK: wrapper $name -> $target"
  fi
}

link_local_opt_tools() {
  local name
  for name in xfreerdp3 xfreerdp xdotool Xvfb xvfb-run xclip scrot; do
    link_local_opt_tool "$name"
  done
}

install_pack_win_system() {
  link_local_opt_tools
  local missing=()
  local tool
  if ! command -v xfreerdp3 >/dev/null 2>&1 && ! command -v xfreerdp >/dev/null 2>&1; then
    missing+=("xfreerdp")
  fi
  for tool in Xvfb xdotool tesseract magick ffmpeg xclip smbclient rpcclient ldapsearch; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      missing+=("$tool")
    fi
  done
  if [ "${#missing[@]}" -eq 0 ]; then
    echo "OK: dependencias de sistema para Windows/RDP presentes"
    return 0
  fi
  echo "AVISO: faltan binarios de sistema/CLI para Windows/RDP: ${missing[*]}" >&2
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY-RUN: instalar con el gestor de paquetes (requiere --system): freerdp/xvfb/xdotool/tesseract/imagemagick/ffmpeg/xclip/smbclient/ldap"
    return 0
  fi
  if [ "$SYSTEM_INSTALL" -ne 1 ]; then
    echo "AVISO: repetí con --system para instalarlos, o instalalos con tu gestor. NetExec RDP (nxc rdp) funciona headless sin xfreerdp/Xvfb." >&2
    return 0
  fi
  if command -v pacman >/dev/null 2>&1; then
    sudo pacman -S --needed --noconfirm freerdp xorg-server-xvfb xdotool tesseract imagemagick ffmpeg xclip smbclient openldap mingw-w64 || return 1
  elif command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update || return 1
    sudo apt-get install -y xvfb xdotool tesseract-ocr imagemagick ffmpeg xclip smbclient ldap-utils mingw-w64 || return 1
    sudo apt-get install -y freerdp3-x11 || sudo apt-get install -y freerdp2-x11 || true
  elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y freerdp xorg-x11-server-Xvfb xdotool tesseract ImageMagick ffmpeg xclip samba-client openldap-clients mingw64-gcc || return 1
  elif command -v apk >/dev/null 2>&1; then
    sudo apk add freerdp xvfb xdotool tesseract imagemagick ffmpeg xclip samba-client openldap-clients mingw-w64-gcc || return 1
  else
    echo "AVISO: gestor de paquetes no reconocido; instalá manualmente: ${missing[*]}" >&2
  fi
}

install_pack_win() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY-RUN: pipx install impacket==0.13.1"
    echo "DRY-RUN: pipx install bloodhound==1.9.0"
    echo "DRY-RUN: pipx install ldapdomaindump==0.10.0"
    echo "DRY-RUN: pipx install certipy-ad==5.1.0"
    echo "DRY-RUN: pipx install ${TALOS_WIN_NXC_SPEC:-netexec}"
    echo "DRY-RUN: gem install --user-install evil-winrm (si falta)"
    echo "DRY-RUN: descargar kerbrute v1.0.3 (linux amd64) en $TOOLS_HOME/bin"
    install_pack_win_system
    return 0
  fi
  local rc=0
  pipx_install_tool 'impacket==0.13.1' impacket-secretsdump || rc=1
  pipx_install_tool 'bloodhound==1.9.0' bloodhound-python || rc=1
  pipx_install_tool 'ldapdomaindump==0.10.0' ldapdomaindump || rc=1
  pipx_install_tool 'certipy-ad==5.1.0' certipy || rc=1
  pipx_install_tool "${TALOS_WIN_NXC_SPEC:-netexec}" nxc || rc=1
  if ! command -v evil-winrm >/dev/null 2>&1; then
    if command -v gem >/dev/null 2>&1; then
      if gem install --user-install evil-winrm; then
        echo "OK: evil-winrm instalado"
      else
        echo "AVISO: evil-winrm no pudo instalarse con gem; usá 'nxc winrm' o 'evil-winrm' de tu gestor" >&2
      fi
    else
      echo "AVISO: falta evil-winrm y gem; usá 'nxc winrm' o instalá Ruby" >&2
    fi
  else
    echo "OK: evil-winrm ya está instalado"
  fi
  if ! command -v kerbrute >/dev/null 2>&1; then
    case "$(uname -m)" in
      x86_64|amd64)
        ensure_dir "$TOOLS_HOME/bin"
        if download_file \
          "https://github.com/ropnop/kerbrute/releases/download/v1.0.3/kerbrute_linux_amd64" \
          "$TOOLS_HOME/bin/kerbrute"; then
          chmod 0755 "$TOOLS_HOME/bin/kerbrute"
          ensure_dir "$BIN_DIR"
          ln -sfn "$TOOLS_HOME/bin/kerbrute" "$BIN_DIR/kerbrute"
          echo "OK: kerbrute instalado"
        else
          rc=1
        fi
        ;;
      *)
        echo "AVISO: kerbrute no tiene asset para $(uname -m); instalalo con tu gestor" >&2
        ;;
    esac
  else
    echo "OK: kerbrute ya está instalado"
  fi
  install_pack_win_system || rc=1
  return "$rc"
}

install_zip_binary() {
  local url="$1" inner="$2" dest_name="$3"
  local zip="$TMP_DIR/${url##*/}"
  download_file "$url" "$zip" || return 1
  local dir="$TMP_DIR/extract-$dest_name"
  rm -rf "$dir"
  mkdir -p "$dir"
  unzip -q "$zip" -d "$dir" || { echo "ERROR: unzip de $url falló" >&2; return 1; }
  local found
  found=$(find "$dir" -type f -name "$inner" | head -n 1)
  if [ -z "$found" ]; then
    echo "ERROR: no se encontró $inner en ${url##*/}" >&2
    return 1
  fi
  install -m 0755 "$found" "$TOOLS_HOME/bin/$dest_name" || return 1
  ensure_dir "$BIN_DIR"
  ln -sfn "$TOOLS_HOME/bin/$dest_name" "$BIN_DIR/$dest_name"
}

install_pack_web() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "DRY-RUN: descargar katana 1.9.0 y httpx 1.13.1 (linux amd64) en $TOOLS_HOME/bin"
    return 0
  fi
  case "$(uname -m)" in
    x86_64|amd64) ;;
    *) echo "ERROR: este pack usa assets linux_amd64; arquitectura $(uname -m) no soportada" >&2; return 1 ;;
  esac
  ensure_dir "$TOOLS_HOME/bin"
  install_zip_binary \
    "https://github.com/projectdiscovery/katana/releases/download/v1.9.0/katana_1.9.0_linux_amd64.zip" \
    "katana" "katana" || return 1
  install_zip_binary \
    "https://github.com/projectdiscovery/httpx/releases/download/v1.13.1/httpx_1.13.1_linux_amd64.zip" \
    "httpx" "httpx-pd" || return 1
  echo "OK: katana y httpx-pd instalados"
}

errors=0
process_pack() {
  local pack="$1"
  case "$pack" in
    core) install_pack_core || errors=$((errors + 1)) ;;
    re) install_pack_re || errors=$((errors + 1)) ;;
    browser) install_pack_browser || errors=$((errors + 1)) ;;
    jwt) install_pack_jwt || errors=$((errors + 1)) ;;
    web) install_pack_web || errors=$((errors + 1)) ;;
    pwn) install_pack_pwn || errors=$((errors + 1)) ;;
    crypto) install_pack_crypto || errors=$((errors + 1)) ;;
    nth) install_pack_nth || errors=$((errors + 1)) ;;
    arjun) install_pack_arjun || errors=$((errors + 1)) ;;
    ad) install_pack_ad || errors=$((errors + 1)) ;;
    win) install_pack_win || errors=$((errors + 1)) ;;
    all)
      local item
      for item in re browser jwt pwn crypto nth arjun web; do
        process_pack "$item"
      done
      ;;
  esac
}

for raw_pack in "${REQUESTED_PACKS[@]}"; do
  pack=$(printf '%s' "$raw_pack" | tr -d '[:space:]')
  [ -n "$pack" ] || continue
  process_pack "$pack"
done

if [ "$DRY_RUN" -eq 1 ]; then
  exit 0
fi
echo "Instalación terminada (errores=$errors). Ejecutá: python3 \"$REPO_ROOT/scripts/tools_doctor.py\""
if [ "$errors" -gt 0 ]; then
  exit 1
fi
exit 0
