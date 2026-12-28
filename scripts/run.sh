#!/usr/bin/env bash
# run.sh — bucle de pentest autónomo sobre un target de laboratorio autorizado.
#
# uso:
#   ./scripts/run.sh <IP> [nombre]      crea (o reanuda) la caja y ejecuta el loop
#   ./scripts/run.sh <slug-o-carpeta>   reanuda una campaña existente
#   ./scripts/run.sh --dry-run <IP>     valida y muestra el comando sin llamar a Pi
#   ./scripts/run.sh --tui <IP|slug>    abre Pi interactivo (TUI) con el system prompt
#
# Requiere Pi (pi-coding-agent) instalado y con un proveedor configurado.
# Variables: PI_PROVIDER, PI_MODEL, PI_THINKING, PI_BIN, MAX_ITERS,
#            ITER_TIMEOUT, CAMPAIGNS_DIR, AUTONOMY, WORDLISTS,
#            PI_TOOL_OUTPUT_CHARS, TALOS_MAX_TOOL_CALLS, TALOS_TOOL_WARN_AT,
#            TALOS_BASH_RESULT_CHARS, TALOS_NO_PROGRESS_WARN,
#            TALOS_NO_PROGRESS_BLOCK, TALOS_FAMILY_FAILS,
#            TALOS_CAMPAIGN_BUDGET_TOKENS, TALOS_CAMPAIGN_BUDGET_USD,
#            TALOS_CAMPAIGN_WARN_PCT, TALOS_UNTRUSTED_BOUNDARY,
#            TALOS_TOOL_POLICY, TALOS_RECON_GATE, TALOS_LLM_CHAIN / PI_FALLBACKS,
#            TALOS_BASH_SANDBOX (off|bwrap), TALOS_SANDBOX_NET (share|none),
#            TALOS_PLANNER_WORKER (0|1), TALOS_PLANNER_CHAIN, TALOS_WORKER_CHAIN.
#            --aggressive [1-10] / TALOS_AGGRESSIVE: perfil de agresión (default 5).
#            --mode standard|ctf: perfil ctf rápido para mediums (agresión 6 por defecto, PROOF enforce)
set -uo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
FRAMEWORK="$REPO_ROOT/framework"
# shellcheck source=scripts/banner.sh
. "$REPO_ROOT/scripts/banner.sh"
# harness.env aporta defaults; las variables ya definidas en el entorno mandan.
# Excepción: la variable de API key del proveedor. Si harness.env la define,
# esa manda para que una key de otra cuenta exportada en la shell no la pise.
key_fp() {
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s' "$1" | sha256sum | cut -c1-8
  else
    printf '%s' "$1" | cksum | cut -d' ' -f1
  fi
}

# Default de proveedor/modelo desde ~/.pi/agent/settings.json si existe.
pi_setting_default() {
  local field="$1" prov="${2:-}"
  [ -f "$HOME/.pi/agent/settings.json" ] || return 0
  command -v python3 >/dev/null 2>&1 || return 0
  python3 - "$field" "$prov" <<'PYEOF' 2>/dev/null
import json, os, sys

field, prov = sys.argv[1], sys.argv[2]
try:
    path = os.path.join(os.environ.get("HOME", ""), ".pi", "agent", "settings.json")
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    val = str(data.get(field) or "").strip()
    if field == "defaultModel" and prov and val.startswith(prov + "/"):
        val = val[len(prov) + 1 :]
    if val:
        print(val)
except Exception:
    pass
PYEOF
}

# Variable de entorno que aporta la API key del proveedor: campo apiKey "$VAR"
# de models.json si está declarado; si no, <PROVIDER>_API_KEY en mayúsculas.
provider_key_var() {
  local provider="$1" out=""
  if [ -n "$provider" ] && command -v python3 >/dev/null 2>&1; then
    out=$(python3 - "$provider" <<'PYEOF' 2>/dev/null
import json, os, re, sys

prov = sys.argv[1]
var = ""
try:
    path = os.path.join(os.environ.get("HOME", ""), ".pi", "agent", "models.json")
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    entry = (data.get("providers") or {}).get(prov) or {}
    raw = str(entry.get("apiKey") or "").strip()
    m = re.fullmatch(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))", raw)
    if m:
        var = m.group(1) or m.group(2)
except Exception:
    pass
if not var:
    var = re.sub(r"[^A-Z0-9_]", "_", prov.upper()) + "_API_KEY"
if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", var):
    var = "TALOS_API_KEY"
print(var)
PYEOF
)
  fi
  if [ -z "$out" ]; then
    out=$(printf '%s' "${provider}_API_KEY" | tr '[:lower:]' '[:upper:]' | sed 's/[^A-Z0-9_]/_/g')
  fi
  printf '%s' "$out"
}
CONFIG_VARS=(PI_BIN PI_PROVIDER PI_MODEL PI_THINKING PI_FALLBACKS TALOS_LLM_CHAIN MAX_ITERS ITER_TIMEOUT AUTONOMY CAMPAIGNS_DIR WORDLISTS PI_TOOL_OUTPUT_CHARS TALOS_BASH_TIMEOUT TALOS_TOOL_RESERVE TALOS_MAX_TOOL_CALLS TALOS_TOOL_WARN_AT TALOS_BASH_RESULT_CHARS TALOS_NO_PROGRESS_WARN TALOS_NO_PROGRESS_BLOCK TALOS_FAMILY_FAILS TALOS_CAMPAIGN_BUDGET_TOKENS TALOS_CAMPAIGN_BUDGET_USD TALOS_CAMPAIGN_WARN_PCT TALOS_UNTRUSTED_BOUNDARY TALOS_TOOL_POLICY TALOS_RECON_GATE TALOS_RECON_AUTO TALOS_RECON_AUTO_RPS TALOS_RECON_AUTO_TIMEOUT TALOS_RECON_AUTO_MAX_BASES TALOS_RECON_AUTO_ERROR_COOLDOWN TALOS_ROOT_SVC_GATE TALOS_PROOF_GATE TALOS_BASH_SANDBOX TALOS_SANDBOX_NET TALOS_SCOPE_AUTOPROMOTE TALOS_PLANNER_WORKER TALOS_PLANNER_CHAIN TALOS_WORKER_CHAIN TALOS_PLANNER_MAX_CHARS)
CONFIG_VARS+=(TALOS_AGGRESSIVE TALOS_FAMILY_FAIL_MODE TALOS_FAMILY_EXHAUST_ACTION TALOS_NOPROG_EXHAUST_ACTION TALOS_HYPOTHESIS_MAX_AGE TALOS_LLM_IDLE_TIMEOUT TALOS_TRANSIENT_RETRIES TALOS_PIVOT_MAX)
CONFIG_VARS+=(TALOS_PROFILE TALOS_FS_POLICY TALOS_EXTRA_READ_ROOTS TALOS_LANDLOCK TALOS_DIGEST_MAX_CHARS TALOS_PROOF_RETEST TALOS_TARGET_HEALTH TALOS_TARGET_HEALTH_BACKOFF TALOS_GATE_REOPEN_MAX)
CONFIG_VARS+=(TALOS_STAGNATION_MODEL TALOS_STAGNATION_PROVIDER TALOS_STAGNATION_AFTER TALOS_STAGNATION_COOLDOWN TALOS_STAGNATION_TIMEOUT TALOS_STAGNATION_MAX_CHARS TALOS_STAGNATION_SWAP)
CONFIG_VARS+=(TALOS_MODEL_ALLOY TALOS_MODEL_ALLOY_SEED)
CONFIG_VARS+=(TALOS_BRANCHES TALOS_BRANCH_MAX_ROUNDS TALOS_BRANCH_TIMEOUT TALOS_BRANCH_PARALLEL TALOS_BRANCH_MODEL)
CONFIG_VARS+=(TALOS_MODE)
CONFIG_VARS+=(TALOS_JOBS_SUPERVISOR)
CONFIG_VARS+=(TALOS_DECOY_GUARD TALOS_DECOY_STRICT_BLOCK)
CONFIG_VARS+=(TALOS_PY_EXEC)
CONFIG_VARS+=(OPENSSL_CONF)
declare -A _env_was_set=() _env_old=()
for v in "${CONFIG_VARS[@]}"; do
  if [ -v "$v" ]; then _env_was_set["$v"]=1; _env_old["$v"]="${!v}"; fi
done
_prov_pre="${PI_PROVIDER:-}"
if [ -z "$_prov_pre" ] && [ -f "$REPO_ROOT/harness.env" ]; then
  _prov_pre=$(
    set -a
    # shellcheck disable=SC1091
    . "$REPO_ROOT/harness.env" >/dev/null 2>&1
    set +a
    printf '%s' "${PI_PROVIDER:-}"
  )
fi
if [ -z "$_prov_pre" ]; then _prov_pre="$(pi_setting_default defaultProvider)"; fi
if [ -z "$_prov_pre" ]; then _prov_pre="deepseek"; fi
_key_var="$(provider_key_var "$_prov_pre")"
if [[ ! "$_key_var" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then _key_var="TALOS_API_KEY"; fi
_env_api_key="${!_key_var:-}"
_env_had_key=0
[ -n "$_env_api_key" ] && _env_had_key=1
_harness_has_key=0
if [ -f "$REPO_ROOT/harness.env" ]; then
  if grep -Eq "^[[:space:]]*(export[[:space:]]+)?${_key_var}=" "$REPO_ROOT/harness.env"; then
    _harness_has_key=1
  fi
  set -a
  # shellcheck disable=SC1091
  . "$REPO_ROOT/harness.env"
  set +a
fi
for v in "${CONFIG_VARS[@]}"; do
  if [ "${_env_was_set[$v]:-}" = 1 ]; then printf -v "$v" '%s' "${_env_old[$v]}"; fi
done
# Si harness.env dejó la credencial vacía, no se pierde la del entorno.
_cur_key="${!_key_var:-}"
if [ -z "$_cur_key" ] && [ "$_env_had_key" = 1 ]; then
  printf -v "$_key_var" '%s' "$_env_api_key"
  export "$_key_var"
  _harness_has_key=0
fi
_cur_key="${!_key_var:-}"
KEY_SOURCE="pi-auth"
KEY_FP=""
if [ -n "$_cur_key" ]; then
  if [ "$_harness_has_key" = 1 ]; then KEY_SOURCE="harness.env"; else KEY_SOURCE="entorno"; fi
  KEY_FP="$(key_fp "$_cur_key")"
fi
if [ "$_env_had_key" = 1 ] && [ -n "$_cur_key" ] && [ "$_env_api_key" != "$_cur_key" ]; then
  echo "AVISO: credencial del entorno (sha256:$(key_fp "$_env_api_key")) difiere de harness.env (sha256:${KEY_FP}); se usa la de harness.env." >&2
fi
unset _env_old _env_api_key _env_had_key _harness_has_key _cur_key _prov_pre _key_var v
_scope_autopromote_was_set=0
if [ -n "${TALOS_SCOPE_AUTOPROMOTE:-}" ]; then _scope_autopromote_was_set=1; fi
_recon_auto_was_set=0
if [ -n "${TALOS_RECON_AUTO:-}" ]; then _recon_auto_was_set=1; fi
_aggressive_explicit=0
if [ -n "${TALOS_AGGRESSIVE:-}" ]; then _aggressive_explicit=1; fi
_mode_from_env=0
if [ -n "${TALOS_MODE:-}" ]; then _mode_from_env=1; fi
CAMPAIGNS_DIR="${CAMPAIGNS_DIR:-$REPO_ROOT/campaigns}"
PI_BIN="${PI_BIN:-pi}"
PI_PROVIDER="${PI_PROVIDER:-$(pi_setting_default defaultProvider)}"
PI_PROVIDER="${PI_PROVIDER:-deepseek}"
PI_MODEL="${PI_MODEL:-$(pi_setting_default defaultModel "$PI_PROVIDER")}"
PI_MODEL="${PI_MODEL:-deepseek-flash}"
PI_THINKING="${PI_THINKING:-medium}"
PI_FALLBACKS="${PI_FALLBACKS:-}"
TALOS_LLM_CHAIN="${TALOS_LLM_CHAIN:-}"
MAX_ITERS="${MAX_ITERS:-60}"
ITER_TIMEOUT="${ITER_TIMEOUT:-900}"
AUTONOMY="${AUTONOMY:-low}"
WORDLISTS="${WORDLISTS:-$HOME/wordlists/seclists}"
TALOS_BASH_TIMEOUT="${TALOS_BASH_TIMEOUT:-180}"
TALOS_TOOL_RESERVE="${TALOS_TOOL_RESERVE:-60}"
TALOS_MAX_TOOL_CALLS="${TALOS_MAX_TOOL_CALLS:-16}"
TALOS_TOOL_WARN_AT="${TALOS_TOOL_WARN_AT:-12}"
TALOS_BASH_RESULT_CHARS="${TALOS_BASH_RESULT_CHARS:-16000}"
TALOS_NO_PROGRESS_WARN="${TALOS_NO_PROGRESS_WARN:-4}"
TALOS_NO_PROGRESS_BLOCK="${TALOS_NO_PROGRESS_BLOCK:-8}"
TALOS_FAMILY_FAILS="${TALOS_FAMILY_FAILS:-5}"
TALOS_CAMPAIGN_BUDGET_TOKENS="${TALOS_CAMPAIGN_BUDGET_TOKENS:-0}"
TALOS_CAMPAIGN_BUDGET_USD="${TALOS_CAMPAIGN_BUDGET_USD:-0}"
TALOS_CAMPAIGN_WARN_PCT="${TALOS_CAMPAIGN_WARN_PCT:-80}"
TALOS_TOOL_POLICY="${TALOS_TOOL_POLICY:-enforce}"
TALOS_RECON_GATE="${TALOS_RECON_GATE:-enforce}"
TALOS_RECON_AUTO="${TALOS_RECON_AUTO:-off}"
TALOS_RECON_AUTO_RPS="${TALOS_RECON_AUTO_RPS:-1}"
TALOS_RECON_AUTO_TIMEOUT="${TALOS_RECON_AUTO_TIMEOUT:-180}"
TALOS_RECON_AUTO_MAX_BASES="${TALOS_RECON_AUTO_MAX_BASES:-5}"
TALOS_RECON_AUTO_ERROR_COOLDOWN="${TALOS_RECON_AUTO_ERROR_COOLDOWN:-1800}"
TALOS_ROOT_SVC_GATE="${TALOS_ROOT_SVC_GATE:-auto}"
TALOS_PROOF_GATE="${TALOS_PROOF_GATE:-warn}"
TALOS_PROOF_RETEST="${TALOS_PROOF_RETEST:-0}"
TALOS_TARGET_HEALTH="${TALOS_TARGET_HEALTH:-off}"
TALOS_TARGET_HEALTH_BACKOFF="${TALOS_TARGET_HEALTH_BACKOFF:-15}"
TALOS_GATE_REOPEN_MAX="${TALOS_GATE_REOPEN_MAX:-3}"
TALOS_STAGNATION_MODEL="${TALOS_STAGNATION_MODEL:-}"
TALOS_STAGNATION_PROVIDER="${TALOS_STAGNATION_PROVIDER:-}"
TALOS_STAGNATION_AFTER="${TALOS_STAGNATION_AFTER:-2}"
TALOS_STAGNATION_COOLDOWN="${TALOS_STAGNATION_COOLDOWN:-2}"
TALOS_STAGNATION_TIMEOUT="${TALOS_STAGNATION_TIMEOUT:-300}"
TALOS_STAGNATION_MAX_CHARS="${TALOS_STAGNATION_MAX_CHARS:-4000}"
TALOS_STAGNATION_SWAP="${TALOS_STAGNATION_SWAP:-0}"
TALOS_MODEL_ALLOY="${TALOS_MODEL_ALLOY:-}"
TALOS_MODEL_ALLOY_SEED="${TALOS_MODEL_ALLOY_SEED:-}"
TALOS_BRANCHES="${TALOS_BRANCHES:-1}"
TALOS_BRANCH_MAX_ROUNDS="${TALOS_BRANCH_MAX_ROUNDS:-1}"
TALOS_BRANCH_TIMEOUT="${TALOS_BRANCH_TIMEOUT:-600}"
TALOS_BRANCH_PARALLEL="${TALOS_BRANCH_PARALLEL:-2}"
TALOS_BRANCH_MODEL="${TALOS_BRANCH_MODEL:-}"
TALOS_SCOPE_AUTOPROMOTE="${TALOS_SCOPE_AUTOPROMOTE:-off}"
TALOS_BASH_SANDBOX="${TALOS_BASH_SANDBOX:-off}"
TALOS_SANDBOX_NET="${TALOS_SANDBOX_NET:-share}"
TALOS_LANDLOCK="${TALOS_LANDLOCK:-off}"
TALOS_PLANNER_WORKER="${TALOS_PLANNER_WORKER:-0}"
TALOS_PLANNER_CHAIN="${TALOS_PLANNER_CHAIN:-}"
TALOS_WORKER_CHAIN="${TALOS_WORKER_CHAIN:-}"
TALOS_PLANNER_MAX_CHARS="${TALOS_PLANNER_MAX_CHARS:-4000}"
TALOS_AGGRESSIVE="${TALOS_AGGRESSIVE:-5}"
TALOS_FAMILY_FAIL_MODE="${TALOS_FAMILY_FAIL_MODE:-legacy}"
TALOS_FAMILY_EXHAUST_ACTION="${TALOS_FAMILY_EXHAUST_ACTION:-block}"
TALOS_NOPROG_EXHAUST_ACTION="${TALOS_NOPROG_EXHAUST_ACTION:-block}"
TALOS_HYPOTHESIS_MAX_AGE="${TALOS_HYPOTHESIS_MAX_AGE:-0}"
TALOS_LLM_IDLE_TIMEOUT="${TALOS_LLM_IDLE_TIMEOUT:-0}"
TALOS_TRANSIENT_RETRIES="${TALOS_TRANSIENT_RETRIES:-0}"
TALOS_PIVOT_MAX="${TALOS_PIVOT_MAX:-3}"
TALOS_PROFILE="${TALOS_PROFILE:-standard}"
TALOS_MODE="${TALOS_MODE:-}"
TALOS_JOBS_SUPERVISOR="${TALOS_JOBS_SUPERVISOR:-on}"
TALOS_DECOY_GUARD="${TALOS_DECOY_GUARD:-warn}"
TALOS_DECOY_STRICT_BLOCK="${TALOS_DECOY_STRICT_BLOCK:-0}"
TALOS_PY_EXEC="${TALOS_PY_EXEC:-0}"
TALOS_FS_POLICY="${TALOS_FS_POLICY:-enforce}"
TALOS_EXTRA_READ_ROOTS="${TALOS_EXTRA_READ_ROOTS:-}"
TALOS_DIGEST_MAX_CHARS="${TALOS_DIGEST_MAX_CHARS:-24000}"
export TALOS_BASH_TIMEOUT TALOS_TOOL_RESERVE TALOS_MAX_TOOL_CALLS TALOS_TOOL_WARN_AT TALOS_BASH_RESULT_CHARS
export TALOS_NO_PROGRESS_WARN TALOS_NO_PROGRESS_BLOCK TALOS_FAMILY_FAILS
export TALOS_CAMPAIGN_BUDGET_TOKENS TALOS_CAMPAIGN_BUDGET_USD TALOS_CAMPAIGN_WARN_PCT
export TALOS_TOOL_POLICY
export TALOS_RECON_GATE
export TALOS_RECON_AUTO TALOS_RECON_AUTO_RPS TALOS_RECON_AUTO_TIMEOUT TALOS_RECON_AUTO_MAX_BASES TALOS_RECON_AUTO_ERROR_COOLDOWN
export TALOS_ROOT_SVC_GATE
export TALOS_PROOF_GATE TALOS_PROOF_RETEST TALOS_TARGET_HEALTH TALOS_TARGET_HEALTH_BACKOFF TALOS_GATE_REOPEN_MAX
export TALOS_STAGNATION_MODEL TALOS_STAGNATION_PROVIDER TALOS_STAGNATION_AFTER TALOS_STAGNATION_COOLDOWN TALOS_STAGNATION_TIMEOUT TALOS_STAGNATION_MAX_CHARS TALOS_STAGNATION_SWAP
export TALOS_MODEL_ALLOY TALOS_MODEL_ALLOY_SEED
export TALOS_BRANCHES TALOS_BRANCH_MAX_ROUNDS TALOS_BRANCH_TIMEOUT TALOS_BRANCH_PARALLEL TALOS_BRANCH_MODEL
export TALOS_SCOPE_AUTOPROMOTE
export TALOS_BASH_SANDBOX TALOS_SANDBOX_NET
export TALOS_LANDLOCK
export TALOS_PLANNER_WORKER TALOS_PLANNER_CHAIN TALOS_WORKER_CHAIN TALOS_PLANNER_MAX_CHARS
export PI_FALLBACKS TALOS_LLM_CHAIN
export TALOS_AGGRESSIVE TALOS_FAMILY_FAIL_MODE TALOS_FAMILY_EXHAUST_ACTION TALOS_NOPROG_EXHAUST_ACTION TALOS_HYPOTHESIS_MAX_AGE TALOS_LLM_IDLE_TIMEOUT TALOS_TRANSIENT_RETRIES TALOS_PIVOT_MAX
export TALOS_PROFILE
export TALOS_FS_POLICY TALOS_EXTRA_READ_ROOTS
export TALOS_DIGEST_MAX_CHARS
export TALOS_ITER_TIMEOUT="$ITER_TIMEOUT"
export TALOS_ROOT="$REPO_ROOT"

# Python/OpenSSL 3.x sin MD4 rompe Impacket, Certipy, ldapdomaindump y
# bloodhound-python. El proveedor legacy queda acotado a los hijos de TALOS;
# si el operador ya definió OPENSSL_CONF, se respeta.
if [ -z "${OPENSSL_CONF:-}" ] && [ -f "$REPO_ROOT/config/openssl-legacy.cnf" ]; then
  export OPENSSL_CONF="$REPO_ROOT/config/openssl-legacy.cnf"
fi

case "$TALOS_PLANNER_WORKER" in
  1|true|TRUE|yes|YES|on|ON) PLANNER_WORKER_ENABLED=1 ;;
  *) PLANNER_WORKER_ENABLED=0 ;;
esac
case "$TALOS_PLANNER_MAX_CHARS" in
  ''|*[!0-9]*) echo "ERROR: TALOS_PLANNER_MAX_CHARS debe ser un entero positivo." >&2; exit 2 ;;
esac
[ "$TALOS_PLANNER_MAX_CHARS" -gt 0 ] || {
  echo "ERROR: TALOS_PLANNER_MAX_CHARS debe ser > 0." >&2
  exit 2
}

# Cadenas ordenadas de perfiles proveedor/modelo. La cadena worker usa
# TALOS_WORKER_CHAIN si existe; si no, TALOS_LLM_CHAIN/PI_FALLBACKS. La cadena
# planner usa TALOS_PLANNER_CHAIN si existe; si no, la principal. El primer
# perfil worker pasa a ser el PI_PROVIDER/PI_MODEL efectivo.
LLM_CHAIN=()
while IFS=$'\t' read -r _llm_provider _llm_model; do
  [ -n "${_llm_provider:-}" ] && [ -n "${_llm_model:-}" ] && \
    LLM_CHAIN+=("${_llm_provider}"$'\t'"${_llm_model}")
done < <(TALOS_LLM_CHAIN="${TALOS_WORKER_CHAIN:-$TALOS_LLM_CHAIN}" \
  PI_FALLBACKS="$PI_FALLBACKS" python3 "$REPO_ROOT/scripts/llm_chain.py" \
  --default-provider "$PI_PROVIDER" --default-model "$PI_MODEL" 2>/dev/null || true)
if [ "${#LLM_CHAIN[@]}" -eq 0 ]; then
  LLM_CHAIN=("${PI_PROVIDER}"$'\t'"${PI_MODEL}")
fi
PI_PROVIDER="${LLM_CHAIN[0]%%$'\t'*}"
PI_MODEL="${LLM_CHAIN[0]#*$'\t'}"
LLM_CHAIN_DISPLAY=""
for _llm_pair in "${LLM_CHAIN[@]}"; do
  LLM_CHAIN_DISPLAY+="${_llm_pair//$'\t'//},"
done
LLM_CHAIN_DISPLAY="${LLM_CHAIN_DISPLAY%,}"

PLANNER_CHAIN=()
PLANNER_CHAIN_DISPLAY=""
if [ "$PLANNER_WORKER_ENABLED" -eq 1 ]; then
  while IFS=$'\t' read -r _llm_provider _llm_model; do
    [ -n "${_llm_provider:-}" ] && [ -n "${_llm_model:-}" ] && \
      PLANNER_CHAIN+=("${_llm_provider}"$'\t'"${_llm_model}")
  done < <(TALOS_LLM_CHAIN="${TALOS_PLANNER_CHAIN:-$TALOS_LLM_CHAIN}" \
    PI_FALLBACKS="$PI_FALLBACKS" python3 "$REPO_ROOT/scripts/llm_chain.py" \
    --default-provider "$PI_PROVIDER" --default-model "$PI_MODEL" 2>/dev/null || true)
  if [ "${#PLANNER_CHAIN[@]}" -eq 0 ]; then
    PLANNER_CHAIN=("${LLM_CHAIN[@]}")
  fi
  for _llm_pair in "${PLANNER_CHAIN[@]}"; do
    PLANNER_CHAIN_DISPLAY+="${_llm_pair//$'\t'//},"
  done
  PLANNER_CHAIN_DISPLAY="${PLANNER_CHAIN_DISPLAY%,}"
fi
unset _llm_provider _llm_model _llm_pair

case "$TALOS_BASH_SANDBOX" in
  off) ;;
  bwrap)
    if ! command -v bwrap >/dev/null 2>&1; then
      echo "ERROR: TALOS_BASH_SANDBOX=bwrap pero falta bubblewrap (bwrap) en PATH." >&2
      exit 1
    fi
    if [ ! -x "$REPO_ROOT/tools/sandbox-exec" ]; then
      echo "ERROR: falta el wrapper ejecutable $REPO_ROOT/tools/sandbox-exec." >&2
      exit 1
    fi
    ;;
  *)
    echo "ERROR: TALOS_BASH_SANDBOX inválido '$TALOS_BASH_SANDBOX'; usá off|bwrap." >&2
    exit 2
    ;;
esac
case "$TALOS_SANDBOX_NET" in
  share|none) ;;
  *)
    echo "ERROR: TALOS_SANDBOX_NET inválido '$TALOS_SANDBOX_NET'; usá share|none." >&2
    exit 2
    ;;
esac

USE_COLOR=0
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then USE_COLOR=1; fi
C_RESET=$'\033[0m'
C_CYAN=$'\033[36m'
C_GREEN=$'\033[1;32m'
C_RED=$'\033[1;31m'
C_YELLOW=$'\033[1;33m'
C_DIM=$'\033[2;36m'

usage() {
  cat <<'EOF'
uso:
  run.sh <IP> [nombre]        crea o reanuda una caja y ejecuta el loop (stream en vivo)
  run.sh <slug-o-carpeta>     reanuda una campaña existente
  run.sh --dry-run <IP>       valida y muestra la configuración sin llamar a Pi
  run.sh --tui <IP|slug>      abre Pi interactivo (TUI) con el system prompt (manual, sin loop)
  run.sh --yolo <IP|slug>     modo autónomo: auto-aprueba gates con registro GATE_APROBADO
  run.sh --hint <texto> <caja> registra una pista humana y reanuda (ver talos hint)
  run.sh --aggressive N <IP|slug>   perfil de agresión 1-10 (default 5 = estándar; 10 = muy agresivo HTB)
  run.sh --branches N <IP|slug>     fan-out paralelo acotado de hipótesis (1=off default; opt-in 2-4)
  run.sh --mode ctf --yolo <IP> [nombre]  perfil rápido para mediums/CTF (agresión 6 por defecto, PROOF enforce; no usa --v1)
  run.sh --mode standard <IP|slug>        perfil estándar (default; también se puede recuperar con --mode standard al reanudar)
  run.sh --v1 --yolo --aggressive 5 <IP> [nombre]  perfil formal V1 (gates enforce + presupuesto obligatorio)

Requiere Pi (pi-coding-agent) instalado y con proveedor configurado.
Variables: PI_PROVIDER, PI_MODEL, PI_THINKING, PI_BIN, MAX_ITERS, ITER_TIMEOUT,
           CAMPAIGNS_DIR, AUTONOMY, WORDLISTS, PI_TOOL_OUTPUT_CHARS,
           TALOS_MAX_TOOL_CALLS, TALOS_TOOL_WARN_AT, TALOS_BASH_RESULT_CHARS,
           TALOS_NO_PROGRESS_WARN, TALOS_NO_PROGRESS_BLOCK, TALOS_FAMILY_FAILS,
           TALOS_CAMPAIGN_BUDGET_TOKENS, TALOS_CAMPAIGN_BUDGET_USD,
           TALOS_CAMPAIGN_WARN_PCT, TALOS_UNTRUSTED_BOUNDARY, TALOS_TOOL_POLICY,
           TALOS_RECON_GATE (enforce|warn|off), TALOS_LLM_CHAIN / PI_FALLBACKS,
           TALOS_RECON_AUTO (off|safe), TALOS_RECON_AUTO_RPS,
           TALOS_RECON_AUTO_TIMEOUT, TALOS_RECON_AUTO_MAX_BASES,
           TALOS_RECON_AUTO_ERROR_COOLDOWN,
           TALOS_ROOT_SVC_GATE (auto|warn|enforce|off),
           TALOS_PROOF_GATE (warn|enforce|strict|off), TALOS_PROOF_RETEST (0|1),
           TALOS_TARGET_HEALTH (off|safe), TALOS_TARGET_HEALTH_BACKOFF,
           TALOS_GATE_REOPEN_MAX,
           TALOS_STAGNATION_MODEL (vacío=off), TALOS_STAGNATION_PROVIDER,
           TALOS_STAGNATION_AFTER, TALOS_STAGNATION_COOLDOWN,
           TALOS_STAGNATION_TIMEOUT, TALOS_STAGNATION_MAX_CHARS,
           TALOS_STAGNATION_SWAP (0|1),
           TALOS_MODEL_ALLOY (prov:model=peso,...; vacío=off),
           TALOS_MODEL_ALLOY_SEED,
           TALOS_BRANCHES (1=off|2-4), TALOS_BRANCH_MAX_ROUNDS, TALOS_BRANCH_TIMEOUT,
           TALOS_BRANCH_PARALLEL, TALOS_BRANCH_MODEL,
           TALOS_SCOPE_AUTOPROMOTE (off|safe),
           TALOS_BASH_SANDBOX (off|bwrap), TALOS_SANDBOX_NET (share|none),
           TALOS_PLANNER_WORKER (0|1), TALOS_PLANNER_CHAIN, TALOS_WORKER_CHAIN,
           TALOS_AGGRESSIVE (1-10; default 5).
           TALOS_MODE (standard|ctf; default standard),
           TALOS_JOBS_SUPERVISOR (on|off; default on: reconcilia jobs de jobs.py y los detiene al salir),
           TALOS_DECOY_GUARD (warn|off; default warn: alertas anti-señuelo en digest),
           TALOS_DECOY_STRICT_BLOCK (0|1; default 0: solo con proof_gate strict bloquea PROOF citado en alerta),
           TALOS_PY_EXEC (0|1; default 0 deshabilitado; REPL Python persistente opt-in, prohibido en V1 oficial),
           TALOS_FS_POLICY=enforce|warn|off, TALOS_EXTRA_READ_ROOTS (rutas extra
           de solo lectura separadas por :), TALOS_LANDLOCK (off|auto|required),
           TALOS_DIGEST_MAX_CHARS (default 24000).

--aggressive 1-10: 5 es el comportamiento actual por defecto; niveles altos suben
cupo de acción, aceleran pivot y recon y acotan stalls en laboratorios controlados
(mantienen scope y política de seguridad local; no cambian PI_THINKING).

--mode standard|ctf: standard es el perfil normal de TALOS (default; para V1 oficial es obligatorio).
--mode ctf está pensado para hacer más rápido las próximas mediums y máquinas de laboratorio con flags:
  - usa agresión 6 por defecto si NO pasás --aggressive ni TALOS_AGGRESSIVE (20 llamadas de acción,
    pivot ante familia agotada, tope de edad de hipótesis 5 iteraciones, idle timeout 300s, RPS 2.0).
    Si pasás --aggressive N o TALOS_AGGRESSIVE, siempre manda tu valor explícito.
  - fuerza TALOS_PROOF_GATE=enforce (las pruebas de efecto son obligatorias para cerrar DONE).
  - usa TALOS_ROOT_SVC_GATE=warn salvo que pases TALOS_ROOT_SVC_GATE explícito (evita trabar F6
    exigiendo inventario de servicios systemd cuando root sale por otro vector).
  - mantiene TALOS_RECON_GATE=enforce (salvo env explícita), scope, DLP, política de rutas y bloqueos
    del guard; no cambia PI_THINKING ni baja la meta del OBJECTIVE.md (pide igual las flags/root).
  - antepone una guía breve de ritmo al prompt y recuerda el modo en logs/mode-profile.json:
    al reanudar la caja sin --mode conserva su modo previo; para volver a estándar usá --mode standard.
  - NO es compatible con --v1 (preflight lo rechaza antes de llamar a Pi).

Para hacer las próximas mediums más rápido con el wrapper corto:
  talos --ip <IP> --name <slug> --YOLO --mode ctf
Para reanudarlas con el mismo modo sin volver a pasarlo:
  talos --name <slug> --YOLO

--v1: activa perfil V1 (equivale a TALOS_PROFILE=v1). Exige --yolo y
TALOS_CAMPAIGN_BUDGET_TOKENS o TALOS_CAMPAIGN_BUDGET_USD > 0; fuerza
TALOS_PROOF_GATE=enforce, TALOS_ROOT_SVC_GATE=enforce, TALOS_RECON_GATE=enforce,
TALOS_RECON_AUTO=safe y TALOS_SCOPE_AUTOPROMOTE=safe, y verifica campaña fresca
(o reanudación de la misma config V1), 0 pistas humanas y git limpio.
Planner/worker queda en su default off.
EOF
}

DRY_RUN=0
TUI_MODE=0
YOLO=0
CLI_AGGRESSIVE=""
CLI_BRANCHES=""
CLI_MODE=""
HINT_TEXT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --tui) TUI_MODE=1; shift ;;
    --yolo|--YOLO) YOLO=1; shift ;;
    --hint)
      [ $# -ge 2 ] || { echo "falta valor para --hint" >&2; exit 2; }
      HINT_TEXT="$2"
      shift 2
      ;;
    --hint=*) HINT_TEXT="${1#*=}"; shift ;;
    --aggressive)
      [ $# -ge 2 ] || { echo "falta valor para --aggressive" >&2; exit 2; }
      CLI_AGGRESSIVE="$2"
      shift 2
      ;;
    --aggressive=*) CLI_AGGRESSIVE="${1#*=}"; shift ;;
    --branches)
      [ $# -ge 2 ] || { echo "falta valor para --branches" >&2; exit 2; }
      CLI_BRANCHES="$2"
      shift 2
      ;;
    --branches=*) CLI_BRANCHES="${1#*=}"; shift ;;
    --mode)
      [ $# -ge 2 ] || { echo "falta valor para --mode" >&2; exit 2; }
      CLI_MODE="$2"
      shift 2
      ;;
    --mode=*) CLI_MODE="${1#*=}"; shift ;;
    --v1) TALOS_PROFILE=v1; shift ;;
    -h|--h|--help) usage; exit 0 ;;
    --) shift; break ;;
    -*) echo "opción desconocida: $1" >&2; usage; exit 2 ;;
    *) break ;;
  esac
done

if [ "$YOLO" -eq 1 ] && [ "$_scope_autopromote_was_set" -eq 0 ]; then
  TALOS_SCOPE_AUTOPROMOTE=safe
fi
if [ "$YOLO" -eq 1 ] && [ "$_recon_auto_was_set" -eq 0 ]; then
  TALOS_RECON_AUTO=safe
fi
if [ "$TALOS_PROFILE" = "v1" ]; then
  TALOS_PROOF_GATE=enforce
  TALOS_ROOT_SVC_GATE=enforce
  TALOS_RECON_GATE=enforce
  TALOS_RECON_AUTO=safe
  TALOS_SCOPE_AUTOPROMOTE=safe
  export TALOS_PROOF_GATE TALOS_ROOT_SVC_GATE TALOS_RECON_GATE
fi
export TALOS_SCOPE_AUTOPROMOTE
export TALOS_RECON_AUTO
export TALOS_YOLO="$YOLO"
unset _scope_autopromote_was_set _recon_auto_was_set

if [ -n "$CLI_BRANCHES" ]; then
  TALOS_BRANCHES="$CLI_BRANCHES"
  export TALOS_BRANCHES
fi
case "$TALOS_BRANCHES" in
  ''|*[!0-9]*) echo "ERROR: TALOS_BRANCHES debe ser entero 1-4." >&2; exit 2 ;;
esac
if [ "$TALOS_BRANCHES" -lt 1 ] || [ "$TALOS_BRANCHES" -gt 4 ]; then
  echo "ERROR: TALOS_BRANCHES fuera de 1-4" >&2
  exit 2
fi
case "$TALOS_BRANCH_MAX_ROUNDS" in
  ''|*[!0-9]*) echo "ERROR: TALOS_BRANCH_MAX_ROUNDS debe ser entero 0-5." >&2; exit 2 ;;
esac
if [ "$TALOS_BRANCH_MAX_ROUNDS" -gt 5 ]; then
  echo "ERROR: TALOS_BRANCH_MAX_ROUNDS fuera de 0-5" >&2
  exit 2
fi
case "$TALOS_BRANCH_TIMEOUT" in
  ''|*[!0-9]*) echo "ERROR: TALOS_BRANCH_TIMEOUT debe ser entero >0." >&2; exit 2 ;;
esac
if [ "$TALOS_BRANCH_TIMEOUT" -le 0 ]; then
  echo "ERROR: TALOS_BRANCH_TIMEOUT debe ser >0" >&2
  exit 2
fi
case "$TALOS_JOBS_SUPERVISOR" in
  on|off) ;;
  *) echo "ERROR: TALOS_JOBS_SUPERVISOR debe ser on u off" >&2; exit 2 ;;
esac
case "$TALOS_DECOY_GUARD" in
  warn|off) ;;
  *) echo "ERROR: TALOS_DECOY_GUARD debe ser warn u off" >&2; exit 2 ;;
esac
case "$TALOS_DECOY_STRICT_BLOCK" in
  0|1) ;;
  *) echo "ERROR: TALOS_DECOY_STRICT_BLOCK debe ser 0 o 1" >&2; exit 2 ;;
esac
case "$TALOS_PY_EXEC" in
  0|1) ;;
  *) echo "ERROR: TALOS_PY_EXEC debe ser 0 u 1" >&2; exit 2 ;;
esac

if [ "$TUI_MODE" -eq 0 ]; then
  talos_banner
fi

if [ $# -lt 1 ]; then usage; exit 1; fi

slugify() { printf '%s' "$1" | tr 'A-Z' 'a-z' | tr ' ' '-' | tr -cd 'a-z0-9._-'; }

if [ -d "$1" ]; then
  campaign=$(realpath "$1")
else
  ARG="$1"; NAME="${2:-}"
  slug=$(slugify "${NAME:-$ARG}")
  campaign="$CAMPAIGNS_DIR/$slug"
  if [ ! -d "$campaign" ]; then
    if ! printf '%s' "$ARG" | grep -Eq '^[0-9a-fA-F:.]+$'; then
      echo "no existe la campaña '$slug' y '$ARG' no parece una IP. Crea una caja con: $0 <IP> [nombre]" >&2
      exit 1
    fi
    CAMPAIGNS_DIR="$CAMPAIGNS_DIR" AUTONOMY="$AUTONOMY" "$REPO_ROOT/scripts/new-target.sh" "$ARG" "$NAME" || exit $?
  fi
fi

if [ -n "$HINT_TEXT" ]; then
  exec python3 "$REPO_ROOT/scripts/hint.py" "$campaign" "$HINT_TEXT"
fi

export TALOS_QUARANTINE_FILE="$campaign/logs/quarantine.json"

# trap EXIT del supervisor de jobs (C-28)
_talos_jobs_exit_cleanup() {
  local rc=$?
  if [ "${_talos_exit_ran:-0}" = "1" ]; then
    return "$rc"
  fi
  _talos_exit_ran=1
  if [ "$DRY_RUN" -eq 0 ] && [ "${TALOS_JOBS_SUPERVISOR:-on}" = "on" ] && [ -d "${campaign:-}" ]; then
    python3 "$REPO_ROOT/scripts/jobs.py" stop --campaign "$campaign" --all --grace-s 1 >>"${LOG:-/dev/null}" 2>&1 || true
  fi
  if [ -n "${campaign:-}" ] && [ -f "$campaign/logs/pyexec-daemon.json" ]; then
    python3 "$REPO_ROOT/scripts/py_exec.py" stop --campaign "$campaign" >>"${LOG:-/dev/null}" 2>&1 || true
  fi
  exit "$rc"
}
if [ "$DRY_RUN" -eq 0 ] && [ "${TALOS_JOBS_SUPERVISOR:-on}" = "on" ]; then
  trap '_talos_jobs_exit_cleanup' EXIT
fi

mode_resolve_args=(resolve --campaign "$campaign")
if [ -n "$CLI_MODE" ]; then
  mode_resolve_args+=(--cli-mode "$CLI_MODE")
fi
if [ "$DRY_RUN" -eq 0 ]; then
  mode_resolve_args+=(--save)
fi
mode_rc=0
if [ -n "$CLI_MODE" ]; then
  mode_tsv=$(env -u TALOS_MODE python3 "$REPO_ROOT/scripts/mode_profile.py" "${mode_resolve_args[@]}" --format tsv) || mode_rc=$?
else
  mode_tsv=$(python3 "$REPO_ROOT/scripts/mode_profile.py" "${mode_resolve_args[@]}" --format tsv) || mode_rc=$?
fi
if [ "$mode_rc" -ne 0 ]; then
  exit 2
fi
IFS=$'\t' read -r mode_val mode_src <<< "$mode_tsv"
case "$mode_val" in
  standard|ctf) ;;
  *) echo "ERROR: TALOS_MODE inválido" >&2; exit 2 ;;
esac
TALOS_MODE="$mode_val"
export TALOS_MODE
export TALOS_JOBS_SUPERVISOR
export TALOS_DECOY_GUARD TALOS_DECOY_STRICT_BLOCK
export TALOS_PY_EXEC
if [ "$TALOS_MODE" = "ctf" ]; then
  while IFS=$'\t' read -r m_key m_val; do
    case "$m_key" in
      TALOS_ROOT_SVC_GATE)
        if [ -z "${_env_was_set[$m_key]:-}" ]; then
          printf -v "$m_key" '%s' "$m_val"
          export "$m_key"
        fi
        ;;
    esac
  done < <(python3 "$REPO_ROOT/scripts/mode_profile.py" overrides --mode "$TALOS_MODE" --format tsv)
  TALOS_PROOF_GATE=enforce
  export TALOS_PROOF_GATE
fi
unset mode_resolve_args mode_rc mode_tsv mode_val m_key m_val

PROFILE_ARGS=(resolve --campaign "$campaign")
PROFILE_ARGS+=(--default-level "$(python3 "$REPO_ROOT/scripts/mode_profile.py" default-aggressive --mode "$TALOS_MODE")")
if [ -n "$CLI_AGGRESSIVE" ]; then
  PROFILE_ARGS+=(--cli-level "$CLI_AGGRESSIVE")
fi
if [ "$DRY_RUN" -eq 0 ]; then
  PROFILE_ARGS+=(--save)
fi
if [ "$_aggressive_explicit" -eq 1 ]; then
  tsv_out=$(python3 "$REPO_ROOT/scripts/aggressive_profile.py" "${PROFILE_ARGS[@]}" --format tsv)
else
  tsv_out=$(env -u TALOS_AGGRESSIVE python3 "$REPO_ROOT/scripts/aggressive_profile.py" "${PROFILE_ARGS[@]}" --format tsv)
fi
prof_rc=$?
if [ "$prof_rc" -ne 0 ]; then
  exit 2
fi
while IFS=$'\t' read -r p_key p_val; do
  case "$p_key" in
    TALOS_MAX_TOOL_CALLS|TALOS_TOOL_WARN_AT|TALOS_BASH_TIMEOUT|TALOS_NO_PROGRESS_WARN|TALOS_NO_PROGRESS_BLOCK|TALOS_FAMILY_FAILS|TALOS_RECON_AUTO_RPS|TALOS_FAMILY_FAIL_MODE|TALOS_FAMILY_EXHAUST_ACTION|TALOS_NOPROG_EXHAUST_ACTION|TALOS_HYPOTHESIS_MAX_AGE|TALOS_LLM_IDLE_TIMEOUT|TALOS_TRANSIENT_RETRIES|TALOS_PIVOT_MAX|TALOS_AGGRESSIVE)
      if [ -z "${_env_was_set[$p_key]:-}" ]; then
        printf -v "$p_key" '%s' "$p_val"
        export "$p_key"
      fi
      ;;
  esac
done <<< "$tsv_out"
unset PROFILE_ARGS tsv_out prof_rc p_key p_val _aggressive_explicit

if [ "$DRY_RUN" -eq 0 ]; then
  if ! command -v "$PI_BIN" >/dev/null 2>&1; then
    echo "ERROR: no se encontró '$PI_BIN'." >&2
    echo "Este harness se ejecuta sobre Pi (pi-coding-agent). Instálalo y ejecuta 'pi auth login' (o define la API key del proveedor)." >&2
    exit 1
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: falta python3" >&2; exit 1
  fi
  if ! "$PI_BIN" auth check --provider "$PI_PROVIDER" >/dev/null 2>&1; then
    echo "AVISO: Pi no reporta credenciales listas para el proveedor '$PI_PROVIDER'. Revisa 'pi auth check --provider $PI_PROVIDER'." >&2
  fi
  # Pi prioriza auth.json sobre la variable de entorno. Si la credencial
  # configurada no es la que Pi resolvería, abortamos antes de consumir otra
  # cuenta por accidente.
  if [ -n "$KEY_FP" ]; then
    resolved_key=$("$PI_BIN" auth print-api-key --provider "$PI_PROVIDER" 2>/dev/null || true)
    if [ -n "$resolved_key" ]; then
      resolved_fp="$(key_fp "$resolved_key")"
      if [ "$resolved_fp" != "$KEY_FP" ]; then
        echo "ERROR: Pi resolverá una credencial distinta a la configurada." >&2
        echo "  configurada:    $KEY_SOURCE (sha256:${KEY_FP})" >&2
        echo "  Pi resolverá:   sha256:${resolved_fp}" >&2
        echo "  ~/.pi/agent/auth.json tiene prioridad sobre la variable de entorno del proveedor; ejecutá 'pi auth logout $PI_PROVIDER' o alineá la credencial." >&2
        exit 1
      fi
    fi
  fi
fi

if [ "$TUI_MODE" -eq 1 ]; then
  echo "MODO TUI: Pi interactivo con el system prompt del harness." >&2
  echo "No pasa por el validador ni por gates automáticos; para eso usa el loop normal." >&2
  epoch_out=$(python3 "$REPO_ROOT/scripts/target_epoch.py" ensure "$campaign" 2>/dev/null || true)
  if [ -n "$epoch_out" ] && [ "$epoch_out" != "OK" ]; then
    echo "TARGET: $epoch_out" >&2
  fi
  python3 "$REPO_ROOT/scripts/validate.py" "$campaign" || true
  cd "$campaign" || exit 1
  exec "$PI_BIN" --no-context-files --no-extensions --no-mcp --no-skills \
    --extension "$FRAMEWORK/extensions/bash-guard.ts" \
    --tools "bash,read,write,edit" \
    --provider "$PI_PROVIDER" --model "$PI_MODEL" --thinking "$PI_THINKING" \
    --system-prompt "$(cat "$FRAMEWORK/AGENT.md")"
fi

for tool in nmap curl ffuf; do
  command -v "$tool" >/dev/null 2>&1 || echo "AVISO: falta herramienta '$tool' (el agente lo anotará en BLOCKERS)." >&2
done
[ -d "$WORDLISTS" ] || echo "AVISO: WORDLISTS=$WORDLISTS no existe; define WORDLISTS con tu ruta a SecLists." >&2

LOG="$campaign/logs/loop-$(date +%Y%m%d-%H%M%S).log"
mkdir -p "$campaign/logs"
log() {
  local msg="$*"
  printf '%s\n' "$msg" >>"$LOG"
  if [ "$USE_COLOR" -eq 1 ]; then
    case "$msg" in
      *"STOP:"*|*"BLOQUEADO:"*|*"ERROR"*|*"FALLO"*|*"RECHAZO"*) printf '%s%s%s\n' "$C_RED" "$msg" "$C_RESET" ;;
      *"GATE PENDIENTE"*|*"YOLO"*|*"SIGUIENTE/PREGUNTA"*) printf '%s%s%s\n' "$C_YELLOW" "$msg" "$C_RESET" ;;
      *"=== run"*|*"=== fin"*) printf '%s%s%s\n' "$C_DIM" "$msg" "$C_RESET" ;;
      *"OK "*|*"análisis actualizado"*) printf '%s%s%s\n' "$C_GREEN" "$msg" "$C_RESET" ;;
      *) printf '%s%s%s\n' "$C_CYAN" "$msg" "$C_RESET" ;;
    esac
  else
    printf '%s\n' "$msg"
  fi
}

build_pi_args() {
  local provider="$1" model="$2"
  local tools="${3:-bash,read,write,edit}"
  local system_prompt="${4:-$FRAMEWORK/AGENT.md}"
  PI_ARGS=(
    "$PI_BIN" --mode json --no-session
    --no-context-files --no-extensions --no-mcp --no-skills
    --extension "$FRAMEWORK/extensions/bash-guard.ts"
    --tools "$tools"
    --provider "$provider" --model "$model" --thinking "$PI_THINKING"
    --system-prompt "$(cat "$system_prompt")"
  )
}

log "=== run $(date -Is) campaña=$campaign modelo=$PI_PROVIDER/$PI_MODEL thinking=$PI_THINKING max_iters=$MAX_ITERS timeout=${ITER_TIMEOUT}s yolo=$YOLO scope_auto=$TALOS_SCOPE_AUTOPROMOTE recon_auto=$TALOS_RECON_AUTO root_svc_gate=$TALOS_ROOT_SVC_GATE proof_gate=$TALOS_PROOF_GATE tool_policy=$TALOS_TOOL_POLICY recon_gate=$TALOS_RECON_GATE sandbox=$TALOS_BASH_SANDBOX/$TALOS_SANDBOX_NET planner_worker=$PLANNER_WORKER_ENABLED llm_chain=$LLM_CHAIN_DISPLAY planner_chain=${PLANNER_CHAIN_DISPLAY:-—} api_key=$KEY_SOURCE:${KEY_FP:-none} aggressive=$TALOS_AGGRESSIVE ==="
log "MODO: TALOS_MODE=$TALOS_MODE (fuente=$mode_src) proof_gate=$TALOS_PROOF_GATE root_svc_gate=$TALOS_ROOT_SVC_GATE"

if [ "$TALOS_PROFILE" = "v1" ]; then
  V1_ARGS=("$campaign")
  if [ "$DRY_RUN" -eq 0 ]; then
    V1_ARGS+=(--write)
  fi
  if ! python3 "$REPO_ROOT/scripts/v1_preflight.py" "${V1_ARGS[@]}"; then
    echo "ERROR: preflight V1 falló (ver líneas ERROR anteriores)" >&2
    exit 2
  fi
  unset V1_ARGS
fi

if [ "$DRY_RUN" -eq 0 ]; then
  budget_cfg=$(python3 "$REPO_ROOT/scripts/campaign_budget.py" configure "$campaign" \
    --max-tokens "$TALOS_CAMPAIGN_BUDGET_TOKENS" \
    --max-usd "$TALOS_CAMPAIGN_BUDGET_USD" \
    --warn-pct "$TALOS_CAMPAIGN_WARN_PCT" 2>&1) || {
    echo "ERROR: presupuesto de campaña inválido: $budget_cfg" >&2
    exit 1
  }
  log "PRESUPUESTO: $budget_cfg"
  python3 "$REPO_ROOT/scripts/tool_caps.py" list --campaign "$campaign" --refresh --json >/dev/null 2>&1 || true
  epoch_out=$(python3 "$REPO_ROOT/scripts/target_epoch.py" ensure "$campaign" 2>>"$LOG" || true)
  if [ -n "$epoch_out" ] && [ "$epoch_out" != "OK" ]; then
    log "TARGET: $epoch_out"
  fi
fi

if [ "$DRY_RUN" -eq 0 ]; then
  HARNESS_MANIFEST="$campaign/logs/harness-code-manifest-$$.json"
  if ! python3 "$REPO_ROOT/scripts/harness_integrity.py" init --repo "$REPO_ROOT" --out "$HARNESS_MANIFEST" >>"$LOG" 2>&1; then
    echo "ERROR: no se pudo generar el manifiesto de integridad del harness (ver $LOG)" >&2
    exit 1
  fi
fi

target_health_artifact_state() {
  local campaign_dir="$1"
  local health_file="$campaign_dir/logs/TARGET_HEALTH.json"
  [ -f "$health_file" ] || return 0
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("state", ""))' "$health_file" 2>/dev/null || true
}

target_health_blocked_for_target() {
  local blockers="${1:-}" health="${2:-}"
  case "$blockers" in
    TARGET_UNHEALTHY*) return 0 ;;
  esac
  [ -z "$blockers" ] && [ "$health" = "DEGRADED" ]
}

if [ "$DRY_RUN" -eq 0 ] && [ "${TALOS_TARGET_HEALTH:-off}" = "safe" ]; then
  resume_status=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
  resume_blockers=$(grep -m1 '^BLOCKERS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
  resume_health=$(target_health_artifact_state "$campaign")
  if [ "${resume_status:-}" = "BLOCKED" ] && target_health_blocked_for_target "${resume_blockers:-}" "${resume_health:-}"; then
    th_resume_rc=0
    python3 "$REPO_ROOT/scripts/target_health.py" check "$campaign" --timeout 3 >/dev/null 2>>"$LOG" || th_resume_rc=$?
    if [ "$th_resume_rc" -ne 3 ]; then
      python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" STATUS "RUNNING"
      python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" BLOCKERS ""
      log "TARGET: recuperado tras BLOCKED por TARGET_UNHEALTHY; reanudando RUNNING"
    fi
  fi
fi

if [ "$DRY_RUN" -eq 0 ] && [ "$YOLO" -eq 1 ]; then
  q_autonomy=$(grep -m1 '^AUTONOMY:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  if [ "${q_autonomy:-}" != "high" ]; then
    python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" AUTONOMY "high"
    log "YOLO: AUTONOMY -> high (gates se auto-aprueban con hecho GATE_APROBADO)"
  fi
fi

if [ "$DRY_RUN" -eq 0 ]; then
  RUNMETA="$campaign/RUNMETA.md"
  [ -f "$RUNMETA" ] || printf '# RUNMETA\n\n' > "$RUNMETA"
  pi_version=$("$PI_BIN" --version 2>/dev/null | head -1 || true)
  target_ip=$(grep -m1 '^TARGET:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  target_epoch=$(grep -m1 '^TARGET_EPOCH:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  harness_commit=$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)
  harness_dirty=0
  if command -v git >/dev/null 2>&1 && [ -n "$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null || true)" ]; then
    harness_dirty=1
  fi
  printf '%s | target=%s epoch=%s provider=%s model=%s thinking=%s pi=%s yolo=%s scope_auto=%s commit=%s dirty=%s max_action=%s result_chars=%s no_progress=%s/%s family_fails=%s\n' \
    "$(date -Is)" "${target_ip:-unknown}" "${target_epoch:-unknown}" "$PI_PROVIDER" "$PI_MODEL" "$PI_THINKING" "${pi_version:-unknown}" "$YOLO" \
    "$TALOS_SCOPE_AUTOPROMOTE" "$harness_commit" "$harness_dirty" "$TALOS_MAX_TOOL_CALLS" "$TALOS_BASH_RESULT_CHARS" \
    "$TALOS_NO_PROGRESS_WARN" "$TALOS_NO_PROGRESS_BLOCK" "$TALOS_FAMILY_FAILS" >> "$RUNMETA"
  printf '%s | api_key=%s:%s\n' "$(date -Is)" "$KEY_SOURCE" "${KEY_FP:-none}" >> "$RUNMETA"
  printf '%s | campaign_budget tokens=%s usd=%s warn_pct=%s\n' "$(date -Is)" \
    "$TALOS_CAMPAIGN_BUDGET_TOKENS" "$TALOS_CAMPAIGN_BUDGET_USD" "$TALOS_CAMPAIGN_WARN_PCT" >> "$RUNMETA"
  printf '%s | tool_policy=%s\n' "$(date -Is)" "$TALOS_TOOL_POLICY" >> "$RUNMETA"
  printf '%s | recon_gate=%s\n' "$(date -Is)" "$TALOS_RECON_GATE" >> "$RUNMETA"
  printf '%s | recon_auto=%s rps=%s timeout=%s max_bases=%s error_cooldown=%s\n' "$(date -Is)" \
    "$TALOS_RECON_AUTO" "$TALOS_RECON_AUTO_RPS" "$TALOS_RECON_AUTO_TIMEOUT" "$TALOS_RECON_AUTO_MAX_BASES" "$TALOS_RECON_AUTO_ERROR_COOLDOWN" >> "$RUNMETA"
  printf '%s | root_svc_gate=%s\n' "$(date -Is)" "$TALOS_ROOT_SVC_GATE" >> "$RUNMETA"
  printf '%s | proof_gate=%s\n' "$(date -Is)" "$TALOS_PROOF_GATE" >> "$RUNMETA"
  printf '%s | llm_chain=%s\n' "$(date -Is)" "$LLM_CHAIN_DISPLAY" >> "$RUNMETA"
  printf '%s | sandbox=%s/%s\n' "$(date -Is)" "$TALOS_BASH_SANDBOX" "$TALOS_SANDBOX_NET" >> "$RUNMETA"
  printf '%s | planner_worker=%s worker_chain=%s planner_chain=%s planner_max_chars=%s\n' \
    "$(date -Is)" "$PLANNER_WORKER_ENABLED" "$LLM_CHAIN_DISPLAY" "${PLANNER_CHAIN_DISPLAY:-—}" "$TALOS_PLANNER_MAX_CHARS" >> "$RUNMETA"
  printf '%s | aggressive=%s family_fail_mode=%s family_exhaust_action=%s noprog_exhaust_action=%s hypothesis_max_age=%s llm_idle_timeout=%s transient_retries=%s\n' \
    "$(date -Is)" "$TALOS_AGGRESSIVE" "$TALOS_FAMILY_FAIL_MODE" "$TALOS_FAMILY_EXHAUST_ACTION" "$TALOS_NOPROG_EXHAUST_ACTION" \
    "$TALOS_HYPOTHESIS_MAX_AGE" "$TALOS_LLM_IDLE_TIMEOUT" "$TALOS_TRANSIENT_RETRIES" >> "$RUNMETA"
  printf '%s | profile=%s\n' "$(date -Is)" "$TALOS_PROFILE" >> "$RUNMETA"
  printf '%s | mode=%s source=%s\n' "$(date -Is)" "$TALOS_MODE" "$mode_src" >> "$RUNMETA"
fi

if [ "$DRY_RUN" -eq 1 ]; then
  python3 "$REPO_ROOT/scripts/validate.py" "$campaign" || true
  echo "--- comando Pi (dry-run) ---"
  echo "bin=$PI_BIN provider=$PI_PROVIDER model=$PI_MODEL thinking=$PI_THINKING"
  echo "api_key=$KEY_SOURCE sha256=${KEY_FP:-none}"
  echo "campaign_budget tokens=$TALOS_CAMPAIGN_BUDGET_TOKENS usd=$TALOS_CAMPAIGN_BUDGET_USD warn_pct=$TALOS_CAMPAIGN_WARN_PCT"
  echo "tool_policy=$TALOS_TOOL_POLICY"
  echo "recon_gate=$TALOS_RECON_GATE"
  echo "recon_auto=$TALOS_RECON_AUTO rps=$TALOS_RECON_AUTO_RPS timeout=$TALOS_RECON_AUTO_TIMEOUT max_bases=$TALOS_RECON_AUTO_MAX_BASES error_cooldown=$TALOS_RECON_AUTO_ERROR_COOLDOWN"
  echo "root_svc_gate=$TALOS_ROOT_SVC_GATE"
  echo "proof_gate=$TALOS_PROOF_GATE"
  echo "scope_autopromote=$TALOS_SCOPE_AUTOPROMOTE (yolo=$YOLO)"
  echo "llm_chain=$LLM_CHAIN_DISPLAY"
  echo "sandbox=$TALOS_BASH_SANDBOX net=$TALOS_SANDBOX_NET"
  echo "planner_worker=$PLANNER_WORKER_ENABLED worker_chain=$LLM_CHAIN_DISPLAY planner_chain=${PLANNER_CHAIN_DISPLAY:-—}"
  echo "flags: --mode json --no-session --no-context-files --no-extensions --no-mcp --no-skills --tools bash,read,write,edit --system-prompt <AGENT.md> <prompt>"
  echo "campaña: $campaign"
  echo "aggressive=$TALOS_AGGRESSIVE family_fail_mode=$TALOS_FAMILY_FAIL_MODE family_exhaust_action=$TALOS_FAMILY_EXHAUST_ACTION noprog_exhaust_action=$TALOS_NOPROG_EXHAUST_ACTION max_tool_calls=$TALOS_MAX_TOOL_CALLS llm_idle_timeout=$TALOS_LLM_IDLE_TIMEOUT transient_retries=$TALOS_TRANSIENT_RETRIES"
  echo "branches=$TALOS_BRANCHES branch_max_rounds=$TALOS_BRANCH_MAX_ROUNDS branch_timeout=$TALOS_BRANCH_TIMEOUT branch_parallel=$TALOS_BRANCH_PARALLEL"
  echo "profile=$TALOS_PROFILE"
  echo "dry-run: no se ejecutó Pi"
  exit 0
fi

progress_reset=$(python3 "$REPO_ROOT/scripts/progress_guard.py" --start "$campaign" 2>>"$LOG" || true)
if [ -n "$progress_reset" ] && [ "$progress_reset" != "NOOP" ]; then
  log "NO-PROGRESO: $progress_reset (se reinicia la racha tras un bloqueo por no-progreso)"
fi
family_reset=$(python3 "$REPO_ROOT/scripts/family_guard.py" --start "$campaign" 2>>"$LOG" || true)
if [ -n "$family_reset" ] && [ "$family_reset" != "NOOP" ]; then
  log "FAMILIA: $family_reset (se reinician los contadores tras un bloqueo por familia)"
fi

run_recon_gate() {
  [ "$TALOS_RECON_GATE" = "off" ] && return 0
  local pb sb pa sa out rc line
  pb=$(grep -m1 '^PHASE:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  sb=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  out=$(python3 "$REPO_ROOT/scripts/recon_gate.py" "$campaign" \
    --mode "$TALOS_RECON_GATE" --write-review 2>>"$LOG")
  rc=$?
  pa=$(grep -m1 '^PHASE:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  sa=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  if [ "${pb:-}" != "${pa:-}" ]; then
    log "RECON: fase revertida ${pb:-—} -> ${pa:-—} por cobertura incompleta"
  fi
  if [ "${sb:-}" != "${sa:-}" ]; then
    log "RECON: estado reabierto ${sb:-—} -> ${sa:-—} para corregir cobertura"
  fi
  case "$rc" in
    0) ;;
    10|11)
      while IFS= read -r line; do
        [ -n "$line" ] && log "RECON: $line"
      done <<<"$out"
      if [ "$rc" -eq 11 ] && [ "$TALOS_RECON_GATE" = "warn" ]; then
        log "RECON: faltan coberturas (modo warn; no se revierte la fase)."
      fi
      ;;
    *)
      log "RECON: ERROR al evaluar cobertura (rc=$rc; ver $LOG)"
      ;;
  esac
  return "$rc"
}

run_root_svc_gate() {
  [ "$TALOS_ROOT_SVC_GATE" = "off" ] && return 0
  local pb sb pa sa out rc line
  pb=$(grep -m1 '^PHASE:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  sb=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  out=$(python3 "$REPO_ROOT/scripts/root_svc_gate.py" "$campaign" \
    --mode "$TALOS_ROOT_SVC_GATE" --write-review 2>>"$LOG")
  rc=$?
  pa=$(grep -m1 '^PHASE:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  sa=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  if [ "${pb:-}" != "${pa:-}" ]; then
    log "F6: fase revertida ${pb:-—} -> ${pa:-—} por inventario root/D-Bus incompleto"
  fi
  if [ "${sb:-}" != "${sa:-}" ]; then
    log "F6: estado reabierto ${sb:-—} -> ${sa:-—} para completar servicios root"
  fi
  case "$rc" in
    0) ;;
    10|11)
      while IFS= read -r line; do
        [ -n "$line" ] && log "F6: $line"
      done <<<"$out"
      ;;
    *)
      log "F6: ERROR al evaluar inventario root/D-Bus (rc=$rc; ver $LOG)"
      ;;
  esac
  return "$rc"
}

run_proof_gate() {
  [ "$TALOS_PROOF_GATE" = "off" ] && return 0
  local pb sb pa sa out rc line
  pb=$(grep -m1 '^PHASE:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  sb=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  out=$(python3 "$REPO_ROOT/scripts/proof_gate.py" "$campaign" \
    --mode "$TALOS_PROOF_GATE" --write-review 2>>"$LOG")
  rc=$?
  pa=$(grep -m1 '^PHASE:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  sa=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
  if [ "${pb:-}" != "${pa:-}" ]; then
    log "PROOF: fase revertida ${pb:-—} -> ${pa:-—} por prueba de efecto incompleta"
  fi
  if [ "${sb:-}" != "${sa:-}" ]; then
    log "PROOF: estado reabierto ${sb:-—} -> ${sa:-—} para completar la prueba"
  fi
  case "$rc" in
    0) ;;
    10|11)
      while IFS= read -r line; do
        [ -n "$line" ] && log "PROOF: $line"
      done <<<"$out"
      ;;
    *)
      log "PROOF: ERROR al evaluar prueba de efecto (rc=$rc; ver $LOG)"
      ;;
  esac
  return "$rc"
}

maybe_branch_burst() {
  [ "${TALOS_BRANCHES:-1}" -gt 1 ] || return 0
  [ "$DRY_RUN" -eq 0 ] || return 0
  [ "${BRANCH_ROUNDS_DONE:-0}" -lt "${TALOS_BRANCH_MAX_ROUNDS:-1}" ] || return 0
  local q_status q_phase
  q_status=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
  case "${q_status:-}" in RUNNING*) ;; *) return 0 ;; esac
  q_phase=$(grep -m1 '^PHASE:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
  case "${q_phase:-}" in F2|F3|F4|F5|F6) ;; *) return 0 ;; esac
  local br_model_args=() brc=0 run_json=""
  if [ -n "${TALOS_BRANCH_MODEL:-}" ]; then
    br_model_args+=(--model "$TALOS_BRANCH_MODEL")
  fi
  run_json=$(python3 "$REPO_ROOT/scripts/branch_runner.py" run \
    --campaign "$campaign" --parallel "$TALOS_BRANCH_PARALLEL" \
    --max-branches "$TALOS_BRANCHES" --timeout "$TALOS_BRANCH_TIMEOUT" \
    --iteration "$i" "${br_model_args[@]}" 2>>"$LOG") || brc=$?
  if [ "$brc" -ne 0 ]; then
    log "RAMAS: branch_runner falló (rc=$brc); continúa el loop normal"
    printf '%s | branches_error rc=%s\n' "$(date -Is)" "$brc" >> "$RUNMETA"
    BRANCH_ROUNDS_DONE=$((BRANCH_ROUNDS_DONE + 1))
    return 0
  fi
  local br_ran br_batch_dir
  br_ran=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1] or "{}"); print("1" if d.get("ran") else "0")' "$run_json" 2>/dev/null || echo 0)
  if [ "$br_ran" != "1" ]; then
    return 0
  fi
  br_batch_dir=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1] or "{}"); print(d.get("batch_dir",""))' "$run_json" 2>/dev/null || true)
  BRANCH_ROUNDS_DONE=$((BRANCH_ROUNDS_DONE + 1))
  log "RAMAS: burst $BRANCH_ROUNDS_DONE batch=$(basename "${br_batch_dir:-—}")"
  local merge_rc=0 imported=0
  python3 "$REPO_ROOT/scripts/branch_merge.py" merge --campaign "$campaign" --batch-dir "$br_batch_dir" >>"$LOG" 2>&1 || merge_rc=$?
  if [ "$merge_rc" -ne 0 ]; then
    log "AVISO: merge de ramas falló/rollback (ver $LOG)"
  fi
  if [ -n "$br_batch_dir" ] && [ -f "$br_batch_dir/merge-report.json" ]; then
    imported=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("imported_facts", 0))' "$br_batch_dir/merge-report.json" 2>/dev/null || echo 0)
  fi
  printf '%s | branches=%s batch=%s imported_facts=%s merge_rc=%s\n' \
    "$(date -Is)" "$TALOS_BRANCHES" "$(basename "${br_batch_dir:-—}")" "$imported" "$merge_rc" >> "$RUNMETA"
  return 0
}

block_no_progress() {
  local suffix="${1:-}"
  local blockers="SIN_PROGRESO: ${p_streak:-?} iteraciones sin hecho VERIFIED (fase ${p_phase:-—})"
  if [ -n "$suffix" ]; then
    blockers="$blockers ($suffix)"
  fi
  python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" STATUS "BLOCKED"
  python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" BLOCKERS "$blockers"
  python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" NEXT "SIN_PROGRESO en ${p_phase:-—}: ¿reviso cobertura/cambio de primitiva o aportás una pista concreta?"
  log "STOP: SIN_PROGRESO (${p_streak:-?} iteraciones sin VERIFIED). Estado guardado."
}

block_family_exhausted() {
  local suffix="${1:-}"
  local blockers="FAMILIA_AGOTADA: ${f_family} (${f_fails} intentos DONE sin hecho VERIFIED)"
  if [ -n "$suffix" ]; then
    blockers="$blockers ($suffix)"
  fi
  python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" STATUS "BLOCKED"
  python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" BLOCKERS "$blockers"
  python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" NEXT "FAMILIA_AGOTADA en ${f_family}: ¿cambio de primitiva/hipótesis o aportás una pista concreta?"
  log "STOP: FAMILIA_AGOTADA ${f_family} (${f_fails} intentos sin VERIFIED). Estado guardado."
}

case "${TALOS_TRANSIENT_RETRIES:-}" in
  ''|*[!0-9]*) TALOS_TRANSIENT_RETRIES=0 ;;
esac
rejects=0
BRANCH_ROUNDS_DONE=0
for ((i = 1; i <= MAX_ITERS; i++)); do
  [ -f "$campaign/STOP" ] && { log "STOP presente; fin."; break; }
  status=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
  if [ "${TALOS_TARGET_HEALTH:-off}" = "safe" ] && [ "${status:-}" = "BLOCKED" ]; then
    loop_blockers=$(grep -m1 '^BLOCKERS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
    loop_health=$(target_health_artifact_state "$campaign")
    if target_health_blocked_for_target "${loop_blockers:-}" "${loop_health:-}"; then
      log "TARGET: bloqueo por target inalcanzable; no se abre una iteración documental."
      break
    fi
  fi
  case "$status" in
    DONE*|BLOCKED*)
      run_recon_gate || true
      run_root_svc_gate || true
      run_proof_gate || true
      status=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
      ;;
  esac
  case "$status" in
    DONE*|BLOCKED*)
      close_out="$(python3 "$REPO_ROOT/scripts/close_check.py" "$campaign" 2>>"$LOG" || true)"
      if [ -n "$close_out" ]; then
        {
          echo "# CIERRE INCOMPLETO"
          echo
          echo "El estado quedó ${status} pero el cierre documental no está completo:"
          printf '%s\n' "$close_out"
          echo
          echo "Completá FINDINGS.md y POSTMORTEM.md (y lo que falte) y volvé a emitir el bloque final con STATUS DONE o BLOCKED. No abras una intención nueva ni ejecutes pentest: esta iteración es sólo cierre documental. Podés verificar con: python3 \"$TALOS_ROOT/scripts/close_check.py\" ."
        } > "$campaign/logs/CLOSE_REVIEW.md"
        python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" STATUS "RUNNING"
        log "CIERRE INCOMPLETO ($status): se reabre una iteración documental para FINDINGS/POSTMORTEM."
        log "$close_out"
      else
        log "STATE pide parar ($status); fin."
        break
      fi
      ;;
  esac

  maybe_branch_burst || true

  budget_out=$(python3 "$REPO_ROOT/scripts/campaign_budget.py" check "$campaign" 2>>"$LOG")
  budget_rc=$?
  case "$budget_rc" in
    0) ;;
    10) log "PRESUPUESTO: AVISO $budget_out" ;;
    11)
      python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" STATUS "BLOCKED"
      python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" BLOCKERS "BUDGET:CAMPAÑA ($budget_out)"
      python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" NEXT "BUDGET:CAMPAÑA: ¿ampliás el presupuesto o cambiás de modelo/estrategia?"
      log "STOP: BUDGET:CAMPAÑA ($budget_out). Estado guardado."
      break
      ;;
    *)
      log "PRESUPUESTO: ERROR al revisar ($budget_out)"
      python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" STATUS "BLOCKED"
      python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" BLOCKERS "BUDGET:ERROR (revisar $LOG)"
      log "STOP: BUDGET:ERROR al revisar el presupuesto. Estado guardado."
      break
      ;;
  esac

  if [ "${TALOS_TARGET_HEALTH:-off}" = "safe" ]; then
    th_rc=0
    python3 "$REPO_ROOT/scripts/target_health.py" check "$campaign" --timeout 3 >/dev/null 2>>"$LOG" || th_rc=$?
    if [ "$th_rc" -eq 3 ]; then
      th_backoff="${TALOS_TARGET_HEALTH_BACKOFF:-0}"
      case "$th_backoff" in ''|*[!0-9]*) th_backoff=0 ;; esac
      if [ "$th_backoff" -gt 0 ]; then sleep "$th_backoff"; fi
      th_rc=0
      python3 "$REPO_ROOT/scripts/target_health.py" check "$campaign" --timeout 3 >/dev/null 2>>"$LOG" || th_rc=$?
      if [ "$th_rc" -eq 3 ]; then
        th_reasons=$(python3 -c 'import json,sys; print("; ".join(str(x) for x in json.load(open(sys.argv[1])).get("reasons", []))[:160])' "$campaign/logs/TARGET_HEALTH.json" 2>/dev/null || echo desconocido)
        printf '%s | target_health=DEGRADED motivo=%s\n' "$(date -Is)" "$th_reasons" >> "$RUNMETA"
        python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" STATUS "BLOCKED"
        python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" BLOCKERS "TARGET_UNHEALTHY ($th_reasons)"
        log "TARGET: DEGRADED ($th_reasons). STATUS=BLOCKED (TARGET_UNHEALTHY)."
        break
      elif [ "$th_rc" -ne 0 ]; then
        log "AVISO: target_health.py devolvió rc=$th_rc; se continúa"
      fi
    fi
  fi

  if [ -n "${TALOS_STAGNATION_MODEL:-}" ] && [ "$DRY_RUN" -eq 0 ]; then
    python3 "$REPO_ROOT/scripts/stagnation_review.py" check-or-run \
      --campaign "$campaign" --iter "$i" --model "$TALOS_STAGNATION_MODEL" \
      >>"$LOG" 2>&1 || log "AVISO: falló revisión por estancamiento (sigue worker)"
  fi

  prompt_file=$(mktemp)
  close_iteration=0
  reject_this=0
  # Validación en bucle: en modo YOLO un gate PENDIENTE se aprueba y se revalida.
  while :; do
    vout=$(python3 "$REPO_ROOT/scripts/validate.py" "$campaign" --json 2>/dev/null)
    vrc=$?
    if [ -z "$vout" ]; then
      vout='{"errors":["validate.py no devolvió JSON"],"warnings":[],"gate_pending":[]}'
      vrc=1
    fi
    [ "$vrc" -eq 2 ] || break
    gate_id=$(python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["gate_pending"][0]["id"] if d.get("gate_pending") else "")' <<<"$vout")
    if [ "$YOLO" -eq 1 ]; then
      log "GATE PENDIENTE $gate_id — YOLO: aprobación automática registrada"
      python3 "$REPO_ROOT/scripts/approve_gate.py" "$campaign" "$gate_id" \
        "YOLO: aprobación automática en laboratorio" \
        "no especificado por el agente; revisar estado residual" --auto >>"$LOG" 2>&1 || true
      continue
    fi
    python3 "$REPO_ROOT/scripts/validate.py" "$campaign" || true
    log "GATE PENDIENTE en $gate_id. No se ejecuta nada."
    log "Aprueba con: python3 $REPO_ROOT/scripts/approve_gate.py \"$campaign\" $gate_id \"<alcance>\" \"<rollback>\""
    rm -f "$prompt_file"
    python3 "$REPO_ROOT/scripts/analyze.py" "$campaign" >/dev/null 2>&1 || true
    exit 2
  done

  if [ "$vrc" -ne 0 ]; then
    rejects=$((rejects + 1))
    reject_this=1
    errs=$(python3 -c 'import json,sys; d=json.load(sys.stdin); print("\n".join(d.get("errors") or []))' <<<"$vout")
    {
      echo "VALIDACIÓN FALLIDA. Rechazos:"
      echo "$errs"
      echo "Corregí INTENTS.md y emití el bloque. No ejecutes nada."
    } >"$prompt_file"
    log "=== ITER $i RECHAZO DE VALIDACIÓN ($rejects/3) ==="
    log "$errs"
    if [ "$rejects" -ge 3 ]; then
      python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" STATUS "BLOCKED"
      python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" BLOCKERS "3 validaciones fallidas consecutivas (ver log)"
      log "3 rechazos seguidos; STATUS=BLOCKED."
      rm -f "$prompt_file"
      break
    fi
  else
    rejects=0
    if [ -f "$campaign/PROMPT.md" ]; then
      cp "$campaign/PROMPT.md" "$prompt_file"
    else
      cp "$FRAMEWORK/templates/PROMPT.md" "$prompt_file"
    fi
  fi

  if [ "$reject_this" -eq 0 ]; then
    python3 "$REPO_ROOT/scripts/state_integrity.py" snapshot "$campaign" >>"$LOG" 2>&1 || \
      log "AVISO: no se pudo actualizar el manifiesto de integridad de estado"
  fi

  if [ "$reject_this" -eq 0 ] && [ -s "$campaign/logs/CLOSE_REVIEW.md" ]; then
    cp "$campaign/logs/CLOSE_REVIEW.md" "$prompt_file"
    rm -f "$campaign/logs/CLOSE_REVIEW.md"
    close_iteration=1
    log "CIERRE: prompt documental reemplaza al prompt normal de la iteración $i"
  fi

  if [ "$reject_this" -eq 0 ] && [ "$close_iteration" -eq 0 ] \
    && [ "$TALOS_RECON_AUTO" = "safe" ] && [ -f "$campaign/ASSETS.md" ]; then
    recon_phase=$(grep -m1 '^PHASE:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)
    case "${recon_phase:-}" in
      F1|F2|F3|F4)
        recon_auto_summary=$(python3 "$REPO_ROOT/scripts/recon_pass.py" "$campaign" 2>>"$LOG")
        recon_auto_rc=$?
        if [ -n "$recon_auto_summary" ]; then
          log "RECON_AUTO: $recon_auto_summary"
          if [ -n "${RUNMETA:-}" ]; then
            printf '%s | %s\n' "$(date -Is)" "$recon_auto_summary" >> "$RUNMETA"
          fi
        fi
        if [ "$recon_auto_rc" -ne 0 ]; then
          log "RECON_AUTO: el preflight falló (rc=$recon_auto_rc); se continúa"
        fi
        ;;
    esac
  fi

  if [ "$reject_this" -eq 0 ] && [ "$close_iteration" -eq 0 ]; then
    digest="$(python3 "$REPO_ROOT/scripts/context_digest.py" "$campaign" 2>>"$LOG" || true)"
    if [ -n "$digest" ]; then
      { printf '%s\n\n' "$digest"; cat "$prompt_file"; } > "$prompt_file.digest"
      mv "$prompt_file.digest" "$prompt_file"
    else
      log "AVISO: no se pudo generar el digest de contexto; se leerán los archivos completos"
    fi
  fi

  if [ "$reject_this" -eq 0 ] && [ "$close_iteration" -eq 0 ] && [ -s "$campaign/logs/RECON_AUTO.md" ]; then
    { cat "$campaign/logs/RECON_AUTO.md"; printf '\n\n'; cat "$prompt_file"; } > "$prompt_file.auto"
    mv "$prompt_file.auto" "$prompt_file"
    rm -f "$campaign/logs/RECON_AUTO.md"
    log "RECON_AUTO: resumen agregado al prompt de la iteración $i"
  fi

  if [ "$reject_this" -eq 0 ] && [ "$close_iteration" -eq 0 ] && [ -s "$campaign/logs/STUCK_REVIEW.md" ]; then
    { cat "$campaign/logs/STUCK_REVIEW.md"; printf '\n\n'; cat "$prompt_file"; } > "$prompt_file.stuck"
    mv "$prompt_file.stuck" "$prompt_file"
    rm -f "$campaign/logs/STUCK_REVIEW.md"
    log "NO-PROGRESO: revisión de cobertura agregada al prompt de la iteración $i"
  fi

  if [ "$reject_this" -eq 0 ] && [ "$close_iteration" -eq 0 ] && [ -s "$campaign/logs/STAGNATION_REVIEW.md" ]; then
    stagnation_marker=""
    IFS= read -r stagnation_marker < "$campaign/logs/STAGNATION_REVIEW.md" || true
    if [ "$stagnation_marker" = "<!-- iter: $i -->" ]; then
      { echo "# REVISIÓN DE ESTANCAMIENTO (crítico read-only — propuesta, no evidencia de éxito)"; printf '\n\n'; cat "$campaign/logs/STAGNATION_REVIEW.md"; printf '\n\n'; cat "$prompt_file"; } > "$prompt_file.stag"
      mv "$prompt_file.stag" "$prompt_file"
      log "ESTANCAMIENTO: revisión crítica agregada al prompt de la iteración $i"
    fi
    rm -f "$campaign/logs/STAGNATION_REVIEW.md"
  fi

  if [ "$reject_this" -eq 0 ] && [ "$close_iteration" -eq 0 ]; then
    python3 "$REPO_ROOT/scripts/hypothesis_guard.py" "$campaign" --write-review >>"$LOG" 2>&1
    hyp_rc=$?
    if [ "$hyp_rc" -eq 10 ] && [ -s "$campaign/logs/HYPOTHESIS_REVIEW.md" ]; then
      hyp_prompt=$(mktemp)
      { cat "$campaign/logs/HYPOTHESIS_REVIEW.md"; printf '\n\n'; cat "$prompt_file"; } > "$hyp_prompt" && \
        mv "$hyp_prompt" "$prompt_file"
      log "HIPÓTESIS: revisión de hipótesis prioritarias añadida al prompt ($hyp_rc)"
    elif [ "$hyp_rc" -ne 0 ] && [ "$hyp_rc" -ne 10 ]; then
      log "HIPÓTESIS: aviso, hypothesis_guard devolvió rc=$hyp_rc; se continúa"
    fi
    if [ -s "$campaign/logs/PIVOT_REVIEW.md" ]; then
      pivot_prompt=$(mktemp)
      { cat "$campaign/logs/PIVOT_REVIEW.md"; printf '\n\n'; cat "$prompt_file"; } > "$pivot_prompt" && \
        mv "$pivot_prompt" "$prompt_file"
      rm -f "$campaign/logs/PIVOT_REVIEW.md"
      log "PIVOT: PIVOT_REVIEW añadido al prompt de la iteración $i"
    fi
  fi

  if [ "$reject_this" -eq 0 ] && [ "$close_iteration" -eq 0 ] && [ -s "$campaign/logs/RECON_REVIEW.md" ]; then
    { cat "$campaign/logs/RECON_REVIEW.md"; printf '\n\n'; cat "$prompt_file"; } > "$prompt_file.recon"
    mv "$prompt_file.recon" "$prompt_file"
    rm -f "$campaign/logs/RECON_REVIEW.md"
    log "RECON: revisión de cobertura agregada al prompt de la iteración $i"
  fi

  if [ "$reject_this" -eq 0 ] && [ "$close_iteration" -eq 0 ] && [ -s "$campaign/logs/ROOTSVC_REVIEW.md" ]; then
    { cat "$campaign/logs/ROOTSVC_REVIEW.md"; printf '\n\n'; cat "$prompt_file"; } > "$prompt_file.root"
    mv "$prompt_file.root" "$prompt_file"
    rm -f "$campaign/logs/ROOTSVC_REVIEW.md"
    log "F6: revisión de inventario root/D-Bus agregada al prompt de la iteración $i"
  fi

  if [ "$reject_this" -eq 0 ] && [ "$close_iteration" -eq 0 ] && [ -s "$campaign/logs/PROOF_REVIEW.md" ]; then
    { cat "$campaign/logs/PROOF_REVIEW.md"; printf '\n\n'; cat "$prompt_file"; } > "$prompt_file.proof"
    mv "$prompt_file.proof" "$prompt_file"
    rm -f "$campaign/logs/PROOF_REVIEW.md"
    log "PROOF: revisión de prueba de efecto agregada al prompt de la iteración $i"
  fi

  if [ "$PLANNER_WORKER_ENABLED" -eq 1 ] && [ "$reject_this" -eq 0 ] && [ "$close_iteration" -eq 0 ]; then
    planner_prompt=$(mktemp)
    {
      echo "# ROL PLANNER"
      echo "Tu tarea es sólo planificar para el worker. No ejecutes acciones ni escribas estado."
      echo "Devolvé el plan breve que pide PLANNER.md; ignorá las instrucciones de ejecución del prompt siguiente."
      echo
      echo "---"
      cat "$prompt_file"
    } > "$planner_prompt"
    planner_stamp=$(date +%Y%m%d-%H%M%S)
    planner_attempt_total=${#PLANNER_CHAIN[@]}
    planner_attempt=0
    planner_summary_final=""
    planner_final_provider=""
    planner_final_model=""
    planner_final_reason=""
    planner_last_failure_reason=""
    planner_failed=0

    for ppair in "${PLANNER_CHAIN[@]}"; do
      planner_attempt=$((planner_attempt + 1))
      pprovider="${ppair%%$'\t'*}"
      pmodel="${ppair#*$'\t'}"
      build_pi_args "$pprovider" "$pmodel" "read" "$FRAMEWORK/PLANNER.md"
      if [ "$planner_attempt_total" -gt 1 ]; then
        p_outlog="$campaign/logs/planner-$planner_stamp-$i-attempt$planner_attempt.log"
        p_rawfile="$campaign/logs/pi-$planner_stamp-planner-iter$i-attempt$planner_attempt.jsonl"
      else
        p_outlog="$campaign/logs/planner-$planner_stamp-$i.log"
        p_rawfile="$campaign/logs/pi-$planner_stamp-planner-iter$i.jsonl"
      fi
      p_summary=$(mktemp)
      python3 "$REPO_ROOT/scripts/pi_runner.py" \
        --cwd "$campaign" --prompt-file "$planner_prompt" --log-file "$p_outlog" \
        --summary-file "$p_summary" --raw-file "$p_rawfile" \
        --timeout "$ITER_TIMEOUT" -- "${PI_ARGS[@]}"
      cat "$p_outlog" >>"$LOG"

      prc=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("rc", 1))' "$p_summary")
      preason=$(python3 "$REPO_ROOT/scripts/classify_pi_result.py" --summary "$p_summary" 2>>"$LOG") || preason=""
      if [ -z "$preason" ] && [ "$prc" != "0" ]; then
        preason="PI_ERROR"
      fi
      python3 "$REPO_ROOT/scripts/campaign_budget.py" append "$campaign" \
        --iter "$i" --summary "$p_summary" --rejected 0 --role planner \
        --provider "$pprovider" --model "$pmodel" --raw-file "$p_rawfile" \
        --attempt "$planner_attempt" --attempt-total "$planner_attempt_total" \
        --failover-reason "$preason" >>"$LOG" 2>&1 || \
        log "AVISO: no se pudo registrar el gasto del planner (intento $planner_attempt)"

      p_integrity_rc=0
      p_integrity_msg=$(python3 "$REPO_ROOT/scripts/harness_integrity.py" verify --repo "$REPO_ROOT" --manifest "$HARNESS_MANIFEST" 2>&1) || p_integrity_rc=$?
      if [ "$p_integrity_rc" -ne 0 ]; then
        log "INTEGRIDAD_HARNESS: $p_integrity_msg"
        python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" STATUS "BLOCKED"
        python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" BLOCKERS "INTEGRIDAD_HARNESS"
        exit 1
      fi

      if [ -n "$preason" ] && [ "$planner_attempt" -lt "$planner_attempt_total" ]; then
        next_pair="${PLANNER_CHAIN[$planner_attempt]}"
        next_provider="${next_pair%%$'\t'*}"
        next_model="${next_pair#*$'\t'}"
        log "PLANNER: iter $i intento $planner_attempt/$planner_attempt_total $pprovider/$pmodel falló ($preason); failover -> $next_provider/$next_model"
        planner_last_failure_reason="$preason"
        rm -f "$p_summary"
        continue
      fi

      planner_summary_final="$p_summary"
      planner_final_provider="$pprovider"
      planner_final_model="$pmodel"
      planner_final_reason="$preason"
      [ -n "$preason" ] && planner_failed=1
      break
    done

    planner_plan=""
    if [ -n "$planner_summary_final" ]; then
      planner_plan=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(str(d.get("final_text", ""))[:int(sys.argv[2])].rstrip())' "$planner_summary_final" "$TALOS_PLANNER_MAX_CHARS" 2>>"$LOG")
      rm -f "$planner_summary_final"
    else
      planner_failed=1
      planner_final_reason="PI_ERROR (sin resumen del planner)"
    fi
    rm -f "$planner_prompt"
    printf '%s | iter=%s role=planner model_used=%s/%s attempts=%s/%s failovers=%s failover_reason=%s plan_chars=%s\n' \
      "$(date -Is)" "$i" "$planner_final_provider" "$planner_final_model" \
      "$planner_attempt" "$planner_attempt_total" "$((planner_attempt - 1))" \
      "${planner_final_reason:-${planner_last_failure_reason:-no}}" "${#planner_plan}" >> "$RUNMETA"

    if [ "$planner_failed" -eq 1 ]; then
      log "PLANNER: iter $i falló ($planner_final_reason) en $planner_final_provider/$planner_final_model; el worker sigue sin plan."
    else
      log "PLANNER: iter $i plan de $planner_final_provider/$planner_final_model (intento $planner_attempt/$planner_attempt_total, chars=${#planner_plan})"
      if [ -n "$planner_plan" ]; then
        {
          printf '# PLAN DEL PLANNER\n\n%s\n\n' "$planner_plan"
          cat "$prompt_file"
        } > "$prompt_file.plan"
        mv "$prompt_file.plan" "$prompt_file"
        printf '# PLAN PLANNER — iter %s — %s/%s\n\n%s\n' \
          "$i" "$planner_final_provider" "$planner_final_model" "$planner_plan" \
          > "$campaign/logs/planner-plan-$planner_stamp-$i.md"
      fi
    fi
  fi

  if [ "$TALOS_MODE" = "ctf" ] && [ "$reject_this" -eq 0 ] && [ "$close_iteration" -eq 0 ]; then
    { python3 "$REPO_ROOT/scripts/mode_profile.py" banner --mode ctf; cat "$prompt_file"; } > "$prompt_file.mode"
    mv "$prompt_file.mode" "$prompt_file"
  fi

  { echo "=== ITER $i $(date -Is) ==="; echo "--- prompt ---"; cat "$prompt_file"; } >>"$LOG"

  iter_start_epoch=$(date +%s)
  verified_before=$(python3 "$REPO_ROOT/scripts/auto_checkpoint.py" count-verified "$campaign" 2>/dev/null || echo 0)
  before_stats=$(python3 "$REPO_ROOT/scripts/validate.py" "$campaign" --stats 2>/dev/null || echo '{}')
  stamp=$(date +%Y%m%d-%H%M%S)
  worker_role=""
  [ "$PLANNER_WORKER_ENABLED" -eq 1 ] && worker_role="worker"
  ATTEMPT_CHAIN=("${LLM_CHAIN[@]}")
  if [ -n "${TALOS_MODEL_ALLOY:-}" ]; then
    alloy_rc=0
    alloy_tsv=$(python3 "$REPO_ROOT/scripts/model_alloy.py" chain \
      --campaign "$campaign" --iteration "$i" \
      --default-provider "$PI_PROVIDER" --default-model "$PI_MODEL" \
      2>>"$LOG") || alloy_rc=$?
    if [ "$alloy_rc" -ne 0 ] || [ -z "$alloy_tsv" ]; then
      echo "ERROR: TALOS_MODEL_ALLOY inválido (ver $LOG)" >&2
      exit 2
    fi
    ATTEMPT_CHAIN=()
    while IFS=$'\t' read -r _alloy_ap _alloy_am; do
      [ -n "${_alloy_ap:-}" ] && [ -n "${_alloy_am:-}" ] && ATTEMPT_CHAIN+=("${_alloy_ap}"$'\t'"${_alloy_am}")
    done <<< "$alloy_tsv"
    if [ "${#ATTEMPT_CHAIN[@]}" -eq 0 ]; then
      echo "ERROR: alloy sin perfiles válidos" >&2
      exit 2
    fi
    log "ALLOY: iter $i primer perfil=${ATTEMPT_CHAIN[0]}"
    unset alloy_rc alloy_tsv _alloy_ap _alloy_am
  fi
  if [ -f "$campaign/logs/stagnation-next-model.json" ]; then
    swap_out=$(python3 "$REPO_ROOT/scripts/stagnation_review.py" take-swap --campaign "$campaign" 2>>"$LOG" || true)
    if [ -n "$swap_out" ]; then
      swap_provider="${swap_out%%$'\t'*}"
      swap_model="${swap_out#*$'\t'}"
      swap_pair="${swap_provider}"$'\t'"${swap_model}"
      new_chain=("$swap_pair")
      for pair in "${ATTEMPT_CHAIN[@]}"; do
        [ "$pair" = "$swap_pair" ] && continue
        new_chain+=("$pair")
      done
      ATTEMPT_CHAIN=("${new_chain[@]}")
      if [ -n "${RUNMETA:-}" ]; then
        printf '%s | stagnation_swap model=%s/%s\n' "$(date -Is)" "$swap_provider" "$swap_model" >> "$RUNMETA"
      fi
      log "ESTANCAMIENTO: swap de un solo uso -> $swap_provider/$swap_model (primer intento de esta iteración)"
    fi
  fi
  attempt_total=${#ATTEMPT_CHAIN[@]}
  transient_used=0
  stop_during_retry=0
  attempt=0
  summary_final=""
  final_provider=""
  final_model=""
  final_rc=0
  final_reason=""
  last_failure_reason=""
  pi_failed=0

  while :; do
    attempt=0
    summary_final=""
    final_provider=""
    final_model=""
    final_rc=0
    final_reason=""
    last_failure_reason=""
    pi_failed=0

    for pair in "${ATTEMPT_CHAIN[@]}"; do
      attempt=$((attempt + 1))
      attempt_provider="${pair%%$'\t'*}"
      attempt_model="${pair#*$'\t'}"
      build_pi_args "$attempt_provider" "$attempt_model"
      if [ "$attempt_total" -gt 1 ]; then
        outlog="$campaign/logs/iter-$stamp-$i-attempt$attempt.log"
        rawfile="$campaign/logs/pi-$stamp-iter$i-attempt$attempt.jsonl"
      else
        outlog="$campaign/logs/iter-$stamp-$i.log"
        rawfile="$campaign/logs/pi-$stamp-iter$i.jsonl"
      fi
      summary=$(mktemp)
      python3 "$REPO_ROOT/scripts/pi_runner.py" \
        --cwd "$campaign" --prompt-file "$prompt_file" --log-file "$outlog" \
        --summary-file "$summary" --raw-file "$rawfile" \
        --timeout "$ITER_TIMEOUT" -- "${PI_ARGS[@]}"
      cat "$outlog" >>"$LOG"

      rc=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("rc", 1))' "$summary")
      reason=$(python3 "$REPO_ROOT/scripts/classify_pi_result.py" --summary "$summary" 2>>"$LOG") || reason=""
      if [ -z "$reason" ] && [ "$rc" != "0" ]; then
        reason="PI_ERROR"
      fi
      python3 "$REPO_ROOT/scripts/campaign_budget.py" append "$campaign" \
        --iter "$i" --summary "$summary" --rejected "$reject_this" \
        --provider "$attempt_provider" --model "$attempt_model" --raw-file "$rawfile" \
        --attempt "$attempt" --attempt-total "$attempt_total" \
        --failover-reason "$reason" --role "$worker_role" >>"$LOG" 2>&1 || \
        log "AVISO: no se pudo registrar el gasto de la iteración $i (intento $attempt)"

      integrity_rc=0
      integrity_msg=$(python3 "$REPO_ROOT/scripts/harness_integrity.py" verify --repo "$REPO_ROOT" --manifest "$HARNESS_MANIFEST" 2>&1) || integrity_rc=$?
      if [ "$integrity_rc" -ne 0 ]; then
        log "INTEGRIDAD_HARNESS: $integrity_msg"
        python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" STATUS "BLOCKED"
        python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" BLOCKERS "INTEGRIDAD_HARNESS"
        exit 1
      fi

      if [ -n "$reason" ] && [ "$attempt" -lt "$attempt_total" ]; then
        next_pair="${ATTEMPT_CHAIN[$attempt]}"
        next_provider="${next_pair%%$'\t'*}"
        next_model="${next_pair#*$'\t'}"
        log "MODELO: iter $i intento $attempt/$attempt_total $attempt_provider/$attempt_model falló ($reason); failover -> $next_provider/$next_model"
        last_failure_reason="$reason"
        rm -f "$summary"
        continue
      fi

      summary_final="$summary"
      final_provider="$attempt_provider"
      final_model="$attempt_model"
      final_rc="$rc"
      final_reason="$reason"
      [ -n "$reason" ] && pi_failed=1
      break
    done

    if [ -z "$summary_final" ]; then
      summary_final=$(mktemp)
      printf '%s\n' '{"rc":1,"raw_tail":"pi_runner no produjo resumen","tool_calls":0,"seconds":0}' > "$summary_final"
      final_reason="PI_ERROR"
      pi_failed=1
      final_provider="$PI_PROVIDER"
      final_model="$PI_MODEL"
      final_rc=1
    fi

    if [ "$pi_failed" -eq 0 ]; then
      break
    fi
    if [ "$transient_used" -lt "$TALOS_TRANSIENT_RETRIES" ] && \
      python3 "$REPO_ROOT/scripts/classify_pi_result.py" --is-transient "${final_reason:-}"; then
      rm -f "$summary_final"
      transient_used=$((transient_used + 1))
      log "MODELO: iter $i reintento transitorio $transient_used/$TALOS_TRANSIENT_RETRIES tras $final_reason (mismo prompt)"
      delay=$((5 * (1 << (transient_used - 1))))
      if [ "$delay" -gt 30 ]; then delay=30; fi
      for ((rs = 0; rs < delay; rs++)); do
        if [ -f "$campaign/STOP" ]; then
          stop_during_retry=1
          break
        fi
        sleep 1
      done
      if [ "$stop_during_retry" -eq 1 ]; then
        break
      fi
      continue
    fi
    break
  done

  if [ "$stop_during_retry" -eq 1 ]; then
    rm -f "$prompt_file"
    log "STOP: solicitado durante el backoff de reintento transitorio; se termina sin marcar BLOCKED."
    break
  fi
  summary="$summary_final"
  rc="$final_rc"
  after_stats=$(python3 "$REPO_ROOT/scripts/validate.py" "$campaign" --stats 2>/dev/null || echo '{}')

  python3 "$REPO_ROOT/scripts/record_iteration.py" "$campaign" "$i" \
    "$before_stats" "$after_stats" "$(cat "$summary")" "$reject_this" >>"$LOG" || true
  python3 "$REPO_ROOT/scripts/auto_checkpoint.py" maybe \
    --campaign "$campaign" --iteration "$i" --reason "${final_reason:-}" \
    --summary-file "$summary" --raw-file "$rawfile" \
    --started-wall "$iter_start_epoch" --verified-before "$verified_before" \
    >>"$LOG" 2>&1 || true
  rm -f "$summary" "$prompt_file"
  printf '%s | iter=%s model_used=%s/%s attempts=%s/%s failovers=%s failover_reason=%s transient_retries=%s\n' \
    "$(date -Is)" "$i" "$final_provider" "$final_model" "$attempt" "$attempt_total" \
    "$((attempt - 1))" "${final_reason:-${last_failure_reason:-no}}" "$transient_used" >> "$RUNMETA"

  if [ "$pi_failed" -eq 1 ]; then
    python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" STATUS "BLOCKED"
    python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" BLOCKERS "$final_reason (cadena de $attempt_total modelo(s) agotada tras $transient_used reintentos transitorios; ver $LOG)"
    log "STOP: $final_reason. Cadena de modelos agotada ($attempt/$attempt_total). STATUS=BLOCKED. Estado guardado."
    break
  fi
  if [ "$attempt" -gt 1 ]; then
    log "MODELO: iter $i atendida por $final_provider/$final_model (intento $attempt/$attempt_total; failovers=$((attempt - 1)))"
  fi

  integrity_out="$(python3 "$REPO_ROOT/scripts/state_integrity.py" check "$campaign" 2>>"$LOG" || true)"
  if [ -n "$integrity_out" ]; then
    log "INTEGRIDAD: $integrity_out"
    status_after=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
    case "$status_after" in
      DONE*|BLOCKED*)
        python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" STATUS "RUNNING"
        log "INTEGRIDAD: estado reabierto a RUNNING para corregir antes de cerrar."
        ;;
    esac
  fi

  progress="$(python3 "$REPO_ROOT/scripts/progress_guard.py" "$campaign" "$before_stats" "$after_stats" "$reject_this" 2>>"$LOG" || true)"
  if [ -n "$progress" ]; then
    p_verdict=""; p_streak=""; p_phase=""
    read -r p_verdict p_streak p_phase <<< "$progress" || true
    case "${p_verdict:-}" in
      BLOCK)
        p_phase="${p_phase:-$(grep -m1 '^PHASE:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)}"
        block_no_progress
        break
        ;;
      PIVOT)
        p_phase="${p_phase:-$(grep -m1 '^PHASE:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)}"
        pv_msg=$(python3 "$REPO_ROOT/scripts/pivot_review.py" "$campaign" \
          --kind noprogress --subject "${p_phase:-—}" \
          --detail "${p_streak:-?} iteraciones sin VERIFIED" 2>>"$LOG")
        pv_rc=$?
        if [ "$pv_rc" -eq 0 ]; then
          log "NO-PROGRESO: pivot automático en vez de BLOCKED (${p_streak:-?} sin VERIFIED; $pv_msg)"
        else
          block_no_progress "pivot no disponible: ${pv_msg:-rc=$pv_rc}"
          break
        fi
        ;;
      WARN)
        log "NO-PROGRESO: ${p_streak:-?} iteraciones sin VERIFIED; la próxima iteración llevará revisión de cobertura obligatoria."
        ;;
    esac
  fi

  if [ "$reject_this" -eq 0 ]; then
    family_out="$(python3 "$REPO_ROOT/scripts/family_guard.py" "$campaign" 2>>"$LOG" || true)"
    if [ -n "$family_out" ]; then
      f_verdict=""; f_family=""; f_fails=""
      read -r f_verdict f_family f_fails <<< "$family_out" || true
      case "${f_verdict:-}" in
        PIVOT)
          open_iid=$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); from pathlib import Path; from campaign_lib import read_table; _, rows = read_table(Path(sys.argv[2]) / "INTENTS.md"); print(next((r[0] for r in rows if len(r) > 9 and r[1] == "OPEN" and r[9] == sys.argv[3]), ""))' "$REPO_ROOT/scripts" "$campaign" "$f_family" 2>>"$LOG" || true)
          if [ -n "$open_iid" ]; then
            python3 "$REPO_ROOT/scripts/campaign_state.py" --campaign "$campaign" intent drop "$open_iid" >>"$LOG" 2>&1 || \
              log "AVISO: pivot no pudo dropear $open_iid"
          fi
          pv_msg=$(python3 "$REPO_ROOT/scripts/pivot_review.py" "$campaign" \
            --kind family --subject "$f_family" \
            --detail "${f_fails:-?} fallos en familia" 2>>"$LOG")
          pv_rc=$?
          if [ "$pv_rc" -eq 0 ]; then
            log "FAMILIA: pivot automático en familia $f_family en vez de BLOCKED ($pv_msg)"
          else
            block_family_exhausted "pivot no disponible: ${pv_msg:-rc=$pv_rc}"
            break
          fi
          ;;
        BLOCK)
          block_family_exhausted
          break
          ;;
      esac
    fi
  fi

  if [ "${TALOS_JOBS_SUPERVISOR:-on}" = "on" ] && [ "$DRY_RUN" -eq 0 ]; then
    python3 "$REPO_ROOT/scripts/jobs.py" reconcile --campaign "$campaign" >>"$LOG" 2>&1 || \
      log "AVISO: falló reconcile de jobs (sigue el loop)"
  fi
  if [ "${TALOS_DECOY_GUARD:-warn}" != "off" ] && [ "$DRY_RUN" -eq 0 ]; then
    python3 "$REPO_ROOT/scripts/decoy_guard.py" check --campaign "$campaign" >>"$LOG" 2>&1 || \
      log "AVISO: decoy_guard falló (sigue)"
  fi

  pre_gate_status=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
  pre_gate_phase=$(grep -m1 '^PHASE:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
  run_recon_gate || true
  run_root_svc_gate || true
  run_proof_gate || true
  post_gate_status=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
  post_gate_phase=$(grep -m1 '^PHASE:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
  gr_rc=0
  python3 "$REPO_ROOT/scripts/gate_reopen_guard.py" post-gates \
    --campaign "$campaign" --pre-status "${pre_gate_status:-}" \
    --post-status "${post_gate_status:-}" --pre-phase "${pre_gate_phase:-}" \
    --post-phase "${post_gate_phase:-}" >>"$LOG" 2>&1 || gr_rc=$?
  if [ "$gr_rc" -eq 10 ]; then
    python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" STATUS "BLOCKED"
    python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" BLOCKERS "GATE_REOPEN_LOOP (reaperturas estériles sin VERIFIED nuevo)"
    log "GATE: bucle de reaperturas estériles sin VERIFIED nuevo; STATUS=BLOCKED (GATE_REOPEN_LOOP)."
    break
  elif [ "$gr_rc" -ne 0 ]; then
    log "AVISO: gate_reopen_guard.py devolvió rc=$gr_rc"
  fi
done

status=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
if [ "${status:-}" = "RUNNING" ] && [ "$rejects" -lt 3 ]; then
  : # el loop terminó por MAX_ITERS o STOP; no forzamos BLOCKED si hay STOP
  if [ ! -f "$campaign/STOP" ] && [ "$i" -gt "$MAX_ITERS" ]; then
    python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" STATUS "BLOCKED"
    python3 "$REPO_ROOT/scripts/state_set.py" "$campaign" BLOCKERS "BUDGET: MAX_ITERS=$MAX_ITERS"
    log "MAX_ITERS alcanzado; STATUS=BLOCKED (BUDGET)."
  fi
fi
status=$(grep -m1 '^STATUS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
if [ "${status:-}" = "BLOCKED" ]; then
  blockers=$(grep -m1 '^BLOCKERS:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
  next_step=$(grep -m1 '^NEXT:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs)
  log "BLOQUEADO: ${blockers:-—}"
  log "SIGUIENTE/PREGUNTA: ${next_step:-—}"
  log "Para responder: editá STATE.md (NEXT/BLOCKERS) y relanzá, o abrí Pi manual: talos --name $(basename "$campaign") --tui"
fi
log "=== fin $(date -Is) ==="
python3 "$REPO_ROOT/scripts/analyze.py" "$campaign" >/dev/null 2>&1 || true
log "análisis actualizado: $campaign/ANALYSIS.md (postmortem: $campaign/POSTMORTEM.md)"
