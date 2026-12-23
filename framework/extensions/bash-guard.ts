/**
 * TALOS timeout guard for Pi.
 *
 * Loaded explicitly with `pi --extension framework/extensions/bash-guard.ts`.
 * - Hard-caps every bash tool call (default 180 s) and clamps it to the time
 *   remaining in the iteration (default budget 900 s, reserve 60 s).
 * - Blocks root-wide `find /` / `grep -R /` searches that stall iterations.
 *
 * Env:
 *   TALOS_BASH_TIMEOUT   per-command cap in seconds (default 180)
 *   TALOS_ITER_TIMEOUT   iteration budget in seconds (default 900)
 *   TALOS_TOOL_RESERVE   grace seconds to finish/write state (default 60)
 */
import { isToolCallEventType, type ExtensionAPI } from "@earendil-works/pi-coding-agent";

const envNumber = (name: string, fallback: number): number => {
  const parsed = Number(process.env[name]);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
};

const BASH_TIMEOUT = envNumber("TALOS_BASH_TIMEOUT", 180);
const ITER_TIMEOUT = envNumber("TALOS_ITER_TIMEOUT", 900);
const TOOL_RESERVE = envNumber("TALOS_TOOL_RESERVE", 60);
const STARTED_AT = Date.now();

const ROOT_FIND = /\bfind\s+["']?\/(?:\s|["']|$)/;
const ROOT_GREP =
  /\bgrep\b[^|;&\n]*\s-[A-Za-z]*[rR][A-Za-z]*[^|;&\n]*\s+["']?\/(?:\s|["']|$)/;

export default function (pi: ExtensionAPI) {
  pi.on("tool_call", async (event) => {
    if (!isToolCallEventType("bash", event)) {
      return;
    }

    const command = String(event.input.command ?? "");

    if (ROOT_FIND.test(command) || ROOT_GREP.test(command)) {
      return {
        block: true,
        reason:
          "Bloqueado por el guard de TALOS: no ejecutes find/grep sobre la raíz `/`. " +
          "Acotá la búsqueda a /usr/share/exploitdb, ~/wordlists o la carpeta de la caja. " +
          "Para exploits usá `searchsploit -j <EDB-ID>` (ruta) o `exploit-fetch get <EDB-ID>` " +
          "(copia a notes/exploits/).",
      };
    }

    const elapsed = (Date.now() - STARTED_AT) / 1000;
    const remaining = ITER_TIMEOUT - elapsed;
    if (remaining <= TOOL_RESERVE) {
      return {
        block: true,
        reason:
          `Presupuesto de iteración casi agotado (${elapsed.toFixed(0)}s de ${ITER_TIMEOUT}s). ` +
          "No ejecutes más comandos: actualizá el estado con lo que tengas, completá POSTMORTEM " +
          "si corresponde y emití el bloque final.",
      };
    }

    const cap = Math.max(1, Math.min(BASH_TIMEOUT, remaining - TOOL_RESERVE));
    const requested =
      typeof event.input.timeout === "number" && event.input.timeout > 0
        ? event.input.timeout
        : cap;
    event.input.timeout = Math.max(1, Math.min(requested, cap));
  });
}
