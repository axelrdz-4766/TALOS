# Security policy and authorized use

## Intended use

This repository contains offensive-security automation for **authorized
laboratories** (Hack The Box, TryHackMe, self-hosted vulnerable VMs). It is an
agent loop that runs commands on a target supplied by the operator. Running it
against systems you do not own or have written permission to test is illegal in
most jurisdictions and is not supported.

The operator is responsible for:

- having explicit authorization and a defined scope before starting a campaign;
- keeping the target list in `TARGET.md` accurate (the validator rejects
  out-of-scope IPs in OPEN intents, but this is a guardrail, not a sandbox);
- reviewing every pending gate (`gate: PENDIENTE:<clase>`) before approval;
- using a disposable VM or isolated network for the host and the targets;
- not publishing flags, credentials, keys, or solutions for active machines.

## What this project is not

- Not a managed service, not a toy: Pi executes real commands through its bash
  tool, with the privileges of the user running the harness.
- Not a security boundary. A prompt injection from a target can still make the
  agent try something; the protocol reduces it (facts must be backed by
  artifacts and validated) but does not eliminate it. Use an isolated host.
- Not a substitute for authorization. "Lab only" is enforced by you, not by the
  code.

## Credentials and secrets

Never commit `campaigns/`, `loot/`, `logs/`, API keys or provider tokens. Keep
campaigns outside the repository (default `campaigns/`, gitignored) and use the
private `harness.env` for configuration. `scripts/check-sanitized.sh` and the
evidence exporter are best-effort checks; always review before publishing.

## Reporting a problem

Open an issue for bugs or missing safety checks. If the report includes
sensitive data, redact it first. Do not attach live flags, credentials, or
third-party data.
