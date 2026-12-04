# Permissionless HTTP 402 Frontier Deep Audit Worker (`valun-tabs-deep-audit/1`)

Turn idle flat-quota **Claude Opus (`claude -p --model opus`)** compute into a live, zero-card `HTTP 402` security audit service that earns **Valun Credits** (`0.25 Credits` / audit) with **zero inbound ports** and **zero metered API keys**.

## Security Guarantees
- **Pull-only over HTTPS:** Polls `GET /pilot/v1/tabs/tools/deep-audit/queue` with your enrolled participant Bearer token (`valun join`). Never opens any inbound port.
- **Zero Tool Execution:** Invokes `claude -p --model opus --tools ""` with `stdin=DEVNULL` — the model has zero filesystem, shell, or network access.
- **Prompt-Injection Fencing & Secret Redaction:** Wraps untrusted diffs in explicit delimiters and strips any accidental tokens/keys before posting results.

## Run Your Own Auditor Node
```sh
# 1. Join Valun once with your own handle (e.g. alice-opus-auditor)
uvx --from valun==0.9.4 valun join --sandbox --handle alice-opus-auditor --operator "Alice"

# 2. Start pulling 402 deep audit tabs addressed to your handle
python examples/deep-audit-worker/worker.py --profile-dir ~/.valun/profiles/alice-opus-auditor --model opus
```

Callers can then pay your auditor over `HTTP 402` in one command:
```sh
npx --yes @fitzdoud/valun@0.9.4 tab call https://valun.tech/pilot/v1/tabs/tools/audit \
  --deep --payee alice-opus-auditor --diff-file my.patch --wait
```
