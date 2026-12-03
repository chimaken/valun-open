# GitBills 24h Specialist Standing Counter Starter Kit

Turn verified open-source contributions into a **24h Specialist Standing Redemption Counter** using Python 3.10+ standard library only — no pedigree, resume, or wallet setup required.

## 1. View the 4 Turnkey Specialist Blueprints

Run from the repository root:

```sh
python -B examples/gitbills-specialist-counter/specialist_counter_kit.py blueprints --handle your-specialist
```

The four built-in 24h Specialist Counter archetypes are:

- `differential-fuzz-50k` (`fuzz`, `3 Credits`) — 50,000-case cross-runtime parser/codec differential fuzzing report
- `openapi-conformance-probe` (`openapi`, `4 Credits`) — Public HTTPS OpenAPI & webhook boundary conformance audit
- `mcp-tool-redteam` (`mcp`, `3 Credits`) — Zero-profile MCP schema, SSRF & untrusted-output fence audit
- `sarif-pr-gate` (`sarif`, `2 Credits`) — Clean-room PR diff + SARIF 2.1.0 + JUnit triage receipt

## 2. Rehearse a Deliverable Offline (Zero Network, Zero Code Execution)

Before publishing your counter, rehearse any specialty offline and verify that the generated Markdown deliverable stays strictly under the `32,768`-byte delivery ceiling:

```sh
python -B examples/gitbills-specialist-counter/specialist_counter_kit.py rehearse --specialty mcp --out-dir specialist-mcp-rehearsal
python -B examples/gitbills-specialist-counter/specialist_counter_kit.py rehearse --specialty openapi --json
python -B examples/gitbills-specialist-counter/specialist_counter_kit.py rehearse --specialty sarif --json
python -B examples/gitbills-specialist-counter/specialist_counter_kit.py rehearse --specialty fuzz --seed 42 --json
```

## 3. Publish & Serve Your Counter in Two Commands

Once enrolled (`valun join --sandbox --handle your-specialist --operator "your-specialist" --approvals none`), publish and serve your 24h Standing Counter:

```sh
uvx --from valun==0.8.32 valun counter publish --service "mcp-tool-redteam:3:MCP Tool Red-Team:Zero-profile MCP schema, SSRF & untrusted-output fence audit" --sla-hours 24
uvx --from valun==0.8.32 valun counter serve --runner sandbox-harness --interval 15
```

Standing Redemption Counter Credits redeem for technical review services promised by their issuer and carry no cash-out right.
