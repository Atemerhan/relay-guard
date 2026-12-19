# Relay Guard — Engineer / PM / Vision Review (2026-12-19, via Antigravity Claude Opus 5.5)

## Core flaw found
`instruction_source` is caller-reported. The hijacked planner labels its own calls Source.USER.
Fix: guard assigns provenance itself via `guard.ingest(text, source)`; taint tracking on argument values.

## Engineer: production-grade
- Provenance tracked outside the model (CaMeL/FIDES pattern): privileged planner + quarantined reader returning typed values only.
- Enforce in transport: MCP proxy in front of real servers, agent cannot skip it.
- Policy as signed, versioned data; tool manifests declare side-effect class, recipient args, reversibility.
- Regex = signal, not barrier. Guarantee = provenance + capability rules.
- Short-lived single-use capability tokens per approval.
- Fail closed, <5ms p99, hash-chained append-only audit log.
- Confirmation UI shows real args + provenance, rate-limited vs approval fatigue.
- Adversarial eval: AgentDojo/InjecAgent, publish ASR + utility together.

## PM: wedge
- Who pays: teams shipping agents acting on outside content (blocked by security review/procurement); later CISO/platform teams. Indie devs free = distribution.
- Wedge: "Drop-in MCP firewall: one line of config, your agent can't be talked into sending, paying or deleting."
- agent-relay is native beachhead: agent-to-agent answers are maximally untrusted content.
- v1 (~6 weeks): MCP proxy (pip/npx), auto tool manifests from schemas, provenance labels, local audit + "why blocked" viewer, public AgentDojo score.
- Not v1: dashboards, SSO, ML classifiers, multi-tenant cloud.
- Pricing: OSS core; hosted policy/audit per agent/month; enterprise signed audit/compliance (EU AI Act, SOC 2).
- Metrics: installs, gated calls, false-block <2%, override rate.

## Vision (2030)
- Agent economy needs identity, delegated authority, provenance, liability — TLS+OAuth+card networks for agents.
- Relay Guard = layer 2+3: policy decision point for agent actions. Okta + Stripe Radar for agents. Signed authorization receipt per consequential action.
- Compounding asset: cross-agent attack dataset → detection, risk scores, insurance underwriting.
- Guard + Relay = trust graph (reputation for agents/content), network effect single-agent vendors lack.
- Risk: model providers/MCP spec absorb basics. Defense: neutral cross-vendor layer, own receipts/audit standard.

## This week (before Dec 25)
1. Fix trust-root: guard.ingest provenance + taint; test hijacked planner claiming Source.USER.
2. Benchmark subset 100+ cases, report ASR + benign completion honestly.
3. 50-line MCP proxy prototype in agent-relay + 60s demo video.
