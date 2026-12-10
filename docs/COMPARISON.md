# How this relates to commercial agent-security platforms

Facts checked on **2026-12-07** from each vendor's own site and marketplace
listings. Prices and packaging change; re-check before quoting them anywhere.

The point of this page is not "we are better". It is to be precise about what each
product is, so that AgentWeir competes where it can actually win and does not
pretend to be something it is not.

## What they sell

| Product | Form | What it does | Public price signal | How you buy it |
|---|---|---|---|---|
| **Zenity** | SaaS console, agentless API/OAuth connectors to SaaS, cloud and endpoints | Discovers AI agents, scores configuration and exposure, enforces policy at runtime, detects threats ([platform](https://zenity.io/platform)) | AWS Marketplace: Observability $130 per resource per month; Runtime Protection $16 per million tokens per month ([listing](https://aws.amazon.com/marketplace)) | "Get a demo"; marketplace contract |
| **Clutch** | SaaS console; connectors to cloud, SaaS, on-prem, CI/CD, vaults | Non-human identities, AI agents and secrets mapped on an "Identity Lineage" graph; lifecycle, posture, detection, Zero Trust ([platform](https://www.clutch.security/platform)) | AWS Marketplace: $50,000 per 12-month Starter Pack; Microsoft Marketplace lists from $50,000/year | Demo; annual contract |
| **Entro** | SaaS console; 100+ integrations | NHI and secrets discovery, ownership, posture, NHIDR detection and response, agentic AI controls ([platform](https://entro.security/platform)) | Microsoft Marketplace: from $50,000/year; AWS: $50,000 per 12-month Starter Pack | Demo; annual contract. Product pages now carry the SailPoint brand. |
| **Reco** | SaaS console; 285+ app/agent integrations | Agent and SaaS inventory on the Reco Graph, least privilege, posture, runtime blocking ([platform](https://www.reco.ai/platform)) | AWS: Essential $18,000/year (3 integrations), Advanced $90,000/year ([listing](https://aws.amazon.com/marketplace/pp/prodview-hu5uzgbfbbeoc)) | Free 2-day "Agent360" assessment, then demo and contract |
| **Hush** | SaaS; identity provider and gateway for agents | Discovery, per-agent identity with a human owner, just-in-time access, audit trail ([platform](https://www.hush.security/platform)) | Free tier: scan up to 5 applications and secure up to 50 agents; paid tiers by quote | Self-serve free tier, then demo |
| **Asymptote Labs** | Open-source telemetry agent (Beacon, MIT) plus a managed enterprise platform | Captures agent runtime activity across 20+ agent harnesses, normalises it, detections and policy on top ([site](https://asymptotelabs.ai/), [pricing](https://asymptotelabs.ai/pricing)) | Community free forever; Enterprise custom | Open-source download, then demo for the managed platform |

Common shape: **a web application** you connect to your cloud/SaaS through
read-mostly APIs, an inventory that is the core value, a sales demo instead of a
price list, and an annual contract. The buyer is a CISO at a company large enough
to have one, and the unit of value is discovered assets or tokens processed.

## Where AgentWeir is weaker, plainly

- No connectors: no AWS, Okta, GitHub org, Salesforce or M365 inventory. It sees
  what runs under it, not what exists across a company.
- No SOC 2 or ISO attestation and no policy library. `docs/COMPLIANCE_MAPPING.md`
  maps our own claims and marks the gaps; it is not an audit.
- No team, no support line, no 24/7 detection, no brand, no security review, no
  certifications.
- One maintainer; the test surface is 760 checks (750 on Linux, plus the
  macOS seatbelt check), not a fleet.
- Kernel confinement on Linux x86_64, macOS arm64 and macOS Intel. Linux arm64
  is built but not run in CI. Windows is unsupported (WSL2 instructions, untested).

Anyone who needs the above should buy one of the products in the table. Saying so
is cheaper than losing a evaluation.

## Where it can win

1. **Proof instead of a dashboard.** The output is a hash-chained JSONL log, a
   signed checkpoint, and a report that prints its own limits. It can be verified
   offline, by a third party, with no account with us. That is a different product
   category from "visibility": it is an artifact you can hand to a client.
2. **Time to first answer.** `curl | sh` and about fifteen seconds to a blocked
   request, versus a connector deployment measured in hours or days.
3. **No data leaves the machine.** No telemetry, no cloud dependency, no account.
   That is the only option for air-gapped, regulated, or privacy-bound work, and it
   is the honest default for a solo developer in a low-bandwidth place.
4. **Enforcement at the process boundary.** A host allowlist plus, on Linux,
   user+network namespaces and on macOS a seatbelt profile, so a program that
   ignores proxy variables still cannot reach the network. Combined with the MCP relay's tool policy, the decision and
   the evidence come from the same place.
5. **Price and procurement.** Free to use inside any organisation under
   FSL-1.1-MIT, no card, no call.
6. **Being checkable.** Source, threat model, and every claim in the docs tied to a
   test. In a category selling trust, an auditable small tool can out-trust a
   brochure.

## What "beating them" has to mean at this size

Not "more features". A solo maintainer loses that race in a week. The winnable
axes are:

- **Be the neutral evidence format.** Publish the log schema and a second,
  independent verifier (there is already a Python re-verification of the chain).
  If other tools can read an AgentWeir log, its value grows with adoption instead
  of with our feature list.
- **Own the segment their sales motion cannot reach:** individual developers,
  small teams, air-gapped and privacy-first shops, and anyone who will not create
  a cloud account to find out what their agent did.
- **Publish findings, not brochures.** Audit popular open-source MCP servers and
  coding agents with this tool and publish what they ask for. That is content they
  cannot cheaply copy, because their motion is a gated demo.
- **Win the comparison a buyer actually runs:** "what did the agent do, can I prove
  it, what did it cost me". Fifteen seconds and zero dollars versus a five-figure
  contract is a real answer for a lot of teams, and an honest "not for you" for the
  rest.

## Sources

- Zenity platform and pricing: <https://zenity.io/platform>, AWS Marketplace listing
- Clutch: <https://www.clutch.security/platform>, AWS/Microsoft Marketplace listings
- Entro: <https://entro.security/platform>, Microsoft Marketplace listing
- Reco: <https://www.reco.ai/platform>, <https://aws.amazon.com/marketplace/pp/prodview-hu5uzgbfbbeoc>
- Hush: <https://www.hush.security/platform>, free-tier page
- Asymptote Labs: <https://asymptotelabs.ai/>, <https://asymptotelabs.ai/pricing>
