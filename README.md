# cra-openvex-mcp 1.0.0

Generate a CycloneDX SBOM and OpenVEX draft locally and calculate Article 14 reporting dates.

[Technical documentation](https://yjb98hrh9b-eng.github.io/cra-openvex-mcp/) · [MIT license](LICENSE)

> MIT open-source technical documentation and offline demo only. This GitHub Pages site does not host a storefront, process orders, or facilitate payments. AI-assisted automated engineering workflow.

Python 3.10+ · MIT · zero runtime dependencies. Run from source or install with `python3 -m pip install .` for the `cra-openvex-mcp` command.

~~~sh
python3 cra_openvex_mcp.py --self-test
python3 cra_openvex_mcp.py --generate-sbom pyproject.toml > current.json
python3 cra_openvex_mcp.py --generate-sbom 'example==1.0' > old.json
python3 cra_openvex_mcp.py --diff-sbom old.json current.json
python3 cra_openvex_mcp.py --generate-openvex 'Demo 1' CVE-2026-1234 under_investigation
python3 cra_openvex_mcp.py --cra-timeline Demo CVE-2026-1234 2026-12-01T00:00:00Z --measure-available-utc 2026-12-05T00:00:00Z
python3 -m unittest discover -v
~~~

## MCP stdio

~~~json
{"mcpServers":{"cra":{"command":"cra-openvex-mcp","args":[]}}}
~~~

Use a trusted local client with restricted filesystem access. Manifest paths are read with server permissions. Newline-delimited JSON-RPC 2.0 supports initialize, notifications/initialized, ping, tools/list and tools/call. See [Agent Skill](skills/cra-sbom-openvex/SKILL.md).

- **generate_cyclonedx_sbom** accepts package.json, simple requirements.txt or static PEP 621 dependencies. Python 3.10 supports simple literal arrays only. Direct declarations include npm dev dependencies. Environment markers are ignored. Ranges remain properties. Check for private URLs before sharing. No lockfile resolution or vulnerability scan.
- **diff_sbom_components** compares top-level component version sets across two JSON strings.
- **generate_openvex_statement** accepts fixed, under_investigation, affected with `--action-statement`, or not_affected with `--justification` such as component_not_present. Verify evidence, product identifier and author before publication.
- **build_cra_art14_dossier** assumes active exploitation by default. Supply member_states as a list and times with UTC offsets. False suppresses deadlines.

[Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj) (Cyber Resilience Act): **Article 14 reporting obligations apply since 11 September 2026**; main product conformity obligations apply from **11 December 2027**. Two distinct Article 14 tracks apply via ENISA SRP to the coordinating CSIRT and ENISA simultaneously:
- **Actively exploited vulnerabilities (Art. 14(1)–(2)):** `24h` early warning + `72h` notification from awareness; **`14-day` final report** after a corrective or mitigating measure becomes available (missing timestamp yields `null`).
- **Severe incidents impacting product security (Art. 14(3)–(4)):** `24h` early warning + `72h` notification from awareness; **`1-month` final report from the `72h` notification** (distinct from vulnerability tracking; not computed by this helper).

Direct-manifest CycloneDX 1.5 output does **NOT** resolve transitive lockfiles or perform vulnerability scanning. This planning aid neither submits filings to ENISA SRP / CSIRTs nor constitutes **CRA conformity assessment, CE marking, ENISA approval, legal compliance certification, or legal advice**.

---

## Managed 24h Batch Audits & Commercial Integration (AutoOps Studio)

Need a turnkey 24-hour batch run, custom automation adapter, or zero-macro Excel deliverable built on top of this MIT tool?

**EU CRA OpenVEX & SBOM Technical Triage Pack**

| Fixed-Price Package | Included Deliverable (24h turnaround) |
|---|---|
| **Tier 1 — Express Draft ($29 / 24h)** | CycloneDX 1.5 manifest export & OpenVEX draft template for 1 repository manifest. |
| **Tier 2 — Repo Triage ($49 / 24h)** | Up to 3 repositories structured with OpenVEX drafts + CRA Article 14 timeline checklist. |
| **Tier 3 — Full Pack ($129 / 24h)** | Multi-repo OpenVEX/SBOM evidence bundle + zero-macro `.xlsx` vulnerability status register. |

- **How ordering works (no upfront risk to either side):**
  1. Open a structured **[24h Commercial Service Request](https://github.com/yjb98hrh9b-eng/cra-openvex-mcp/issues/new?template=commercial_service_request.yml)** or email **`24vivo@proton.me`** (`Subject: cra-openvex-mcp — Tier`).
  2. Receive written scope confirmation + a locked invoice reference (`A-ORD-...`) supporting **`USDT (TRC20)`** directly or multi-chain **`USDC` (Base / Solana / Arbitrum / Polygon / Ethereum), `BTC`, `ETH`, `SOL`** via non-custodial settlement.
  3. **Custom production starts only after written scope agreement and verified prepayment.**
- **Disclosure:** AutoOps Studio is an async-only, AI-assisted engineering studio delivering deterministic, test-verified outputs (no voice/video calls; no legal/regulatory certification).

### Instant 1-Click Multi-Chain Checkout (Non-Custodial — ATLOS)

Pay directly in **`USDT` / `USDC` / `DAI` / `PYUSD` / `ETH` / `BNB`** (Ethereum, Base, Arbitrum, Polygon, BNB Smart Chain, and TRON where enabled — zero custodial account, direct non-custodial smart-contract checkout via ATLOS):

- **[Buy Ready-Made Pro Pack — $19 USD](https://atlos.io/payment/l8DStSFDkqNHIg)** (`A-SKU-SHEETFORGE-19`): EU CRA OpenVEX & SBOM Ready-Made Zero-Macro Triage Workbook Pack.
- **[Prepay 24h Managed Batch Audit / Custom Integration — $49 USD](https://atlos.io/payment/PJG7iyBjpEWLhE)** (`A-SKU-BATCH-49`): Confirm dataset/scope first via [Commercial Issue Form](https://github.com/yjb98hrh9b-eng/cra-openvex-mcp/issues/new?template=commercial_service_request.yml) or `24vivo@proton.me` before custom production starts.
- After checkout completes, email your ATLOS Order/Tx reference to **`24vivo@proton.me`** (`Subject: A-SKU-SHEETFORGE-19 Delivery`) for instant pack fulfillment.
