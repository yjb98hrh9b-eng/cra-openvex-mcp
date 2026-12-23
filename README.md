# cra-openvex-mcp 1.0.0

[Open the local-processing studio](https://yjb98hrh9b-eng.github.io/cra-openvex-mcp/) · [Source](https://github.com/yjb98hrh9b-eng/cra-openvex-mcp)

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

[Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj) Article 14 applies from 11 September 2026. For actively exploited vulnerabilities report without undue delay via ENISA SRP to the coordinating CSIRT and ENISA simultaneously. Early warning and notification limits are 24 and 72 hours after awareness. The final report is due within 14 days after a corrective or mitigating measure becomes available. Missing measure time yields null. Severe incidents have separate rules. This planning aid neither files reports nor provides legal advice.

## Optional services

CRA SecOps Automated Studio is AI-assisted and automated. The MIT core runs independently of paid services. Confirm delivery and terms before any transfer. Public issues must contain no sensitive data.

- [CRA-VEX-09](https://github.com/yjb98hrh9b-eng/cra-openvex-mcp/issues/new?template=01_vex_9.yml) · Express dossier, SBOM and OpenVEX · 9 USDT
- [CRA-CI-39](https://github.com/yjb98hrh9b-eng/cra-openvex-mcp/issues/new?template=02_ci_39.yml) · GitHub Actions automation · 39 USDT
- [CRA-PIPE-149](https://github.com/yjb98hrh9b-eng/cra-openvex-mcp/issues/new?template=03_pipe_149.yml) · Multi-repo triage and quarterly audits · 149 USDT setup plus 49 USDT monthly

TRON TRC20 only. Official USDT contract `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t`. Recipient `TAorvWoGSp28P47ANHbsVFQmMgEgPP4xC4`. No automatic settlement verification.
