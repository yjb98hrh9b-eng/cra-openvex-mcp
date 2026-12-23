---
name: cra-sbom-openvex
description: Draft CycloneDX 1.5 inventories, OpenVEX 0.2.0 statements and CRA Article 14 active exploitation reporting checklists offline.
---

Run `cra-openvex-mcp --generate-sbom requirements.txt` in the project directory.
Compare saved inventories with `cra-openvex-mcp --diff-sbom old.json new.json`.
Use `cra-openvex-mcp --generate-openvex Demo CVE-2026-1234 under_investigation` while evidence is pending.
For confirmed active exploitation run `cra-openvex-mcp --cra-timeline Demo CVE-2026-1234 2026-12-01T10:00:00Z`.
Supply `--measure-available-utc` with the actual measure timestamp for the final deadline.

For MCP launch `cra-openvex-mcp` over stdio, initialize, send notifications/initialized and inspect tools/list.
Call generate_cyclonedx_sbom with inline manifest_path_or_text, diff_sbom_components with two JSON strings,
generate_openvex_statement with reviewed status and build_cra_art14_dossier with confirmed times.
Never infer active exploitation from a dependency match. Verify versions against release evidence.
Review author, affected products, user actions and statutory scope with the responsible manufacturer. No filing is automatic.
