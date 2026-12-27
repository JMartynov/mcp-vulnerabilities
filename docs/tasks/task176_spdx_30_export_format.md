# Task 176: SPDX 3.0 Export Format

**Status:** Done  
**Priority:** LOW  
**Source:** [`docs/audit/CUMULATIVE_COMPETITIVE_GAP_ANALYSIS_AND_ROADMAP.md`](../audit/CUMULATIVE_COMPETITIVE_GAP_ANALYSIS_AND_ROADMAP.md) (L52 — relying solely on CycloneDX limits integration with SPDX-exclusive enterprise systems)

> **Discrepancy Note (`Task 33`):** GitHub Project #4 card `Task 33` and [`docs/tasks/README.md`](README.md) previously claimed *"CycloneDX 1.6 & SPDX 3.0 AI-BOM Exporter"*, but `src/mcp_vulnerabilities/sbom/` currently contains only `cyclonedx.py` (plus `__init__.py` and `models.py`). There is no SPDX 3.0 exporter implementation in the codebase. This task tracks the actual implementation of SPDX 3.0 export.

---

## 1. Purpose

Add a standards-compliant SPDX 3.0 (JSON-LD) AI-BOM/SBOM exporter alongside the existing CycloneDX 1.6 exporter so enterprise compliance, legal, and supply-chain pipelines that standardize on SPDX 3.0 can ingest MCP servers, canonical toolset hashes, package PURLs, and linked vulnerability/VEX relationships.

## 2. Scope / Target Files

- `src/mcp_vulnerabilities/sbom/spdx.py` *(new)* — Deterministic SPDX 3.0 JSON-LD document generator modeling `SpdxDocument`, `software_Package`, `ai_AIPackage` (where applicable), `security_Vulnerability`, and `security_VexAffectedVulnAssessmentRelationship` / fixed/not-affected relationships.
- `src/mcp_vulnerabilities/sbom/__init__.py` & `src/mcp_vulnerabilities/sbom/models.py` — Export `SpdxExporter` (or matching helper API) alongside `cyclonedx.py`.
- `src/mcp_vulnerabilities/cli/parser.py` & SBOM CLI handler — Support `--format spdx` / `--format spdx-3.0` (while preserving `--format cyclonedx` default behavior).
- `tests/test_spdx_exporter.py` *(new)* — Unit/ATDD tests verifying SPDX 3.0 JSON-LD structure, `@context`, `@graph`, deterministic IDs/ordering, canonical tool hash metadata, and vulnerability/VEX mappings.

## 3. ATDD Acceptance Criteria Checklist

- [x] `src/mcp_vulnerabilities/sbom/spdx.py` generates valid SPDX 3.0 JSON-LD (`@context`, `@graph`) containing `SpdxDocument`, `CreationInfo`, `software_Package` entries with PURLs/versions, and MCP canonical toolset hash annotations. *(Verified in `tests/test_spdx_exporter.py`)*
- [x] Known OSV vulnerabilities matching audited servers are emitted with accurate `security_Vulnerability` elements and VEX assessment relationships (`affected`, `fixed`, or `under_investigation`). *(Verified in `tests/test_spdx_exporter.py`)*
- [x] Repeated exports for identical input produce deterministic byte-for-byte output (stable ordering and IDs given a fixed timestamp/namespace). *(Verified in `tests/test_spdx_exporter.py`)*
- [x] CLI exposes `--format spdx` / `--format spdx-3.0` without breaking existing CycloneDX 1.6 output (`cyclonedx.py`). *(Verified in `tests/test_spdx_exporter.py`)*
- [x] `ruff check src/` and `pytest tests/test_spdx_exporter.py` pass with 0 errors. *(23 passed; `ruff check src/` & test file passed)*
