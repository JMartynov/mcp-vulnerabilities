import argparse
import json
import logging
import os
import sys
import re
from datetime import datetime
from urllib.parse import urlparse

from mcp_vulnerabilities.cvss import is_version_in_ranges
from mcp_vulnerabilities.site_builder import _compute_composite_risk

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

def parse_args():
    parser = argparse.ArgumentParser(description="Automated Daily Web Card & Advisory Parity Auditor")
    parser.add_argument("--catalog", default="docs/data/mcp_catalog_index.json")
    parser.add_argument("--shards-dir", default="docs/data/shards")
    parser.add_argument("--vulnerabilities", default="data/vulnerabilities")
    parser.add_argument("--report-dir", default="docs/reports/daily_audits")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--json", action="store_true")
    return parser.parse_args()

def is_valid_url(url):
    if not url:
        return True
    url = str(url).strip()
    for prefix, replacement in (
        ('github:', 'https://github.com/'),
        ('gitlab:', 'https://gitlab.com/'),
        ('bitbucket:', 'https://bitbucket.org/'),
        ('gist:', 'https://gist.github.com/'),
    ):
        if url.startswith(prefix):
            url = replacement + url[len(prefix):]
            break
    if url.startswith(('git+https://', 'git+http://')):
        url = url[4:]
    if url.startswith('git://github.com/'):
        url = 'https://github.com/' + url[len('git://github.com/'):]
    if url.startswith('git@github.com:'):
        url = 'https://github.com/' + url[len('git@github.com:'):]
    match = re.search(r'https?://[^\s]+', url)
    if match:
        url = match.group(0)
    elif not url.startswith(('http://', 'https://')) and '.' in url and ' ' not in url:
        url = 'https://' + url
    try:
        r = urlparse(url)
        return bool(r.scheme and r.netloc)
    except Exception:
        return False

def load_osv_data(vuln_dir):
    osv_data = {}
    if not os.path.exists(vuln_dir):
        return osv_data

    for f in (os.path.join(vuln_dir, x) for x in os.listdir(vuln_dir) if x.endswith(".json")):
        try:
            with open(f, 'r') as fp:
                adv = json.load(fp)
                for affected in adv.get("affected", []):
                    pkg = affected.get("package", {})
                    pkg_name = pkg.get("name")
                    if pkg_name:
                        ecosystem = pkg.get("ecosystem")
                        if pkg_name and ecosystem:
                            norm_name = (
                                re.sub(r"[-_.]+", "-", pkg_name.lower())
                                if ecosystem.lower() == "pypi"
                                else pkg_name.lower()
                            )
                            key = f"{ecosystem.lower()}:{norm_name}"
                            if key not in osv_data:
                                osv_data[key] = []
                            osv_data[key].append(adv)
        except Exception as e:
            logging.warning(f"Failed to load OSV {f}: {e}")
    return osv_data

def audit():
    args = parse_args()

    if not os.path.exists(args.catalog):
        logging.error(f"Catalog file not found: {args.catalog}")
        if args.strict:
            sys.exit(1)
        return

    with open(args.catalog, 'r') as f:
        catalog = json.load(f)

    osv_data = load_osv_data(args.vulnerabilities)

    discrepancies = []
    processed_shards = set()
    all_shards_in_dir = set(os.path.abspath(os.path.join(args.shards_dir, f)) for f in os.listdir(args.shards_dir) if f.endswith(".json")) if os.path.exists(args.shards_dir) else set()

    shard_cache = {}
    for item in catalog:
        pkg_name = item.get("package_name")
        shard_file = item.get("shard_file")

        # Data Sanity
        if not pkg_name:
            discrepancies.append(f"Item {item.get('id')} has empty package_name")

        for count_field in ["tools_count", "prompts_count", "resources_count", "vulnerable_versions_count", "total_versions_count"]:
            if item.get(count_field, 0) < 0:
                discrepancies.append(f"Item {pkg_name} has negative {count_field}")

        for url_field in ["repository_url", "homepage_url"]:
            if not is_valid_url(item.get(url_field)):
                discrepancies.append(f"Item {pkg_name} has invalid {url_field}: {item.get(url_field)}")

        shard_data = {}
        # Shard File Existence & Ingestion
        if not shard_file:
            discrepancies.append(f"Item {pkg_name} is missing shard_file reference")
        else:
            shard_path = os.path.join(args.shards_dir, shard_file)
            processed_shards.add(os.path.abspath(shard_path))

            if not os.path.exists(shard_path):
                discrepancies.append(f"Shard file missing for {pkg_name}: {shard_file}")
            else:
                try:
                    if shard_path not in shard_cache:
                        with open(shard_path, 'r') as sf:
                            shard_cache[shard_path] = json.load(sf)
                    shard_data = shard_cache[shard_path]
                    if pkg_name not in shard_data:
                        discrepancies.append(f"Package {pkg_name} not found in its referenced shard {shard_file}")
                except Exception as e:
                    discrepancies.append(f"Failed to read shard {shard_file}: {e}")

        pkg_entry = shard_data.get(pkg_name, {})
        versions = pkg_entry.get("versions", [])
        latest_version = item.get("latest_version") or pkg_entry.get("latest_version")

        # Advisory & CVE Posture Parity
        ecosystem = item.get("ecosystem")
        norm_pkg = (
            re.sub(r"[-_.]+", "-", (pkg_name or "").lower())
            if (ecosystem or "").lower() == "pypi"
            else (pkg_name or "").lower()
        )
        key = f"{(ecosystem or '').lower()}:{norm_pkg}"
        osv_advs = osv_data.get(key, [])

        expected_vulnerable = False
        if osv_advs:
            if not latest_version:
                expected_vulnerable = True
            else:
                affects_latest = False
                for adv in osv_advs:
                    for aff in adv.get("affected", []):
                        aff_pkg = aff.get("package", {})
                        aff_ecosystem = aff_pkg.get("ecosystem")
                        aff_name = aff_pkg.get("name") or ""
                        norm_aff_name = (
                            re.sub(r"[-_.]+", "-", aff_name.lower())
                            if (aff_ecosystem or ecosystem or "").lower() == "pypi"
                            else aff_name.lower()
                        )
                        if norm_aff_name != norm_pkg:
                            continue
                        if (
                            aff_ecosystem
                            and ecosystem
                            and aff_ecosystem.lower() != ecosystem.lower()
                        ):
                            continue
                        if is_version_in_ranges(
                            latest_version,
                            ranges=aff.get("ranges"),
                            versions=aff.get("versions"),
                        ):
                            affects_latest = True
                            break
                    if affects_latest:
                        break

                if affects_latest:
                    if not versions:
                        expected_vulnerable = True
                    else:
                        matching = next(
                            (v for v in versions if v.get("version") == latest_version),
                            None,
                        )
                        expected_vulnerable = matching is None or bool(matching.get("is_vulnerable"))

        is_vulnerable = item.get("is_vulnerable", False)
        if is_vulnerable != expected_vulnerable:
            if expected_vulnerable:
                discrepancies.append(f"Item {pkg_name} should be vulnerable according to OSV data")
            elif not osv_advs:
                discrepancies.append(f"Item {pkg_name} is marked vulnerable but has no matching OSV data")

        # Composite Risk Tier Verification
        expected_sev, expected_composite = _compute_composite_risk(
            item.get("static_risk_tier"),
            item.get("is_vulnerable", False),
            versions,
        )
        if item.get("highest_cve_severity") != expected_sev:
            discrepancies.append(f"Item {pkg_name} highest_cve_severity mismatch: expected {expected_sev}, got {item.get('highest_cve_severity')}")
        if item.get("composite_risk_tier") != expected_composite:
            discrepancies.append(f"Item {pkg_name} composite_risk_tier mismatch: expected {expected_composite}, got {item.get('composite_risk_tier')}")

    # Check for orphaned shards
    for sf in all_shards_in_dir:
        if os.path.abspath(sf) not in processed_shards:
            discrepancies.append(f"Orphaned shard file detected: {os.path.basename(sf)}")

    # Report Generation
    os.makedirs(args.report_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    summary = {
        "total_packages": len(catalog),
        "discrepancies_count": len(discrepancies),
        "discrepancies": discrepancies,
        "timestamp": timestamp
    }

    json_path = os.path.join(args.report_dir, "audit_latest.json")
    with open(json_path, 'w') as f:
        json.dump(summary, f, indent=2)

    md_path = os.path.join(args.report_dir, f"audit_{timestamp}.md")
    with open(md_path, 'w') as f:
        f.write("# Daily Web Card & Advisory Parity Audit Report\n\n")
        f.write(f"**Date:** {timestamp}\n")
        f.write(f"**Total Packages Audited:** {len(catalog)}\n")
        f.write(f"**Discrepancies Found:** {len(discrepancies)}\n\n")
        if discrepancies:
            f.write("## Discrepancies\n")
            for d in discrepancies:
                f.write(f"- {d}\n")
        else:
            f.write("## Status\nAll checks passed successfully.\n")

    if discrepancies:
        for d in discrepancies:
            logging.warning(d)
        if args.strict:
            logging.error("Strict mode enabled and discrepancies found. Exiting with 1.")
            sys.exit(1)
    else:
        logging.info("Audit passed with 0 discrepancies.")

if __name__ == "__main__":
    audit()
