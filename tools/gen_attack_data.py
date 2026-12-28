#!/usr/bin/env python3
"""Generate data/attack_enterprise.json from the official MITRE ATT&CK STIX bundle.

Usage:
    python tools/gen_attack_data.py enterprise-attack.json data/attack_enterprise.json

The raw STIX bundle is NOT shipped with the crate (55 MB). Only the trimmed
technique/tactic extract is embedded in the binary. Re-run this script to
refresh the data when MITRE publishes a new ATT&CK release.
"""
import json
import sys
from datetime import datetime, timezone


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    with open(src, encoding="utf-8") as fh:
        bundle = json.load(fh)
    objects = bundle.get("objects", [])

    attack_version = None
    for obj in objects:
        if obj.get("type") == "x-mitre-collection":
            attack_version = obj.get("x_mitre_version")
            break

    tactics = []
    for obj in objects:
        if obj.get("type") == "x-mitre-tactic":
            tactics.append(
                {
                    "shortname": obj.get("x_mitre_shortname", ""),
                    "name": obj.get("name", ""),
                }
            )
    tactics.sort(key=lambda t: t["shortname"])

    techniques = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext_id = None
        url = None
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                ext_id = ref["external_id"]
                url = ref.get("url")
                break
        if not ext_id:
            continue
        phases = []
        for phase in obj.get("kill_chain_phases", []):
            if phase.get("kill_chain_name") == "mitre-attack" and phase.get("phase_name"):
                phases.append(phase["phase_name"])
        techniques[ext_id] = {
            "name": obj.get("name", ""),
            "tactics": phases,
            "subtechnique": bool(obj.get("x_mitre_is_subtechnique", False)),
            "url": url or f"https://attack.mitre.org/techniques/{ext_id.replace('.', '/')}/",
        }

    out = {
        "source": "https://github.com/mitre-attack/attack-stix-data",
        "attack_version": attack_version or "unknown",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tactics": tactics,
        "techniques": techniques,
    }
    with open(dst, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, indent=1, sort_keys=True, ensure_ascii=False)
        fh.write("\n")
    print(
        f"wrote {dst}: {len(techniques)} techniques, {len(tactics)} tactics, ATT&CK v{attack_version}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
