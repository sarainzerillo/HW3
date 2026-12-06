import csv
import json
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from pathlib import Path
from collections import defaultdict


# ============================================================
# PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent

NETWORK_FILE = BASE_DIR / "network.json"
CAPEC_FILE = BASE_DIR / "data" / "capec.xml"
ATTACK_FILE = BASE_DIR / "data" / "enterprise-attack.json"

OUTPUT_DIR = BASE_DIR / "output"
MAPPING_CSV = OUTPUT_DIR / "mapping.csv"
HEATMAP_FILE = OUTPUT_DIR / "attack_tactic_heatmap.png"


# ============================================================
# STRIDE MAPPING RULE
# ============================================================
#
# STRIDE tags are assigned according to the ATT&CK tactic.
# A technique can receive more than one STRIDE category.
#
# This is a high-level classification rule: it associates the
# objective represented by an ATT&CK tactic with the STRIDE
# security property it most directly threatens.
#
# It is not a claim that every technique in a tactic has
# exactly the same effects.
# ============================================================

TACTIC_TO_STRIDE = {
    "reconnaissance": ["Information Disclosure"],
    "resource-development": ["Tampering"],
    "initial-access": ["Spoofing", "Tampering"],
    "execution": ["Tampering"],
    "persistence": ["Tampering"],
    "privilege-escalation": ["Elevation of Privilege"],
    "stealth": ["Tampering"],
    "defense-impairment": ["Tampering"],
    "defense-evasion": ["Tampering"],
    "credential-access": ["Spoofing", "Information Disclosure"],
    "discovery": ["Information Disclosure"],
    "lateral-movement": ["Spoofing"],
    "collection": ["Information Disclosure"],
    "command-and-control": ["Information Disclosure"],
    "exfiltration": ["Information Disclosure"],
    "impact": ["Denial of Service", "Tampering"]
}


# ATT&CK tactic ordering for the heatmap.
TACTIC_ORDER = [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "stealth",
    "defense-impairment",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact"
]


# ============================================================
# 1. LOAD CVEs FROM NETWORK
# ============================================================

def load_cves():

    with open(NETWORK_FILE, "r", encoding="utf-8") as file:
        data = json.load(file)

    cves = set()

    for host in data["network"]["hosts"]:

        for vulnerability in host.get("vulnerabilities", []):

            cve = vulnerability.get("cve")

            if cve:
                cves.add(cve)

    return sorted(cves)


# ============================================================
# 2. CVE -> CWE (NVD)
# ============================================================

def fetch_cwe_from_nvd(cves):

    base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    params = {
        "cveIds": ",".join(cves)
    }

    url = base_url + "?" + urllib.parse.urlencode(params)

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "HW3-Threat-Mapper"}
    )

    with urllib.request.urlopen(request, timeout=60) as response:
        data = json.loads(response.read().decode("utf-8"))

    results = {}

    for vulnerability in data.get("vulnerabilities", []):

        cve_data = vulnerability["cve"]
        cve_id = cve_data["id"]

        cwes = set()
        classifications = set()

        for weakness in cve_data.get("weaknesses", []):

            for description in weakness.get("description", []):

                value = description["value"]

                if value.startswith("CWE-") and value[4:].isdigit():
                    cwes.add(value)
                else:
                    classifications.add(value)

        results[cve_id] = {
            "cwes": sorted(cwes),
            "nvd_classifications": sorted(classifications)
        }

    # Explicitly preserve CVEs not returned by NVD.
    for cve in cves:

        results.setdefault(cve, {
            "cwes": [],
            "nvd_classifications": ["NVD record not returned"]
        })

    return results


# ============================================================
# 3. CWE -> CAPEC
# ============================================================

def load_capec_mapping():

    namespace = {
        "capec": "http://capec.mitre.org/capec-3"
    }

    root = ET.parse(CAPEC_FILE).getroot()

    patterns = root.find(
        "capec:Attack_Patterns",
        namespace
    )

    mapping = {}

    for pattern in patterns.findall(
        "capec:Attack_Pattern",
        namespace
    ):

        capec_id = pattern.attrib["ID"]
        capec_name = pattern.attrib["Name"]

        # ----------------------------------------------------
        # Extract ATT&CK techniques associated with CAPEC.
        # ----------------------------------------------------

        attack_techniques = []

        taxonomy_mappings = pattern.find(
            "capec:Taxonomy_Mappings",
            namespace
        )

        if taxonomy_mappings is not None:

            for taxonomy in taxonomy_mappings.findall(
                "capec:Taxonomy_Mapping",
                namespace
            ):

                if taxonomy.attrib.get("Taxonomy_Name") != "ATTACK":
                    continue

                entry_id = taxonomy.findtext(
                    "capec:Entry_ID",
                    namespaces=namespace
                )

                entry_name = taxonomy.findtext(
                    "capec:Entry_Name",
                    namespaces=namespace
                )

                if entry_id:

                    technique_id = entry_id

                    if not technique_id.startswith("T"):
                        technique_id = "T" + technique_id

                    attack_techniques.append({
                        "technique_id": technique_id,
                        "name": entry_name
                    })

        # ----------------------------------------------------
        # Extract CWE references associated with CAPEC.
        # ----------------------------------------------------

        related = pattern.find(
            "capec:Related_Weaknesses",
            namespace
        )

        if related is None:
            continue

        for weakness in related.findall(
            "capec:Related_Weakness",
            namespace
        ):

            cwe_number = weakness.attrib.get("CWE_ID")

            if cwe_number is None:
                continue

            cwe_id = f"CWE-{cwe_number}"

            mapping.setdefault(cwe_id, []).append({
                "capec_id": f"CAPEC-{capec_id}",
                "name": capec_name,
                "attack_techniques": attack_techniques
            })

    return mapping


# ============================================================
# 4. LOAD ATT&CK TECHNIQUES AND TACTICS
# ============================================================


def load_attack_techniques():

    with open(ATTACK_FILE, "r", encoding="utf-8") as file:
        data = json.load(file)

    active_techniques = {}
    revoked_techniques = {}

    for obj in data["objects"]:

        if obj.get("type") != "attack-pattern":
            continue

        technique_id = None

        for reference in obj.get("external_references", []):

            if reference.get("source_name") == "mitre-attack":
                technique_id = reference.get("external_id")
                break

        if not technique_id:
            continue

        tactics = []

        for phase in obj.get("kill_chain_phases", []):

            if phase.get("kill_chain_name") == "mitre-attack":

                tactic = phase.get("phase_name")

                if tactic:
                    tactics.append(tactic)

        technique_data = {
            "name": obj["name"],
            "tactics": sorted(set(tactics)),
            "stix_id": obj["id"]
        }

        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            revoked_techniques[technique_id] = technique_data
        else:
            active_techniques[technique_id] = technique_data

    return active_techniques, revoked_techniques



# ============================================================
# 5. MAP ONE CVE THROUGH THE COMPLETE CHAIN
# ============================================================

def map_cve(
    cve,
    cwe_data,
    capec_mapping,
    attack_techniques,
    revoked_techniques
):

    cwes = cwe_data["cwes"]

    # No CWE assigned by NVD.
    if not cwes:

        classifications = cwe_data["nvd_classifications"]

        return [{
            "cwe": "",
            "capec_id": "",
            "capec_name": "",
            "technique_id": "",
            "technique_name": "",
            "tactics": [],
            "stride": [],
            "status": "UNMAPPED",
            "reason": (
                "No CWE classification available from NVD: "
                + ", ".join(classifications)
            )
        }]

    results = []

    for cwe in cwes:

        capecs = capec_mapping.get(cwe, [])

        # CWE exists but no CAPEC cross-reference.
        if not capecs:

            results.append({
                "cwe": cwe,
                "capec_id": "",
                "capec_name": "",
                "technique_id": "",
                "technique_name": "",
                "tactics": [],
                "stride": [],
                "status": "UNMAPPED",
                "reason": "No CAPEC pattern references this CWE"
            })

            continue

        for capec in capecs:

            techniques = capec["attack_techniques"]

            # CAPEC exists but has no ATT&CK reference.
            if not techniques:

                results.append({
                    "cwe": cwe,
                    "capec_id": capec["capec_id"],
                    "capec_name": capec["name"],
                    "technique_id": "",
                    "technique_name": "",
                    "tactics": [],
                    "stride": [],
                    "status": "UNMAPPED",
                    "reason": "CAPEC has no ATT&CK technique reference"
                })

                continue

            for technique in techniques:

                technique_id = technique["technique_id"]

                attack_data = attack_techniques.get(technique_id)

        

                #   Check whether the technique exists but has been revoked.
                if attack_data is None:

                    if technique_id in revoked_techniques:

                        revoked_data = revoked_techniques[technique_id]

                        results.append({
                            "cwe": cwe,
                            "capec_id": capec["capec_id"],
                            "capec_name": capec["name"],
                            "technique_id": technique_id,
                            "technique_name": revoked_data["name"],
                            "tactics": revoked_data["tactics"],
                            "stride": [],
                            "status": "REVOKED",
                            "reason": "ATT&CK technique is revoked or deprecated"
                        })

                    else:

                        results.append({
                            "cwe": cwe,
                            "capec_id": capec["capec_id"],
                            "capec_name": capec["name"],
                            "technique_id": technique_id,
                            "technique_name": technique.get("name", ""),
                            "tactics": [],
                            "stride": [],
                            "status": "UNMAPPED",
                            "reason": "ATT&CK technique not found in selected bundle"
                        })

                    continue

                tactics = attack_data["tactics"]

                stride_tags = set()

                for tactic in tactics:

                    stride_tags.update(
                        TACTIC_TO_STRIDE.get(tactic, [])
                    )

                results.append({
                    "cwe": cwe,
                    "capec_id": capec["capec_id"],
                    "capec_name": capec["name"],
                    "technique_id": technique_id,
                    "technique_name": attack_data["name"],
                    "tactics": tactics,
                    "stride": sorted(stride_tags),
                    "status": "MAPPED",
                    "reason": ""
                })

    return results


# ============================================================
# 6. BUILD MAPPING TABLE FOR ALL HOSTS AND CVEs
# ============================================================

def build_mapping_table(
    network_data,
    cwe_mapping,
    capec_mapping,
    attack_techniques,
    revoked_techniques
):

    rows = []

    for host in network_data["network"]["hosts"]:

        for vulnerability in host.get("vulnerabilities", []):

            cve = vulnerability.get("cve")

            if not cve:
                continue

            cwe_data = cwe_mapping.get(cve, {
                "cwes": [],
                "nvd_classifications": ["NVD record not returned"]
            })

            chains = map_cve(
                cve,
                cwe_data,
                capec_mapping,
                attack_techniques,
                revoked_techniques
            )

            for chain in chains:

                rows.append({
                    "host_id": host["id"],
                    "host_name": host["name"],
                    "cve": cve,
                    "cwe": chain["cwe"],
                    "capec_id": chain["capec_id"],
                    "capec_name": chain["capec_name"],
                    "technique_id": chain["technique_id"],
                    "technique_name": chain["technique_name"],
                    "tactics": "; ".join(chain["tactics"]),
                    "stride": "; ".join(chain["stride"]),
                    "status": chain["status"],
                    "reason": chain["reason"]
                })

    return rows


# ============================================================
# 7. SAVE CSV
# ============================================================

def save_mapping_csv(rows):

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    columns = [
        "host_id",
        "host_name",
        "cve",
        "cwe",
        "capec_id",
        "capec_name",
        "technique_id",
        "technique_name",
        "tactics",
        "stride",
        "status",
        "reason"
    ]

    with open(
        MAPPING_CSV,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=columns
        )

        writer.writeheader()
        writer.writerows(rows)


# ============================================================
# 8. CVE MAPPING STATISTICS
# ============================================================

def print_mapping_statistics(rows, cves):

    mapped_cves = {
        row["cve"]
        for row in rows
        if row["status"] == "MAPPED"
    }

    revoked_cves = {
        row["cve"]
        for row in rows
        if row["status"] == "REVOKED"
    }

    all_cves = set(cves)

    revoked_only_cves = revoked_cves - mapped_cves

    unmapped_cves = all_cves - mapped_cves - revoked_only_cves

    

    print("\n========== MAPPING STATISTICS ==========")
    print("Total CVEs:", len(all_cves))
    print("Successfully mapped:", len(mapped_cves))
    print("Revoked-only:", len(revoked_only_cves))
    print("Unmapped:", len(unmapped_cves))

    coverage = len(mapped_cves) / len(all_cves) * 100

    print(f"Mapping coverage: {coverage:.1f}%")

    print("\nUnmapped CVEs:")

    for cve in sorted(unmapped_cves):

        reasons = sorted({
            row["reason"]
            for row in rows
            if row["cve"] == cve and row["status"] == "UNMAPPED"
        })

        print(f"{cve}: {'; '.join(reasons)}")


# ============================================================
# 9. ATT&CK TACTIC HEATMAP
# ============================================================

def generate_heatmap(rows):

    import matplotlib.pyplot as plt

    # Count each technique once per host and CVE.
    # This avoids counting the same technique multiple times
    # because it was reached through different CWE/CAPEC chains.

    technique_occurrences = set()

    for row in rows:

        if row["status"] != "MAPPED":
            continue

        for tactic in row["tactics"].split("; "):

            if tactic:

                technique_occurrences.add((
                    row["host_id"],
                    row["cve"],
                    row["technique_id"],
                    tactic
                ))

    tactic_counts = defaultdict(int)

    for host_id, cve, technique_id, tactic in technique_occurrences:
        tactic_counts[tactic] += 1

    # Keep only tactics represented in the mapped network.
    tactics = [
        tactic
        for tactic in TACTIC_ORDER
        if tactic in tactic_counts
    ]

    # Include any additional tactic identifiers found in the bundle.
    for tactic in sorted(tactic_counts):

        if tactic not in tactics:
            tactics.append(tactic)

    counts = [
        tactic_counts[tactic]
        for tactic in tactics
    ]

    if not tactics:
        print("\nNo mapped ATT&CK tactics available for the heatmap.")
        return

    plt.figure(figsize=(12, 6))

    plt.imshow(
        [counts],
        aspect="auto"
    )

    plt.xticks(
        range(len(tactics)),
        tactics,
        rotation=45,
        ha="right"
    )

    plt.yticks([])

    plt.colorbar(label="Technique occurrences")

    plt.title("ATT&CK Tactic Distribution in the Network")

    plt.xlabel("ATT&CK Tactic")
    plt.tight_layout()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    plt.savefig(
        HEATMAP_FILE,
        dpi=300,
        bbox_inches="tight"
    )

    plt.close()

    print("\nATT&CK tactic counts:")

    for tactic, count in zip(tactics, counts):
        print(f"{tactic}: {count}")

    print("\nHeatmap saved to:", HEATMAP_FILE)


# ============================================================
# 10. MAIN
# ============================================================

if __name__ == "__main__":

    print("Loading network...")

    with open(NETWORK_FILE, "r", encoding="utf-8") as file:
        network_data = json.load(file)

    cves = load_cves()

    print("CVEs found:", len(cves))

    print("\nFetching CWE classifications from NVD...")

    cwe_mapping = fetch_cwe_from_nvd(cves)

    for cve, mapping in sorted(cwe_mapping.items()):

        print(
            cve,
            "->",
            mapping["cwes"] if mapping["cwes"] else "UNMAPPED",
            "| NVD:",
            mapping["nvd_classifications"]
        )

    print("\nLoading CAPEC catalogue...")

    capec_mapping = load_capec_mapping()

    print("CWE entries in CAPEC mapping:", len(capec_mapping))

    print("\nLoading ATT&CK Enterprise bundle...")


    attack_techniques, revoked_techniques = load_attack_techniques()

    print("Active ATT&CK techniques:", len(attack_techniques))
    print("Revoked/deprecated ATT&CK techniques:", len(revoked_techniques))

    wanted_ids = {
        "T1513",
        "T1562.001",
        "T1562.002",
        "T1562.003",
        "T1562.004",
        "T1562.007",
        "T1562.008",
        "T1562.009",
        "T1574.002"
    }

    print("\n========== SUB-TECHNIQUE DIAGNOSTICS ==========")

    for technique_id in sorted(wanted_ids):

        if technique_id in attack_techniques:
            status = "ACTIVE"
            name = attack_techniques[technique_id]["name"]

        elif technique_id in revoked_techniques:
            status = "REVOKED/DEPRECATED"
            name = revoked_techniques[technique_id]["name"]

        else:
            status = "NOT FOUND"
            name = ""

        print(technique_id, "|", status, "|", name)


    

    print("Active ATT&CK techniques:", len(attack_techniques))
    print("Revoked/deprecated ATT&CK techniques:", len(revoked_techniques))

    # --------------------------------------------------------
    # Validate CAPEC -> ATT&CK references.
    # --------------------------------------------------------

    capec_technique_ids = {
        technique["technique_id"]
        for capecs in capec_mapping.values()
        for capec in capecs
        for technique in capec["attack_techniques"]
    }

    valid_ids = capec_technique_ids & set(attack_techniques)

    revoked_ids = capec_technique_ids & set(revoked_techniques)

    unresolved_ids = (
        capec_technique_ids
        - set(attack_techniques)
        - set(revoked_techniques)
    )

    print("\n========== ATT&CK VALIDATION ==========")

    print("Unique CAPEC technique IDs:", len(capec_technique_ids))
    print("Active references:", len(valid_ids))
    print("Revoked/deprecated references:", len(revoked_ids))
    print("Unresolved references:", len(unresolved_ids))

    if revoked_ids:
        print("\nRevoked/deprecated IDs:")
        for technique_id in sorted(revoked_ids):
            print(technique_id)

    if unresolved_ids:
        print("\nUnresolved IDs:")
        for technique_id in sorted(unresolved_ids):
            print(technique_id)
        print()

    # --------------------------------------------------------
    # Build complete CVE -> CWE -> CAPEC -> ATT&CK mapping.
    # --------------------------------------------------------

    print("\nBuilding mapping table...")

    rows = build_mapping_table(
        network_data,
        cwe_mapping,
        capec_mapping,
        attack_techniques,
        revoked_techniques
    )

    # --------------------------------------------------------
    # Save results and print statistics.
    # --------------------------------------------------------

    save_mapping_csv(rows)

    print("\nMapping CSV saved to:", MAPPING_CSV)

    print_mapping_statistics(rows, cves)

    # --------------------------------------------------------
    # Generate ATT&CK tactic heatmap.
    # --------------------------------------------------------

    generate_heatmap(rows)

    print("\nMAPPER completed.")