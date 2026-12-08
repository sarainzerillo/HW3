import urllib.parse
import urllib.request
import json

from config import (CVSS_OVERRIDES, NVD_CACHE_FILE)


def load_json(filepath):
    with open(filepath, "r", encoding="utf-8") as file:
        return json.load(file)

def fetch_nvd_data(cves):

    base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    params = {
        "cveIds": ",".join(cves)
    }

    url = base_url + "?" + urllib.parse.urlencode(params)

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "HW3-Attack-Graph"}
    )

    with urllib.request.urlopen(request, timeout=60) as response:
        data = json.loads(response.read().decode("utf-8"))

    return data


def extract_cvss_metrics(data):

    results = {}

    for vulnerability in data.get("vulnerabilities", []):

        cve_data = vulnerability["cve"]
        cve_id = cve_data["id"]

        metrics = cve_data.get("metrics", {})

        assessments = metrics.get("cvssMetricV31", [])

        if not assessments:
            results[cve_id] = None
            continue

        primary = next(
            (
                assessment
                for assessment in assessments
                if assessment.get("type") == "Primary"
            ),
            assessments[0]
        )

        cvss_data = primary["cvssData"]

        results[cve_id] = {
            "version": cvss_data["version"],
            "source": primary["source"],
            "base_score": cvss_data["baseScore"],
            "vector_string": cvss_data["vectorString"],
            "AV": cvss_data["attackVector"],
            "AC": cvss_data["attackComplexity"],
            "PR": cvss_data["privilegesRequired"],
            "UI": cvss_data["userInteraction"],
            "S": cvss_data["scope"],
            "C": cvss_data["confidentialityImpact"],
            "I": cvss_data["integrityImpact"],
            "A": cvss_data["availabilityImpact"]
        }

    return results

def save_json(data, filepath):

    with open(filepath, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)

def load_or_fetch_nvd(cves):

    if NVD_CACHE_FILE.exists():

        print("Loading cached NVD data...")

        data = load_json(NVD_CACHE_FILE)

        cached_cves = {
            item["cve"]["id"]
            for item in data.get("vulnerabilities", [])
        }

        if set(cves).issubset(cached_cves):
            return data

    print("Downloading NVD data...")

    data = fetch_nvd_data(cves)

    save_json(data, NVD_CACHE_FILE)

    return data

def apply_cvss_overrides(cvss_metrics):

    for cve_id, metrics in CVSS_OVERRIDES.items():

        if cve_id in cvss_metrics:

            if cvss_metrics[cve_id] is None:

                cvss_metrics[cve_id] = metrics.copy()

                print(f"Alternative CVSS source used: {cve_id}")

    return cvss_metrics