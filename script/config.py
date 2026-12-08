from pathlib import Path

#defining paths

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data"

NETWORK_FILE = BASE_DIR / "network.json"

NVD_TEST_FILE = DATA_DIR / "nvd_test.json"

OUTPUT_DIR = BASE_DIR / "output"

NVD_CACHE_FILE = DATA_DIR / "nvd_data.json"

CVSS_FILE = DATA_DIR / "cvss_metrics.json"

MTAO_MIN = 1.0

NON_CVE_RATES = {
    "misconfiguration": 0.25,
    "trust": 0.40
}

IMPACT_WEIGHTS = {
    "NONE": 0.0,
    "LOW": 0.125,
    "HIGH": 1.5
}

NON_CVE_IMPACT_PROFILES = {
    "NONE": {
        "C": "NONE",
        "I": "NONE",
        "A": "NONE"
    },
    "USER": {
        "C": "HIGH",
        "I": "LOW",
        "A": "NONE"
    },
    "ROOT": {
        "C": "HIGH",
        "I": "HIGH",
        "A": "HIGH"
    }
}

CVSS_OVERRIDES = {
    "CVE-2012-2122": {
        "version": "3.1",
        "source": "Tenable",
        "source_url": "https://www.tenable.com/cve/CVE-2012-2122",
        "base_score": 9.8,
        "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "AV": "NETWORK",
        "AC": "LOW",
        "PR": "NONE",
        "UI": "NONE",
        "S": "UNCHANGED",
        "C": "HIGH",
        "I": "HIGH",
        "A": "HIGH"
    }
}

PRIVILEGE_LEVELS = {
    "NONE": 0,
    "USER": 1,
    "ROOT": 2
}

CIA_LEVELS = {
    "NONE": 0,
    "LOW": 1,
    "HIGH": 2
}

AV_WEIGHTS = {
    "NETWORK": 0.85,
    "ADJACENT_NETWORK": 0.62,
    "LOCAL": 0.55,
    "PHYSICAL": 0.20
}

AC_WEIGHTS = {
    "LOW": 0.77,
    "HIGH": 0.44
}

PR_WEIGHTS = {
    "UNCHANGED": {
        "NONE": 0.85,
        "LOW": 0.62,
        "HIGH": 0.27
    },
    "CHANGED": {
        "NONE": 0.85,
        "LOW": 0.68,
        "HIGH": 0.50
    }
}

UI_WEIGHTS = {
    "NONE": 0.85,
    "REQUIRED": 0.62
}
