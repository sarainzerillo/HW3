from config import (
    PRIVILEGE_LEVELS,
    CIA_LEVELS
)



def precondition(metrics):

    reachability_mapping = {
        "NETWORK": "REMOTE",
        "ADJACENT_NETWORK": "ADJACENT_NETWORK",
        "LOCAL": "LOCAL_HOST_ACCESS",
        "PHYSICAL": "PHYSICAL_ACCESS"
    }

    privilege_mapping = {
        "NONE": "NONE",
        "LOW": "USER",
        "HIGH": "ROOT"
    }

    av = metrics["AV"]
    pr = metrics["PR"]

    reachability = reachability_mapping.get(av)
    privilege = privilege_mapping.get(pr)

    if reachability is None or privilege is None:
        raise ValueError("Invalid CVSS precondition metrics")

    return reachability, privilege

def has_required_privilege(current, required):

    return (
        PRIVILEGE_LEVELS[current]
        >= PRIVILEGE_LEVELS[required]
    )


def postcondition(metrics):

    c = CIA_LEVELS[metrics["C"]]
    i = CIA_LEVELS[metrics["I"]]
    a = CIA_LEVELS[metrics["A"]]

    scope = metrics["S"]

    cia_max = max(c, i, a)

    if cia_max == 0:
        return "NONE"

    if cia_max == 1:
        return "USER"

    if cia_max == 2:

        if scope == "UNCHANGED":
            return "USER"

        if scope == "CHANGED":
            return "ROOT"

    raise ValueError("Invalid CVSS postcondition metrics")

