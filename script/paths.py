import time
import networkx as nx

from priviledges import has_required_privilege

def get_initial_node(scenario):

    privilege = scenario["initial_privilege"].upper()

    if "entry_host" in scenario:

        host = scenario["entry_host"]

    else:

        host = scenario["entry_zone"]

    return (host, privilege)

def get_goal_nodes(goal):

    host = goal["host"]

    required = goal["privilege"].upper()

    nodes = []

    for privilege in ("USER", "ROOT"):

        if has_required_privilege(privilege, required):

            nodes.append((host, privilege))

    return nodes

def enumerate_paths(graph, source, targets, cutoff=None):

    start_time = time.perf_counter()

    search_graph = graph.copy()

    for target in targets:

        outgoing_edges = list(
            search_graph.out_edges(
                target,
                keys=True
            )
        )

        search_graph.remove_edges_from(
            outgoing_edges
        )

    reachable = any(
        nx.has_path(search_graph, source, target)
        for target in targets
    )

    paths = []

    if reachable:

        paths = list(
            nx.all_simple_edge_paths(
                search_graph,
                source=source,
                target=targets,
                cutoff=cutoff
            )
        )

    elapsed_time = time.perf_counter() - start_time

    return {
        "paths": paths,
        "path_count": len(paths),
        "computation_time": elapsed_time,
        "reachable": reachable,
        "cutoff": cutoff
    }

def evaluate_scenarios(graph, data, cutoff=None):

    results = {}

    for scenario in data["attacker_scenarios"]:

        source = get_initial_node(scenario)

        for goal in data["goals"]:

            targets = get_goal_nodes(goal)

            result = enumerate_paths(
                graph,
                source,
                targets,
                cutoff
            )

            key = (scenario["id"], goal["id"])

            results[key] = result

    return results
