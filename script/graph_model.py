
import networkx as nx


def build_graph(data):

    G = nx.MultiDiGraph()

    network = data["network"]

    # 1. Add zones
    for zone in network["zones"]:

        G.add_node(
            zone["id"],
            type="zone",
            trusted=zone["trusted"]
        )

    # 2. Add hosts
    for host in network["hosts"]:

        G.add_node(
            host["id"],
            type="host",
            name=host["name"],
            os=host["os"],
            role=host["role"],
            criticality=host["criticality"]
        )

        # Connect host to its zone
        G.add_edge(
            host["id"],
            host["zone"],
            type="belongs_to"
        )

    # 3. Add services
    for host in network["hosts"]:

        for service in host["services"]:

            service_id = f"{host['id']}::{service['name']}"

            G.add_node(
                service_id,
                type="service",
                name=service["name"],
                product=service["product"],
                version=service["version"],
                port=service["port"],
                host=host["id"]
            )

            # Connect service to its host
            G.add_edge(
                service_id,
                host["id"],
                type="runs_on"
            )

    # 4. Add data flows
    for flow in network["data_flows"]:

        G.add_edge(
            flow["src"],
            flow["dst"],
            key=flow["id"],
            type="data_flow",
            flow_id=flow["id"],
            protocol=flow["protocol"],
            data=flow["data"]
        )

    # 5. Store firewall rules
    G.graph["firewall_rules"] = network["firewall_rules"]

    return G


from loader import load_network
from graph_model import build_graph

data = load_network("./network.json")


G = build_graph(data)

print("Graph type:", type(G))
print("Nodes:", G.number_of_nodes())
print("Edges:", G.number_of_edges())

print("\nNodes by type:")

for node_type in ["zone", "host", "service"]:

    count = sum(
        1 for _, attr in G.nodes(data=True)
        if attr.get("type") == node_type
    )

    print(f"{node_type}: {count}")


print("\nEdges by type:")

for edge_type in ["belongs_to", "runs_on", "data_flow"]:

    count = sum(
        1 for _, _, attr in G.edges(data=True)
        if attr.get("type") == edge_type
    )

    print(f"{edge_type}: {count}")

# Every host must belong to a zone
for host in data["network"]["hosts"]:

    assert G.has_edge(host["id"], host["zone"])

# Every service must exist in the graph
for host in data["network"]["hosts"]:

    for service in host["services"]:

        service_id = f"{host['id']}::{service['name']}"

        assert service_id in G

# Every data flow must be represented
for flow in data["network"]["data_flows"]:

    assert G.has_edge(flow["src"], flow["dst"], key=flow["id"])

print("\nGraph consistency checks passed!")