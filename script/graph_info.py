

from loader import load_network
from graph_model import build_graph

data = load_network("./network.json")

G = build_graph(data)

print("ZONES:")
for zone in data["network"]["zones"]:
    print(zone)

print("\nDATA ASSETS:")
for host in data["network"]["hosts"]:
    if host["data_assets"]:
        print(host["id"], host["name"], host["data_assets"])

print("\nDATA FLOWS:")
for flow in data["network"]["data_flows"]:
    print(flow)


for host in data["network"]["hosts"]:
    print(host["id"], host["name"], "->", host["zone"])