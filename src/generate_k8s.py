import os
import yaml
from zero_trust import load, allowed_flows

def build_policies(rules, inventory):
    hosts = inventory["hosts"]
    policies = [{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "default-deny-all"},
        "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
    }]
    for (s, d, proto, port) in allowed_flows(rules, inventory):
        policies.append({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": f"allow-{s}-to-{d}-{port}"},
            "spec": {
                "podSelector": {"matchLabels": {"app": hosts[d]["label"]}},
                "policyTypes": ["Ingress"],
                "ingress": [{
                    "from": [{"podSelector": {"matchLabels": {"app": hosts[s]["label"]}}}],
                    "ports": [{"protocol": proto.upper(), "port": int(port)}],
                }],
            },
        })
    return policies

if __name__ == "__main__":
    rules = load("rules/firewall_rules.yaml")
    inv = load("rules/inventory.yaml")
    os.makedirs("k8s", exist_ok=True)
    with open("k8s/networkpolicies.yaml", "w", encoding="utf-8") as f:
        yaml.safe_dump_all(build_policies(rules, inv), f, sort_keys=False)
    print("✅ k8s/networkpolicies.yaml généré")