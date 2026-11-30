import ipaddress
import yaml

def load(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)

def matches(host_ip, rule_net):
    h = ipaddress.ip_network(host_ip, strict=False)
    r = ipaddress.ip_network(rule_net, strict=False)
    return h.version == r.version and h.subnet_of(r)

def allowed_flows(rules, inventory):
    hosts = inventory["hosts"]
    flows = []
    for s, sv in hosts.items():
        for d, dv in hosts.items():
            if s == d:
                continue
            for r in rules["rules"]:
                if (r["action"] == "allow"
                        and matches(sv["ip"], r["source"])
                        and matches(dv["ip"], r["destination"])):
                    flows.append((s, d, r["protocol"], r["port"]))
    return flows

def print_matrix(rules, inventory):
    names = list(inventory["hosts"])
    flows = allowed_flows(rules, inventory)
    print(f"{'src \\ dst':<10}" + "".join(f"{n:<14}" for n in names))
    for s in names:
        row = f"{s:<10}"
        for d in names:
            if s == d:
                cell = "-"
            else:
                ports = [f"{p}/{pr}" for (a, b, pr, p) in flows if a == s and b == d]
                cell = ",".join(ports) if ports else "DENY"
            row += f"{cell:<14}"
        print(row)

if __name__ == "__main__":
    rules = load("rules/firewall_rules.yaml")
    inv = load("rules/inventory.yaml")
    print_matrix(rules, inv)