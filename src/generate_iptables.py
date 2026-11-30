import yaml

def generate(path="rules/firewall_rules.yaml"):
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f)

    lines = ["iptables -P FORWARD DROP"]
    for r in data["rules"]:
        target = "ACCEPT" if r["action"] == "allow" else "DROP"
        lines.append(
            f"iptables -A FORWARD -s {r['source']} -d {r['destination']} "
            f"-p {r['protocol']} --dport {r['port']} -j {target}  # {r['name']}"
        )
    return lines

if __name__ == "__main__":
    print("\n".join(generate()))