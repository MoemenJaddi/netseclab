import sys
import ipaddress
import yaml

REQUIRED = {"name", "source", "destination", "protocol", "port", "action"}

def load_rules(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)

def validate(data):
    errors = []

    # Zero Trust: policy par défaut obligatoire = deny
    if data.get("default_policy") != "deny":
        errors.append("default_policy doit être 'deny' (Zero Trust)")

    names = set()
    for r in data.get("rules", []):
        missing = REQUIRED - r.keys()
        if missing:
            errors.append(f"{r.get('name', '?')}: champs manquants {missing}")
            continue

        if r["name"] in names:
            errors.append(f"nom dupliqué: {r['name']}")
        names.add(r["name"])

        # Interdire "any" (moindre privilège)
        for field in ("source", "destination"):
            if r[field] in ("any", "0.0.0.0/0"):
                errors.append(f"{r['name']}: {field} trop large ({r[field]})")
            else:
                try:
                    ipaddress.ip_network(r[field], strict=False)
                except ValueError:
                    errors.append(f"{r['name']}: {field} invalide")

        if not (1 <= int(r["port"]) <= 65535):
            errors.append(f"{r['name']}: port invalide")

        if r["protocol"] not in ("tcp", "udp", "icmp"):
            errors.append(f"{r['name']}: protocole invalide")

        if r["action"] not in ("allow", "deny"):
            errors.append(f"{r['name']}: action invalide")

    return errors

if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "rules/firewall_rules.yaml"
    errs = validate(load_rules(path))
    if errs:
        print("❌ Validation échouée:")
        for e in errs:
            print("  -", e)
        sys.exit(1)
    print("✅ Règles valides")