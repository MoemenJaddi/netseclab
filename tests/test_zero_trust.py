import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from generate_k8s import build_policies

from zero_trust import load, allowed_flows

RULES = load("rules/firewall_rules.yaml")
INV = load("rules/inventory.yaml")
FLOWS = allowed_flows(RULES, INV)

def reachable(src, dst):
    return any(s == src and d == dst for (s, d, _, _) in FLOWS)

def test_web_cannot_reach_db():
    assert not reachable("web", "db")

def test_db_cannot_initiate():
    assert not any(s == "db" for (s, _, _, _) in FLOWS)

def test_admin_cannot_reach_db_directly():
    assert not reachable("admin", "db")

def test_expected_flows_exist():
    assert reachable("web", "app")
    assert reachable("app", "db")

def test_k8s_has_default_deny():
    policies = build_policies(RULES, INV)
    assert policies[0]["metadata"]["name"] == "default-deny-all"

def test_k8s_policy_count():
    policies = build_policies(RULES, INV)
    assert len(policies) == len(FLOWS) + 1