import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from validate import load_rules, validate

DATA = load_rules("rules/firewall_rules.yaml")

def test_rules_are_valid():
    assert validate(DATA) == []

def test_default_deny():
    assert DATA["default_policy"] == "deny"

def test_ssh_only_from_admin():
    for r in DATA["rules"]:
        if r["port"] == 22:
            assert r["source"] == "10.0.9.5"

def test_db_not_exposed_to_web():
    for r in DATA["rules"]:
        if r["destination"] == "10.0.3.10":
            assert r["source"] != "10.0.1.0/24"