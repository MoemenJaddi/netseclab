import sys
sys.path.insert(0, "src")

import yaml
import streamlit as st
from validate import validate
from generate_iptables import generate

PATH = "rules/firewall_rules.yaml"

st.set_page_config(page_title="NetSecLab", page_icon="🔥", layout="wide")
st.title("🔥 NetSecLab – Firewall-as-Code")

def load():
    with open(PATH, encoding="utf-8") as f:
        return yaml.safe_load(f)

def save(data):
    with open(PATH, "w", encoding="utf-8") as f:
        yaml.dump(data, f, sort_keys=False, allow_unicode=True)

data = load()
errors = validate(data)

# Statut global
col1, col2, col3 = st.columns(3)
col1.metric("Politique par défaut", data.get("default_policy", "?"))
col2.metric("Nombre de règles", len(data.get("rules", [])))
col3.metric("Statut", "✅ Valide" if not errors else f"❌ {len(errors)} erreur(s)")

tab1, tab2, tab3 = st.tabs(["📋 Règles", "🛡️ Validation", "🧱 iptables"])

with tab1:
    st.dataframe(data.get("rules", []), use_container_width=True)

    st.subheader("Ajouter une règle")
    with st.form("add_rule"):
        c1, c2 = st.columns(2)
        name = c1.text_input("Nom", "allow-new-flow")
        action = c2.selectbox("Action", ["allow", "deny"])
        source = c1.text_input("Source", "10.0.1.0/24")
        destination = c2.text_input("Destination", "10.0.2.10")
        protocol = c1.selectbox("Protocole", ["tcp", "udp", "icmp"])
        port = c2.number_input("Port", 1, 65535, 80)
        submitted = st.form_submit_button("Ajouter et sauvegarder")

    if submitted:
        data["rules"].append({
            "name": name, "source": source, "destination": destination,
            "protocol": protocol, "port": int(port), "action": action,
        })
        save(data)
        st.rerun()

with tab2:
    if errors:
        for e in errors:
            st.error(e)
    else:
        st.success("Toutes les règles respectent la politique Zero Trust ✅")

with tab3:
    st.code("\n".join(generate(PATH)), language="bash")