import sys
import os
import time

import streamlit as st

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from api_client import (
    admin_get_settings,
    admin_update_settings,
    admin_list_feeds,
    admin_add_feed,
    admin_edit_feed,
    admin_delete_feed,
    admin_test_feed,
    admin_run_collection,
    admin_collection_status,
    admin_db_stats,
    admin_cleanup,
    admin_delete_article,
)

st.set_page_config(page_title="Admin — CyberVeille", page_icon="⚙️", layout="wide")
st.title("⚙️ Panel d'administration")

# ---------------------------------------------------------------------------
# Token gate
# ---------------------------------------------------------------------------

if "admin_token" not in st.session_state:
    st.info("Entrez le token d'administration pour accéder à ce panel.")
    col1, col2 = st.columns([3, 1])
    with col1:
        token_input = st.text_input("Token admin", type="password", label_visibility="collapsed", placeholder="Token admin")
    with col2:
        unlock = st.button("Déverrouiller", use_container_width=True)
    if unlock and token_input:
        result = admin_get_settings(token_input)
        if "error" in result:
            if result["error"] == 403:
                st.error("Token incorrect.")
            else:
                st.error(f"Impossible de joindre l'API : {result['error']}")
        else:
            st.session_state["admin_token"] = token_input
            st.rerun()
    st.stop()

TOKEN = st.session_state["admin_token"]

col_logout, _ = st.columns([1, 5])
with col_logout:
    if st.button("🔒 Déconnexion"):
        del st.session_state["admin_token"]
        st.rerun()

st.divider()

tab_feeds, tab_collect, tab_db, tab_settings = st.tabs([
    "📡 Sources RSS",
    "🔄 Force collecte",
    "🗄️ Base de données",
    "⚙️ Paramètres",
])

# ---------------------------------------------------------------------------
# Tab 1 — RSS Sources
# ---------------------------------------------------------------------------

with tab_feeds:
    st.subheader("Gestion des sources RSS")

    feeds = admin_list_feeds(TOKEN)
    if feeds is None:
        st.error("Impossible de charger les sources.")
    else:
        if feeds:
            for feed in feeds:
                with st.container(border=True):
                    c1, c2, c3, c4, c5 = st.columns([3, 2, 1, 1, 2])
                    with c1:
                        st.markdown(f"**{feed['source_name']}**")
                        st.caption(feed["url"])
                    with c2:
                        status_icon = "🟢" if feed["enabled"] else "🔴"
                        test_icon = ""
                        if feed["last_test_ok"] is not None:
                            test_icon = "✅" if feed["last_test_ok"] else "❌"
                        st.markdown(f"{status_icon} {'Actif' if feed['enabled'] else 'Désactivé'}  {test_icon}")
                        if feed["last_tested"]:
                            st.caption(f"Testé : {feed['last_tested']}")
                    with c3:
                        st.metric("Poids", feed["weight"])
                    with c4:
                        if st.button("Test", key=f"test_{feed['id']}"):
                            with st.spinner("Test en cours..."):
                                result = admin_test_feed(feed["id"], TOKEN)
                            if result:
                                if result["ok"]:
                                    st.success(f"{result['entries_found']} entrées trouvées")
                                else:
                                    st.error(f"Échec : {result.get('error', 'inconnu')}")
                                st.rerun()
                    with c5:
                        btn_col1, btn_col2 = st.columns(2)
                        with btn_col1:
                            new_state = 0 if feed["enabled"] else 1
                            label = "Désactiver" if feed["enabled"] else "Activer"
                            if st.button(label, key=f"toggle_{feed['id']}"):
                                admin_edit_feed(feed["id"], {"enabled": new_state}, TOKEN)
                                st.rerun()
                        with btn_col2:
                            if st.button("🗑️", key=f"del_{feed['id']}", help="Supprimer ce feed"):
                                admin_delete_feed(feed["id"], TOKEN)
                                st.rerun()
        else:
            st.info("Aucune source configurée.")

    st.divider()
    with st.expander("➕ Ajouter une source RSS"):
        with st.form("add_feed_form"):
            new_url = st.text_input("URL du feed RSS", placeholder="https://example.com/feed.xml")
            new_source = st.text_input("Nom de la source (domaine)", placeholder="example.com")
            new_weight = st.number_input("Poids (1–5)", min_value=1, max_value=5, value=1)
            submitted = st.form_submit_button("Ajouter")
            if submitted:
                if not new_url or not new_source:
                    st.error("URL et nom de source requis.")
                else:
                    result = admin_add_feed(new_url.strip(), new_source.strip(), new_weight, TOKEN)
                    if result:
                        st.success(f"Source « {new_source} » ajoutée.")
                        st.rerun()

# ---------------------------------------------------------------------------
# Tab 2 — Force Collection
# ---------------------------------------------------------------------------

with tab_collect:
    st.subheader("Forcer la collecte des news")

    status = admin_collection_status(TOKEN)

    if status:
        current_status = status.get("status", "idle")

        col_btn, col_status = st.columns([1, 3])
        with col_btn:
            run_disabled = current_status == "running"
            if st.button("▶️ Lancer la collecte", disabled=run_disabled, use_container_width=True):
                result = admin_run_collection(TOKEN)
                if result:
                    st.rerun()

        with col_status:
            if current_status == "idle":
                st.info("Aucune collecte en cours.")
            elif current_status == "running":
                st.warning(f"⏳ Collecte en cours depuis {status.get('started_at', '?')}")
            elif current_status == "done":
                st.success(f"✅ Collecte terminée — code retour : {status.get('returncode')}")
                if status.get("finished_at"):
                    st.caption(f"Terminé : {status['finished_at']}")
            elif current_status == "error":
                st.error(f"❌ Erreur — code retour : {status.get('returncode')}")
                if status.get("finished_at"):
                    st.caption(f"Terminé : {status['finished_at']}")

        if status.get("output"):
            st.subheader("Sortie du processus")
            st.code(status["output"], language="text")

        if current_status == "running":
            time.sleep(3)
            st.rerun()

# ---------------------------------------------------------------------------
# Tab 3 — Database
# ---------------------------------------------------------------------------

with tab_db:
    st.subheader("Gestion de la base de données")

    stats = admin_db_stats(TOKEN)
    if stats:
        counts = stats.get("table_counts", {})
        db_size = stats.get("db_size_bytes", 0)

        cols = st.columns(5)
        table_labels = {
            "alert_articles": "Alertes",
            "vulnerabilities": "Vulnérabilités",
            "feed_stats": "Stats feeds",
            "articles": "Déduplication",
            "rss_feeds": "Sources RSS",
        }
        for i, (table, label) in enumerate(table_labels.items()):
            with cols[i]:
                st.metric(label, counts.get(table, 0))

        st.caption(f"Taille de la base : {db_size / 1024:.1f} Ko")

    st.divider()
    st.subheader("Nettoyage automatique")
    with st.form("cleanup_form"):
        days = st.number_input("Supprimer les enregistrements de plus de (jours)", min_value=7, max_value=3650, value=90)
        st.markdown("**Tables à nettoyer :**")
        col_t1, col_t2, col_t3 = st.columns(3)
        with col_t1:
            clean_alerts = st.checkbox("Alertes (alert_articles)", value=True)
        with col_t2:
            clean_vulns = st.checkbox("Vulnérabilités", value=True)
        with col_t3:
            clean_stats = st.checkbox("Stats feeds", value=False)

        submitted = st.form_submit_button("🗑️ Nettoyer", type="primary")
        if submitted:
            tables_to_clean = []
            if clean_alerts:
                tables_to_clean.append("alert_articles")
            if clean_vulns:
                tables_to_clean.append("vulnerabilities")
            if clean_stats:
                tables_to_clean.append("feed_stats")
            if not tables_to_clean:
                st.warning("Aucune table sélectionnée.")
            else:
                result = admin_cleanup(int(days), tables_to_clean, TOKEN)
                if result:
                    deleted = result.get("deleted", {})
                    summary = ", ".join(f"{v} {k}" for k, v in deleted.items())
                    st.success(f"Nettoyage effectué : {summary}")
                    st.rerun()

    st.divider()
    st.subheader("Supprimer une alerte")
    with st.form("delete_article_form"):
        article_id = st.number_input("ID de l'alerte à supprimer", min_value=1, step=1)
        confirm = st.form_submit_button("Supprimer l'alerte")
        if confirm:
            result = admin_delete_article(int(article_id), TOKEN)
            if result is not None:
                st.success(f"Alerte #{article_id} supprimée.")
                st.rerun()

# ---------------------------------------------------------------------------
# Tab 4 — Settings
# ---------------------------------------------------------------------------

with tab_settings:
    st.subheader("Configuration des ports")

    current = admin_get_settings(TOKEN)
    if "error" not in current:
        with st.form("settings_form"):
            api_port = st.number_input(
                "Port de l'API",
                min_value=1024, max_value=65535,
                value=current.get("api_port", 8888),
            )
            dash_port = st.number_input(
                "Port du Dashboard",
                min_value=1024, max_value=65535,
                value=current.get("dashboard_port", 8501),
            )
            saved = st.form_submit_button("💾 Enregistrer")
            if saved:
                result = admin_update_settings(
                    api_port=int(api_port),
                    dashboard_port=int(dash_port),
                    token=TOKEN,
                )
                if result:
                    st.success("Paramètres enregistrés.")
                    st.warning("⚠️ Les changements de ports nécessitent un redémarrage des services.")
    else:
        st.error("Impossible de charger les paramètres.")
