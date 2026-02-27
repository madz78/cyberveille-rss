import feedparser
import requests
import sqlite3
import re
import logging
from bs4 import BeautifulSoup
from config import *

# =============================
# LOGGING
# =============================

logging.basicConfig(
    filename="veille.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

# =============================
# DATABASE
# =============================

conn = sqlite3.connect("database.db")
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS articles (
    id TEXT PRIMARY KEY
)
""")
conn.commit()

def already_sent(article_id):
    cursor.execute("SELECT id FROM articles WHERE id=?", (article_id,))
    return cursor.fetchone() is not None

def mark_as_sent(article_id):
    cursor.execute("INSERT INTO articles (id) VALUES (?)", (article_id,))
    conn.commit()

# =============================
# SOURCES RSS
# =============================

feeds = [
    "https://www.cert.ssi.gouv.fr/feed/",
    "https://www.bleepingcomputer.com/feed/",
    "https://thehackernews.com/rss.xml",
    "https://www.cnil.fr/fr/rss.xml",
    "https://www.infosecurity-magazine.com/rss/news/"
]

# =============================
# KEYWORDS
# =============================

REG_STRONG_KEYWORDS = [
    "nis2", "nis 2", "dora",
    "rgpd", "gdpr",
    "ai act",
    "digital services act",
    "digital operational resilience",
    "regulation", "directive",
    "règlement", "directive européenne",
    "implementing act",
    "delegated regulation",
    "compliance", "conformité",
    "sanction", "fine", "amende",
    "obligation", "mandatory",
    "entry into force", "entrée en vigueur"
]

# =============================
# CVE ENRICHMENT
# =============================

def extract_cve(text):
    match = re.search(r'cve-\d{4}-\d+', text.lower())
    if match:
        return match.group(0).upper()
    return None

def get_cvss_score(cve_id):
    try:
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
        response = requests.get(url, timeout=10)
        data = response.json()

        metrics = data["vulnerabilities"][0]["cve"]["metrics"]

        if "cvssMetricV31" in metrics:
            return metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
        if "cvssMetricV30" in metrics:
            return metrics["cvssMetricV30"][0]["cvssData"]["baseScore"]
        if "cvssMetricV2" in metrics:
            return metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]

    except Exception as e:
        logging.error(f"Erreur récupération CVSS {cve_id}: {e}")

    return None

def is_exploited(cve_id):
    try:
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        response = requests.get(url, timeout=10)
        data = response.json()

        for vuln in data.get("vulnerabilities", []):
            if vuln["cveID"] == cve_id:
                return True

    except Exception as e:
        logging.error(f"Erreur KEV check {cve_id}: {e}")

    return False

# =============================
# SCORING
# =============================

def compute_base_score(text):
    score = 0

    # Vulnérabilités
    if "cve-" in text:
        score += 3
    if "critical" in text or "critique" in text:
        score += 2
    if "remote code execution" in text or "exécution de code" in text:
        score += 3

    # Incidents
    if "ransomware" in text or "rançongiciel" in text:
        score += 3
    if "data breach" in text or "fuite de données" in text:
        score += 3

    # Géographique
    if "france" in text or "europe" in text or "ue" in text:
        score += 1

    return score

def compute_regulation_score(text):
    score = 0

    for keyword in REG_STRONG_KEYWORDS:
        if keyword in text:
            score += 3

    if any(org in text for org in [
        "european commission",
        "commission européenne",
        "enisa",
        "cnil",
        "anssi"
    ]):
        score += 2

    return score

# =============================
# CLASSIFICATION
# =============================

def classify(text):
    if re.search(r'cve-\d{4}-\d+', text):
        return "vuln"

    if any(word in text for word in [
        "ransomware", "rançongiciel",
        "breach", "fuite", "attaque"
    ]):
        return "news"

    if any(word in text for word in [
        "nis2", "dora", "rgpd", "gdpr",
        "regulation", "directive",
        "règlement", "conformité",
        "sanction", "compliance"
    ]):
        return "reg"

    return None

# =============================
# SUMMARY
# =============================

def generate_summary(text, max_sentences=3):

    soup = BeautifulSoup(text, "html.parser")
    clean_text = soup.get_text()
    clean_text = clean_text.replace("\n", " ").strip()

    sentences = re.split(r'(?<=[.!?]) +', clean_text)

    if not sentences:
        return ""

    priority_keywords = [
        "critical", "critique",
        "vulnerability", "vulnérabilité",
        "remote code execution",
        "ransomware", "rançongiciel",
        "data breach", "fuite",
        "exploitation", "zero-day",
        "regulation", "directive"
    ]

    scored = []

    for s in sentences:
        score = 0
        for k in priority_keywords:
            if k in s.lower():
                score += 1
        scored.append((score, s))

    scored.sort(reverse=True, key=lambda x: x[0])

    best = [s[1] for s in scored if s[0] > 0]

    if not best:
        best = sentences[:max_sentences]

    return " ".join(best[:max_sentences])

# =============================
# DISCORD
# =============================

def send_to_discord(webhook, message):
    requests.post(webhook, json={"content": message})

# =============================
# MAIN
# =============================

logging.info("Démarrage veille")

for feed_url in feeds:
    feed = feedparser.parse(feed_url)

    for entry in feed.entries:

        article_id = entry.link

        if already_sent(article_id):
            continue

        title = entry.title
        summary = entry.summary if "summary" in entry else ""
        text = (title + " " + summary).lower()

        category = classify(text)
        if not category:
            continue

        score = compute_base_score(text)

        if category == "reg":
            score += compute_regulation_score(text)

        cve_id = extract_cve(text)
        cvss_score = None
        exploited = False

        if cve_id:
            cvss_score = get_cvss_score(cve_id)
            exploited = is_exploited(cve_id)

            if cvss_score:
                if cvss_score >= 9:
                    score += 4
                elif cvss_score >= 8:
                    score += 3
                elif cvss_score >= 7:
                    score += 2

            if exploited:
                score += 5

        # Seuils
        if category == "vuln" and score < MIN_SCORE_VULN:
            continue
        if category == "news" and score < MIN_SCORE_NEWS:
            continue
        if category == "reg" and score < MIN_SCORE_REG:
            continue

        summary_text = generate_summary(summary)

        message = f"""
🚨 **{title}**

📝 Résumé :
{summary_text}

Score : {score}
"""

        if cve_id:
            message += f"CVE : {cve_id}\n"
        if cvss_score:
            message += f"CVSS : {cvss_score}\n"
        if exploited:
            message += "⚠️ Exploitation active confirmée\n"

        message += f"\nLien : {entry.link}"

        if category == "vuln":
            send_to_discord(DISCORD_WEBHOOK_VULN, message)
        elif category == "news":
            send_to_discord(DISCORD_WEBHOOK_NEWS, message)
        elif category == "reg":
            send_to_discord(DISCORD_WEBHOOK_REG, message)

        mark_as_sent(article_id)

logging.info("Fin veille")