import feedparser
import requests
import sqlite3
import re
import logging
import time
from bs4 import BeautifulSoup
from config import *
from urllib.parse import urlparse

# =============================
# LOGGING
# =============================

logging.basicConfig(
    filename=LOG_PATH,
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

# =============================
# DATABASE
# =============================

conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS articles (
    id TEXT PRIMARY KEY
)
""")

cursor.executescript("""
CREATE TABLE IF NOT EXISTS alert_articles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    article_url TEXT    NOT NULL UNIQUE,
    title       TEXT    NOT NULL,
    category    TEXT    NOT NULL,
    source      TEXT    NOT NULL,
    score       INTEGER NOT NULL,
    summary     TEXT,
    published   TEXT,
    collected   TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    article_url TEXT    NOT NULL UNIQUE,
    cve_id      TEXT,
    cvss_score  REAL,
    exploited   INTEGER NOT NULL DEFAULT 0,
    detected    TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS feed_stats (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    run_time        TEXT    NOT NULL DEFAULT (datetime('now')),
    feed_url        TEXT    NOT NULL,
    source          TEXT    NOT NULL,
    entries_seen    INTEGER NOT NULL DEFAULT 0,
    entries_new     INTEGER NOT NULL DEFAULT 0,
    entries_sent    INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_alert_articles_category   ON alert_articles(category);
CREATE INDEX IF NOT EXISTS idx_alert_articles_collected  ON alert_articles(collected);
CREATE INDEX IF NOT EXISTS idx_alert_articles_source     ON alert_articles(source);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_exploited ON vulnerabilities(exploited);
""")
conn.commit()

def already_sent(article_id):
    cursor.execute("SELECT id FROM articles WHERE id=?", (article_id,))
    return cursor.fetchone() is not None

def mark_as_sent(article_id):
    cursor.execute("INSERT INTO articles (id) VALUES (?)", (article_id,))
    conn.commit()

def save_alert_article(article_url, title, category, source, score, summary, published):
    try:
        cursor.execute(
            "INSERT OR IGNORE INTO alert_articles (article_url, title, category, source, score, summary, published) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (article_url, title, category, source, score, summary, published)
        )
        conn.commit()
    except Exception as e:
        logging.error(f"save_alert_article failed: {e}")

def save_vulnerability(article_url, cve_id, cvss_score, exploited):
    try:
        cursor.execute(
            "INSERT OR IGNORE INTO vulnerabilities (article_url, cve_id, cvss_score, exploited) VALUES (?, ?, ?, ?)",
            (article_url, cve_id, cvss_score, int(exploited or 0))
        )
        conn.commit()
    except Exception as e:
        logging.error(f"save_vulnerability failed: {e}")

def save_feed_stats(feed_url, source, entries_seen, entries_new, entries_sent):
    try:
        cursor.execute(
            "INSERT INTO feed_stats (feed_url, source, entries_seen, entries_new, entries_sent) VALUES (?, ?, ?, ?, ?)",
            (feed_url, source, entries_seen, entries_new, entries_sent)
        )
        conn.commit()
    except Exception as e:
        logging.error(f"save_feed_stats failed: {e}")

# =============================
# SOURCES RSS
# =============================

_DEFAULT_FEEDS = [
    "https://www.cert.ssi.gouv.fr/feed/",
    "https://www.bleepingcomputer.com/feed/",
    "https://thehackernews.com/rss.xml",
    "https://www.cnil.fr/fr/rss.xml",
    "https://www.infosecurity-magazine.com/rss/news/"
]

_DEFAULT_SOURCE_WEIGHTS = {
    "cert.ssi.gouv.fr": 3,
    "cnil.fr": 3,
    "bleepingcomputer.com": 1,
    "thehackernews.com": 1,
    "infosecurity-magazine.com": 1
}


def _load_feeds_from_db():
    try:
        c = sqlite3.connect(DB_PATH)
        rows = c.execute(
            "SELECT url, source_name, weight FROM rss_feeds WHERE enabled = 1"
        ).fetchall()
        c.close()
        if rows:
            return [r[0] for r in rows], {r[1]: r[2] for r in rows}
    except Exception as e:
        logging.warning(f"Could not load feeds from DB, using defaults: {e}")
    return _DEFAULT_FEEDS, _DEFAULT_SOURCE_WEIGHTS


feeds, SOURCE_WEIGHTS = _load_feeds_from_db()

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

def compute_vulnerability_score(text, cvss_score=None, kev=False):
    score = 0

    # Présence CVE
    if "cve-" in text:
        score += 2

    # Score CVSS
    if cvss_score:
        if cvss_score >= 9:
            score += 5
        elif cvss_score >= 7:
            score += 4
        elif cvss_score >= 5:
            score += 2

    # Exploitation active (CISA KEV)
    if kev:
        score += 5

    # Mots clés critiques
    critical_keywords = [
        "zero-day",
        "remote code execution",
        "rce",
        "privilege escalation",
        "actively exploited",
        "exploit available",
    ]

    for keyword in critical_keywords:
        if keyword in text:
            score += 2

    return score

def compute_news_score(text):
    score = 0

    strong_keywords = [
        "ransomware",
        "data breach",
        "cyberattack",
        "cyber attack",
        "massive breach",
        "leak",
        "hacked",
        "compromise"
    ]

    medium_keywords = [
        "malware",
        "phishing",
        "botnet",
        "ddos",
        "cybercrime",
        "attack campaign"
    ]

    for keyword in strong_keywords:
        if keyword in text:
            score += 3

    for keyword in medium_keywords:
        if keyword in text:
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

def get_source_weight(url):

    domain = urlparse(url).netloc.lower()

    for source in SOURCE_WEIGHTS:
        if source in domain:
            return SOURCE_WEIGHTS[source]

    return 0

# =============================
# CLASSIFICATION
# =============================

def classify(text):
    vuln_keywords = [
        "cve-",
        "vulnerability",
        "zero-day",
        "security flaw",
        "patch",
        "remote code execution",
        "rce"
    ]

    regulation_keywords = [
        "nis2",
        "dora",
        "gdpr",
        "rgpd",
        "regulation",
        "compliance",
        "directive",
        "cnil",
        "enisa"
    ]

    for keyword in vuln_keywords:
        if keyword in text:
            return "vuln"

    for keyword in regulation_keywords:
        if keyword in text:
            return "reg"

    return "news"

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
    feed_source = urlparse(feed_url).netloc.lower()
    entries_seen = len(feed.entries)
    entries_new = 0
    entries_sent = 0

    logging.info(f"Entrées trouvées : {entries_seen}")
    for entry in feed.entries:

        article_id = entry.link

        if already_sent(article_id):
            continue
        entries_new += 1
        logging.info(f"Nouvel article trouvé : {article_id}")

        title = entry.title
        summary = entry.summary if "summary" in entry else ""
        text = (title + " " + summary).lower()

        category = classify(text)

        cve_id = None
        cvss_score = None
        exploited = False

        if category == "reg":
            score = compute_regulation_score(text)

        elif category == "vuln":
            cve_id = extract_cve(text)
            if cve_id:
                cvss_score = get_cvss_score(cve_id)
                exploited = is_exploited(cve_id)
                score = compute_vulnerability_score(text, cvss_score, exploited)
            else:
                score = compute_vulnerability_score(text)
        else:
            score = compute_news_score(text)

        score += get_source_weight(article_id)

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

        # Persist to dashboard tables
        published_str = None
        if hasattr(entry, "published_parsed") and entry.published_parsed:
            published_str = time.strftime("%Y-%m-%dT%H:%M:%S", entry.published_parsed)

        source_domain = urlparse(article_id).netloc.lower()
        save_alert_article(article_id, title, category, source_domain, score, summary_text, published_str)
        if category == "vuln":
            save_vulnerability(article_id, cve_id, cvss_score, exploited)

        mark_as_sent(article_id)
        entries_sent += 1

    save_feed_stats(feed_url, feed_source, entries_seen, entries_new, entries_sent)

logging.info("Fin veille")