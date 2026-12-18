#!/usr/bin/env python3
"""Fetch cybersecurity feeds, dedupe, categorize, write docs/index.html."""
import feedparser, re, json, html, time, os, urllib.request, urllib.parse
from datetime import datetime, timezone
from difflib import SequenceMatcher
from pathlib import Path

# name -> (url, trust). trust: 2 = official/primary, 1 = reputable outlet
FEEDS = {
    "CISA": ("https://www.cisa.gov/cybersecurity-advisories/all.xml", 2),
    "BleepingComputer": ("https://www.bleepingcomputer.com/feed/", 1),
    "The Record": ("https://therecord.media/feed", 1),
    "Krebs": ("https://krebsonsecurity.com/feed/", 1),
    "The Hacker News": ("https://feeds.feedburner.com/TheHackersNews", 1),
    "SecurityWeek": ("https://www.securityweek.com/feed/", 1),
    "Talos": ("https://blog.talosintelligence.com/rss/", 2),
    "Unit 42": ("https://unit42.paloaltonetworks.com/feed/", 2),
    "Microsoft Security": ("https://www.microsoft.com/en-us/security/blog/feed/", 2),
}

CATEGORIES = {
    "Vulnerabilities": r"cve-\d{4}|vulnerab|zero-day|0-day|patch|exploit|rce\b",
    "Ransomware": r"ransomware|lockbit|akira|ransom|extortion",
    "Breaches": r"breach|leak|stolen data|data theft|exposed|compromised",
    "Malware": r"malware|trojan|botnet|backdoor|stealer|loader|rootkit|spyware",
    "Threat actors": r"apt\d*|state-sponsored|nation-state|lazarus|threat actor|campaign|phishing",
    "Policy": r"law|regulation|sec\b|fine[sd]?|arrest|sentenced|court|sanction|gdpr",
}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
MAX_AGE_DAYS = 3


def clean(text):
    return html.unescape(re.sub(r"<[^>]+>", " ", text or "")).strip()


def categorize(text):
    hits = [c for c, p in CATEGORIES.items() if re.search(p, text, re.I)]
    return hits[:2] or ["General"]


def fetch():
    items, now = [], time.time()
    for name, (url, trust) in FEEDS.items():
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 personal-news-reader"})
            feed = feedparser.parse(urllib.request.urlopen(req, timeout=20).read())
        except Exception as e:
            print(f"skip {name}: {e}")
            continue
        for e in feed.entries[:30]:
            t = e.get("published_parsed") or e.get("updated_parsed")
            ts = time.mktime(t) if t else now
            if now - ts > MAX_AGE_DAYS * 86400:
                continue
            title = clean(e.get("title"))
            summary = clean(e.get("summary"))[:220]
            blob = f"{title} {summary}"
            items.append({
                "title": title, "summary": summary, "ts": ts,
                "cats": categorize(blob), "cves": sorted(set(c.upper() for c in CVE_RE.findall(blob)))[:3],
                "sources": [{"n": name, "u": e.get("link", "#")}], "trust": trust,
            })
    return items


def dedupe(items):
    items.sort(key=lambda i: -i["ts"])
    out = []
    for it in items:
        for o in out:
            same_cve = it["cves"] and set(it["cves"]) & set(o["cves"])
            if same_cve or SequenceMatcher(None, it["title"].lower(), o["title"].lower()).ratio() > 0.62:
                if all(s["n"] != it["sources"][0]["n"] for s in o["sources"]):
                    o["sources"] += it["sources"]
                o["trust"] = max(o["trust"], it["trust"])
                break
        else:
            out.append(it)
    return out


def badge(it):
    if it["trust"] == 2:
        return "Official"
    return "Multi-source" if len(it["sources"]) > 1 else "Single source"


def get_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 personal-news-reader"})
    return json.loads(urllib.request.urlopen(req, timeout=25).read())


def enrich(items):
    """Tag CVEs that CISA lists as exploited, and attach the EPSS exploit probability."""
    try:
        kev = {v["cveID"].upper() for v in get_json(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")["vulnerabilities"]}
    except Exception as e:
        print("KEV skipped:", e)
        kev = set()
    cves = sorted({c for i in items for c in i["cves"]})
    epss = {}
    for n in range(0, len(cves), 50):
        try:
            for r in get_json("https://api.first.org/data/v1/epss?cve=" + ",".join(cves[n:n + 50])).get("data", []):
                epss[r["cve"].upper()] = float(r["epss"])
        except Exception as e:
            print("EPSS skipped:", e)
    for i in items:
        i["kev"] = any(c in kev for c in i["cves"])
        i["epss"] = round(max([epss.get(c, 0) for c in i["cves"]], default=0), 3)


def alert(items):
    """Telegram message for exploited CVEs, high EPSS, or WATCH keywords. Each story is sent once."""
    tok, chat = os.environ.get("TG_TOKEN"), os.environ.get("TG_CHAT")
    if not (tok and chat):
        return
    seen_p = Path("docs/seen.json")
    first_run = not seen_p.exists()
    seen = json.loads(seen_p.read_text()) if not first_run else []
    watch = [w.strip().lower() for w in os.environ.get("WATCH", "").split(",") if w.strip()]
    for i in items:
        k = i["sources"][0]["u"]
        if k in seen:
            continue
        seen.append(k)
        text = f"{i['title']} {i['summary']}".lower()
        if first_run or not (i["kev"] or i["epss"] >= 0.5 or any(w in text for w in watch)):
            continue
        tag = "EXPLOITED " if i["kev"] else ""
        msg = f"{tag}{i['title']}\n{', '.join(i['cves'])}\n{k}".strip()
        try:
            urllib.request.urlopen(f"https://api.telegram.org/bot{tok}/sendMessage",
                                   data=urllib.parse.urlencode({"chat_id": chat, "text": msg}).encode(), timeout=20)
        except Exception as e:
            print("telegram failed:", e)
    seen_p.write_text(json.dumps(seen[-3000:]))


TEMPLATE = Path(__file__).with_name("template.html")

if __name__ == "__main__":
    items = dedupe(fetch())
    enrich(items)
    for i in items:
        i["badge"] = badge(i)
    Path("docs").mkdir(exist_ok=True)
    alert(items)
    data = json.dumps(items, ensure_ascii=False).replace("</", "<\\/")
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    page = TEMPLATE.read_text(encoding="utf-8").replace("__DATA__", data).replace("__STAMP__", stamp)
    Path("docs").mkdir(exist_ok=True)
    Path("docs/index.html").write_text(page, encoding="utf-8")
    print(f"wrote {len(items)} stories")
