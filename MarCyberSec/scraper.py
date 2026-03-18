#!/usr/bin/env python3
"""
MarCyberSec Reported Attacks Scraper — Enhanced with LLM Analysis
=================================================================
Phase 1: Scrapes the listing pages from marcybersec.com/reported-attacks
Phase 2: Visits each referenced article URL, extracts text, and uses an LLM
          to extract structured incident data (attacker, method, country, etc.)

Output: data/marcybersec_attacks.csv
"""

import csv
import json
import os
import re
import time
import sys

import requests as req_lib
from bs4 import BeautifulSoup
from dotenv import load_dotenv
from openai import OpenAI

from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import (
    TimeoutException,
    NoSuchElementException,
    StaleElementReferenceException,
)
from webdriver_manager.chrome import ChromeDriverManager

# ── Load environment ──────────────────────────────────────────────────────
load_dotenv()

LLM_ENDPOINT = os.getenv("LLM_ENDPOINT", "https://llmproxy.ai.orange")
LLM_API_KEY = os.getenv("LLM_API_KEY", "")
LLM_MODEL = os.getenv("LLM_MODEL", "openai/gpt-4.1-mini")

# ── Configuration ─────────────────────────────────────────────────────────
BASE_URL = "https://www.marcybersec.com/reported-attacks"
OUTPUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
OUTPUT_FILE = os.path.join(OUTPUT_DIR, "marcybersec_attacks.csv")
PROGRESS_FILE = os.path.join(OUTPUT_DIR, "progress.json")
PAGE_LOAD_WAIT = 10
PAGINATION_WAIT = 3
ARTICLE_FETCH_TIMEOUT = 15
LLM_DELAY = 1.5        # seconds between LLM calls (rate limiting)
MAX_ARTICLE_CHARS = 4000  # max chars of article text sent to LLM

CSV_COLUMNS = [
    "Attacker country",
    "Detail URL",
    "Impact area",
    "Incident country",
    "Incident location",
    "Method",
    "Month",
    "Reference URLs",
    "Reference number",
    "Summary",
    "Title",
    "Victim Type",
    "Victim country",
    "Victim identity",
    "Year",
]

MONTH_NAMES = {
    1: "January", 2: "February", 3: "March", 4: "April",
    5: "May", 6: "June", 7: "July", 8: "August",
    9: "September", 10: "October", 11: "November", 12: "December",
}

# User-Agent for article fetching
HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    )
}

# ── LLM Extraction Prompt ────────────────────────────────────────────────

LLM_SYSTEM_PROMPT = """You are an expert cybersecurity analyst specializing in maritime cyber incidents.
You will be given the text of a news article about a maritime cyber attack.
Extract structured information and respond ONLY with a valid JSON object (no markdown, no explanation).

The JSON must have exactly these keys:
{
  "attacker_country": "country of the attacker/threat actor, or empty string if unknown",
  "incident_country": "country where the incident occurred, or empty string if unclear",
  "incident_location": "specific location (city, port name, facility), or empty string if unclear",
  "method": "attack method (e.g. ransomware, DDoS, phishing, GPS spoofing, data breach, malware, social engineering, GNSS interference, etc.), or empty string if unclear",
  "victim_country": "country of the victim organization, or empty string if unclear",
  "victim_identity": "name of the victim organization/company/port, or empty string if unclear",
  "summary": "1-2 sentence factual summary of the incident"
}

Rules:
- Use standard English country names (e.g., "United States", not "USA" or "US")
- For method, use concise standard terms
- If multiple countries/methods apply, separate with semicolons
- If the article doesn't clearly indicate a field, use an empty string
- Do NOT guess or hallucinate — only extract what is clearly stated
- Respond ONLY with the JSON object, nothing else"""


# ══════════════════════════════════════════════════════════════════════════
# Phase 1: Scrape the MarCyberSec listing pages
# ══════════════════════════════════════════════════════════════════════════

def create_driver():
    """Create a headless Chrome WebDriver."""
    options = Options()
    options.add_argument("--headless=new")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")
    options.add_argument("--disable-gpu")
    options.add_argument("--window-size=1920,1080")
    options.add_argument(f"--user-agent={HEADERS['User-Agent']}")
    service = Service(ChromeDriverManager().install())
    return webdriver.Chrome(service=service, options=options)


def parse_date(date_str):
    """Parse DD.MM.YY → (month, year_full)."""
    parts = date_str.strip().split(".")
    if len(parts) == 3:
        try:
            month = int(parts[1])
            year = int(parts[2])
            if year < 100:
                year += 2000
            return month, year
        except ValueError:
            pass
    return None, None


def scrape_entries_from_page(driver):
    """Extract attack entries from the current Wix page using text-based parsing."""
    time.sleep(2)

    categories = [
        "Shipping", "Port", "Supplier", "Services", "Shipyard",
        "Authority", "Offshore", "Navy", "Logistics",
    ]

    all_links = driver.find_elements(By.TAG_NAME, "a")
    link_map = {}
    for link in all_links:
        try:
            href = link.get_attribute("href") or ""
            text = link.text.strip()
            if href and text and "marcybersec.com" not in href:
                link_map[text] = href
        except StaleElementReferenceException:
            continue

    page_text = driver.find_element(By.TAG_NAME, "body").text
    lines = [l.strip() for l in page_text.split("\n") if l.strip()]
    date_pattern = re.compile(r"^\d{1,2}\.\d{1,2}\.\d{2}$")

    entries = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line in categories:
            category = line
            date_raw, source, title, url = "", "", "", ""
            j = i + 1
            while j < min(i + 6, len(lines)):
                next_line = lines[j]
                if date_pattern.match(next_line):
                    date_raw = next_line
                elif next_line in categories:
                    break
                elif next_line in link_map:
                    title = next_line
                    url = link_map[next_line]
                elif not source and not date_pattern.match(next_line):
                    if not title:
                        source = next_line
                j += 1
            if title:
                month, year = parse_date(date_raw)
                entries.append({
                    "category": category,
                    "date_raw": date_raw,
                    "month": month,
                    "year": year,
                    "source": source,
                    "title": title,
                    "url": url,
                })
            i = j
        else:
            i += 1
    return entries


def navigate_to_page(driver, page_num):
    """Click pagination button for a given page number."""
    try:
        clickables = driver.find_elements(
            By.XPATH,
            f"//button[normalize-space(text())='{page_num}'] | "
            f"//a[normalize-space(text())='{page_num}'] | "
            f"//span[normalize-space(text())='{page_num}']/ancestor::button | "
            f"//span[normalize-space(text())='{page_num}']/ancestor::a"
        )
        for elem in clickables:
            try:
                if elem.text.strip() == str(page_num):
                    driver.execute_script("arguments[0].scrollIntoView(true);", elem)
                    time.sleep(0.5)
                    elem.click()
                    time.sleep(PAGINATION_WAIT)
                    return True
            except (StaleElementReferenceException, Exception):
                continue
        return False
    except Exception as e:
        print(f"  [ERROR] Pagination failed for page {page_num}: {e}")
        return False


def scrape_listing(driver):
    """Phase 1: Scrape all entries from the MarCyberSec listing pages."""
    print(f"[Phase 1] Loading {BASE_URL}...")
    driver.get(BASE_URL)

    try:
        WebDriverWait(driver, PAGE_LOAD_WAIT).until(
            EC.presence_of_element_located((By.TAG_NAME, "h5"))
        )
    except TimeoutException:
        print("  [WARN] Timeout waiting for content, continuing...")

    all_entries = []

    # Page 1
    print("  Scraping page 1...")
    entries = scrape_entries_from_page(driver)
    print(f"  → {len(entries)} entries")
    all_entries.extend(entries)

    # Detect max page
    max_page = 5
    try:
        btns = driver.find_elements(
            By.XPATH,
            "//button[string-length(normalize-space(text())) <= 2 and "
            "number(normalize-space(text())) > 0] | "
            "//a[string-length(normalize-space(text())) <= 2 and "
            "number(normalize-space(text())) > 0]"
        )
        nums = []
        for b in btns:
            try:
                n = int(b.text.strip())
                if 1 <= n <= 50:
                    nums.append(n)
            except (ValueError, StaleElementReferenceException):
                continue
        if nums:
            max_page = max(nums)
    except Exception:
        pass

    print(f"  Detected {max_page} pages")

    for pg in range(2, max_page + 1):
        print(f"  Scraping page {pg}...")
        if navigate_to_page(driver, pg):
            entries = scrape_entries_from_page(driver)
            print(f"  → {len(entries)} entries")
            all_entries.extend(entries)
        else:
            print(f"  → Skipped page {pg}")

    print(f"  Total listing entries: {len(all_entries)}")
    return all_entries


# ══════════════════════════════════════════════════════════════════════════
# Phase 2: Fetch articles & LLM analysis
# ══════════════════════════════════════════════════════════════════════════

def fetch_article_text(url):
    """
    Fetch a web article and extract its main text content.
    Returns the cleaned text or None on failure.
    """
    try:
        resp = req_lib.get(url, headers=HEADERS, timeout=ARTICLE_FETCH_TIMEOUT, allow_redirects=True)
        resp.raise_for_status()

        soup = BeautifulSoup(resp.text, "html.parser")

        # Remove script, style, nav, footer elements
        for tag in soup(["script", "style", "nav", "footer", "header", "aside",
                         "form", "iframe", "noscript"]):
            tag.decompose()

        # Try to find the main article content
        article = (
            soup.find("article")
            or soup.find("main")
            or soup.find("div", class_=re.compile(r"(article|content|post|entry|story)", re.I))
            or soup.find("div", id=re.compile(r"(article|content|post|entry|story)", re.I))
        )

        if article:
            text = article.get_text(separator="\n", strip=True)
        else:
            # Fallback: get body text
            body = soup.find("body")
            text = body.get_text(separator="\n", strip=True) if body else soup.get_text(separator="\n", strip=True)

        # Clean up: remove excessive whitespace
        lines = [l.strip() for l in text.split("\n") if l.strip()]
        text = "\n".join(lines)

        # Truncate to max chars
        if len(text) > MAX_ARTICLE_CHARS:
            text = text[:MAX_ARTICLE_CHARS] + "\n[... truncated]"

        return text if len(text) > 50 else None  # Skip very short extractions

    except Exception as e:
        print(f"    [WARN] Could not fetch article: {e}")
        return None


def analyze_with_llm(client, title, article_text, category):
    """
    Send article text to the LLM and extract structured incident data.
    Returns a dict with the extracted fields.
    """
    user_prompt = f"""Article title: {title}
Sector/Category: {category}

Article text:
{article_text}"""

    try:
        response = client.chat.completions.create(
            model=LLM_MODEL,
            messages=[
                {"role": "system", "content": LLM_SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.1,
            max_tokens=500,
        )

        content = response.choices[0].message.content.strip()

        # Clean potential markdown wrapping
        if content.startswith("```"):
            content = re.sub(r"^```(?:json)?\s*", "", content)
            content = re.sub(r"\s*```$", "", content)

        data = json.loads(content)
        return data

    except json.JSONDecodeError as e:
        print(f"    [WARN] LLM returned invalid JSON: {e}")
        return None
    except Exception as e:
        print(f"    [WARN] LLM call failed: {e}")
        return None


def load_progress():
    """Load progress from previous run (article enrichment cache)."""
    if os.path.exists(PROGRESS_FILE):
        try:
            with open(PROGRESS_FILE, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def save_progress(progress):
    """Save progress to disk."""
    with open(PROGRESS_FILE, "w") as f:
        json.dump(progress, f, indent=2, ensure_ascii=False)


def enrich_entries(entries):
    """
    Phase 2: For each entry, fetch the article and analyze with LLM.
    Uses a progress cache to resume from where it left off.
    """
    if not LLM_API_KEY or LLM_API_KEY == "sk-REPLACE-WITH-YOUR-REAL-API-KEY":
        print("\n[Phase 2] ⚠️  No valid LLM API key found in .env!")
        print("  Set LLM_API_KEY in .env and re-run.")
        print("  Saving CSV with listing data only (unenriched).\n")
        return entries

    # Initialize OpenAI client with custom endpoint
    client = OpenAI(
        api_key=LLM_API_KEY,
        base_url=f"{LLM_ENDPOINT}/v1",
    )

    progress = load_progress()
    total = len(entries)

    print(f"\n[Phase 2] Enriching {total} entries with LLM analysis...")
    print(f"  Model: {LLM_MODEL}")
    print(f"  Endpoint: {LLM_ENDPOINT}")

    cached = sum(1 for e in entries if e.get("url", "") in progress)
    if cached:
        print(f"  Found {cached} cached results from previous run")

    for idx, entry in enumerate(entries):
        url = entry.get("url", "")
        ref_num = f"MCSS-{entry.get('year', '0000')}-{idx + 1:03d}"

        print(f"\n  [{idx + 1}/{total}] {entry['title'][:60]}...")

        # Check cache
        if url in progress:
            print(f"    → Using cached result")
            entry["llm_data"] = progress[url]
            continue

        # Fetch article
        print(f"    → Fetching: {url[:70]}...")
        article_text = fetch_article_text(url)

        if not article_text:
            print(f"    → Could not extract article text, skipping LLM")
            entry["llm_data"] = None
            progress[url] = None
            save_progress(progress)
            continue

        print(f"    → Extracted {len(article_text)} chars, sending to LLM...")

        # Analyze with LLM
        llm_result = analyze_with_llm(client, entry["title"], article_text, entry["category"])

        if llm_result:
            print(f"    → Method: {llm_result.get('method', 'N/A')}")
            print(f"    → Victim: {llm_result.get('victim_identity', 'N/A')}")
            print(f"    → Country: {llm_result.get('incident_country', 'N/A')}")
        else:
            print(f"    → LLM analysis failed")

        entry["llm_data"] = llm_result
        progress[url] = llm_result
        save_progress(progress)

        # Rate limiting
        time.sleep(LLM_DELAY)

    return entries


# ══════════════════════════════════════════════════════════════════════════
# CSV Generation
# ══════════════════════════════════════════════════════════════════════════

def entries_to_csv_rows(entries):
    """Convert enriched entries to CSV rows."""
    rows = []
    for idx, entry in enumerate(entries, 1):
        month_name = MONTH_NAMES.get(entry["month"], "") if entry.get("month") else ""
        llm = entry.get("llm_data") or {}

        row = {
            "Attacker country": llm.get("attacker_country", ""),
            "Detail URL": BASE_URL,
            "Impact area": "Maritime",
            "Incident country": llm.get("incident_country", ""),
            "Incident location": llm.get("incident_location", ""),
            "Method": llm.get("method", ""),
            "Month": month_name,
            "Reference URLs": entry.get("url", ""),
            "Reference number": f"MCSS-{entry.get('year', '0000')}-{idx:03d}",
            "Summary": llm.get("summary", entry.get("title", "")),
            "Title": entry.get("title", ""),
            "Victim Type": entry.get("category", ""),
            "Victim country": llm.get("victim_country", ""),
            "Victim identity": llm.get("victim_identity", entry.get("source", "")),
            "Year": str(entry.get("year", "")) if entry.get("year") else "",
        }
        rows.append(row)

    return rows


# ══════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════

def main():
    print("=" * 70)
    print("MarCyberSec Reported Attacks Scraper — Enhanced with LLM")
    print("=" * 70)
    print(f"Target:   {BASE_URL}")
    print(f"Output:   {OUTPUT_FILE}")
    print(f"LLM:      {LLM_MODEL} @ {LLM_ENDPOINT}")
    print()

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    # ── Phase 1: Scrape listing ──────────────────────────────────────────
    print("[Phase 1] Initializing Chrome WebDriver...")
    driver = create_driver()

    try:
        all_entries = scrape_listing(driver)
    finally:
        driver.quit()
        print("  Browser closed.\n")

    if not all_entries:
        print("[FATAL] No entries scraped. Exiting.")
        sys.exit(1)

    # ── Phase 2: Enrich with LLM ─────────────────────────────────────────
    all_entries = enrich_entries(all_entries)

    # ── Phase 3: Write CSV ────────────────────────────────────────────────
    print("\n[Phase 3] Writing CSV...")
    csv_rows = entries_to_csv_rows(all_entries)

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(csv_rows)

    print(f"  → Saved {len(csv_rows)} rows to {OUTPUT_FILE}")

    # Stats
    enriched = sum(1 for e in all_entries if e.get("llm_data"))
    failed = sum(1 for e in all_entries if e.get("llm_data") is None
                 and "llm_data" in e)
    print(f"\n  Stats:")
    print(f"    Total entries:     {len(all_entries)}")
    print(f"    LLM enriched:     {enriched}")
    print(f"    LLM failed:       {failed}")
    print(f"    Not processed:    {len(all_entries) - enriched - failed}")

    # Preview
    print("\n" + "=" * 70)
    print("Preview (first 3 enriched entries):")
    print("=" * 70)
    shown = 0
    for entry in all_entries:
        if entry.get("llm_data") and shown < 3:
            llm = entry["llm_data"]
            print(f"  [{entry['category']}] {entry['title'][:55]}...")
            print(f"    Method:   {llm.get('method', '?')}")
            print(f"    Victim:   {llm.get('victim_identity', '?')}")
            print(f"    Country:  {llm.get('incident_country', '?')}")
            print(f"    Summary:  {llm.get('summary', '?')[:80]}...")
            print()
            shown += 1

    print("Done!")


if __name__ == "__main__":
    main()
