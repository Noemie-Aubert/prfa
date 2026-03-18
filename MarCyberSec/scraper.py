#!/usr/bin/env python3
"""
MarCyberSec Reported Attacks Scraper — High-Fidelity LLM Extraction
====================================================================
Phase 1: Scrapes listing pages from marcybersec.com/reported-attacks
Phase 2: Visits each referenced article URL, extracts raw text
Phase 3: Uses 1 LLM call per field per article to extract structured data
         with maximum reliability and minimal hallucination

Output: data/marcybersec_attacks.csv

Uses openai/gpt-4.1 via Orange LLM proxy for best accuracy.
Each field is extracted independently with a focused prompt.
Progress is cached so the script can be resumed after interruption.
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
LLM_API_KEY  = os.getenv("LLM_API_KEY", "")
LLM_MODEL    = os.getenv("LLM_MODEL", "openai/gpt-4.1")

# ── Configuration ─────────────────────────────────────────────────────────
BASE_URL             = "https://www.marcybersec.com/reported-attacks"
SCRIPT_DIR           = os.path.dirname(os.path.abspath(__file__))
OUTPUT_DIR           = os.path.join(SCRIPT_DIR, "data")
OUTPUT_FILE          = os.path.join(OUTPUT_DIR, "marcybersec_attacks.csv")
PROGRESS_FILE        = os.path.join(OUTPUT_DIR, "progress_v2.json")
ARTICLES_CACHE_FILE  = os.path.join(OUTPUT_DIR, "articles_cache.json")
PAGE_LOAD_WAIT       = 10
PAGINATION_WAIT      = 3
ARTICLE_FETCH_TIMEOUT = 15
LLM_DELAY            = 1.0   # seconds between LLM calls
MAX_ARTICLE_CHARS    = 6000  # more text for better context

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
    1: "January",  2: "February", 3: "March",     4: "April",
    5: "May",      6: "June",     7: "July",      8: "August",
    9: "September", 10: "October", 11: "November", 12: "December",
}

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    )
}


# ══════════════════════════════════════════════════════════════════════════
# Per-field LLM prompts — each prompt extracts exactly ONE piece of data
# ══════════════════════════════════════════════════════════════════════════

FIELD_PROMPTS = {
    "attacker_country": {
        "system": (
            "You are a cybersecurity analyst. You must extract ONLY the country of origin "
            "of the attacker or threat actor from the article. "
            "Rules:\n"
            "- Use standard English country names (e.g., 'China', 'Russia', 'Iran', 'North Korea', 'United States')\n"
            "- If multiple attacker countries, separate with ', '\n"
            "- If the attacker country is NOT explicitly stated in the article, respond with exactly: NULL\n"
            "- Do NOT guess or infer — only extract what is clearly and explicitly stated\n"
            "- Respond with ONLY the country name(s) or NULL, nothing else"
        ),
        "user": "What is the country of origin of the attacker or threat actor in this article?\n\nTitle: {title}\n\nArticle text:\n{text}",
    },
    "incident_country": {
        "system": (
            "You are a cybersecurity analyst. You must extract ONLY the country or countries "
            "where this cyber incident occurred or had impact. "
            "Rules:\n"
            "- Use standard English country names (e.g., 'Japan', 'United States', 'Germany')\n"
            "- If multiple countries, separate with ', '\n"
            "- If the incident country is NOT explicitly stated, respond with exactly: NULL\n"
            "- Do NOT guess or infer — only extract what is clearly stated\n"
            "- Respond with ONLY the country name(s) or NULL, nothing else"
        ),
        "user": "In which country or countries did this cyber incident occur?\n\nTitle: {title}\n\nArticle text:\n{text}",
    },
    "incident_location": {
        "system": (
            "You are a cybersecurity analyst. You must extract ONLY the specific location "
            "(city, port name, facility, region) where this cyber incident occurred. "
            "Rules:\n"
            "- Be as specific as possible (e.g., 'Port of Nagoya', 'Huntington Beach CA', 'Baltic Sea')\n"
            "- If multiple locations, separate with ', '\n"
            "- If no specific location is mentioned beyond the country, respond with exactly: NULL\n"
            "- Do NOT guess or infer — only extract what is clearly stated\n"
            "- Respond with ONLY the location(s) or NULL, nothing else"
        ),
        "user": "What is the specific location (city, port, facility) where this incident occurred?\n\nTitle: {title}\n\nArticle text:\n{text}",
    },
    "method": {
        "system": (
            "You are a cybersecurity analyst. You must extract ONLY the attack method or technique "
            "used in this cyber incident. "
            "Rules:\n"
            "- Use standard cybersecurity terminology: Ransomware, DDoS, Phishing, Malware, "
            "GPS Spoofing, GNSS Interference, Data Breach, Social Engineering, Spear Phishing, "
            "SCADA Tampering, Hacking, USB Malware, Supply Chain Attack, Identity Theft, "
            "Business Email Compromise, SQL Injection, Brute Force, etc.\n"
            "- If multiple methods, separate with ', '\n"
            "- If the method is NOT explicitly stated, respond with exactly: NULL\n"
            "- Do NOT guess or infer — only extract what is clearly stated\n"
            "- Respond with ONLY the method(s) or NULL, nothing else"
        ),
        "user": "What attack method or technique was used in this cyber incident?\n\nTitle: {title}\n\nArticle text:\n{text}",
    },
    "impact_area": {
        "system": (
            "You are a maritime cybersecurity analyst. You must classify the impact area "
            "of this cyber incident into exactly ONE of these categories:\n"
            "- Vessel (ships, ferries, tankers, cargo ships)\n"
            "- Port (port authorities, port terminals, port operations)\n"
            "- Offshore (oil rigs, offshore platforms, wind farms)\n"
            "- Shipyard (ship building, ship repair facilities)\n"
            "- Logistics (shipping companies, freight, supply chain)\n"
            "- Services (maritime IT services, classification societies, maritime software)\n"
            "- Supplier (maritime equipment suppliers, parts suppliers)\n"
            "- Authority (navy, coast guard, maritime authorities)\n"
            "Rules:\n"
            "- Respond with ONLY one of the above category names\n"
            "- Choose the most specific applicable category\n"
            "- Do NOT add explanation"
        ),
        "user": "What is the maritime impact area of this cyber incident?\n\nTitle: {title}\nSector from source: {category}\n\nArticle text:\n{text}",
    },
    "victim_type": {
        "system": (
            "You are a cybersecurity analyst. You must determine the specific type of victim "
            "organization in this cyber incident. "
            "Examples: Container Shipping Line, Ferry Operator, Port Authority, Oil Terminal, "
            "Cruise Port, Container Terminal, Naval Shipyard, Offshore Drilling, Wind Farm Operator, "
            "Maritime Software Provider, Ship Classification Society, Freight Forwarder, "
            "Bulk Carrier Operator, Tanker Operator, Ship Equipment Supplier, Maritime Logistics, "
            "Port Terminal Operator, Naval Base, Coast Guard, etc.\n"
            "Rules:\n"
            "- Be specific about the type of organization\n"
            "- If unclear, respond with the general category (e.g., 'Shipping Company', 'Port')\n"
            "- Respond with ONLY the victim type, nothing else"
        ),
        "user": "What specific type of organization is the victim in this incident?\n\nTitle: {title}\nSector from source: {category}\n\nArticle text:\n{text}",
    },
    "victim_country": {
        "system": (
            "You are a cybersecurity analyst. You must extract ONLY the country of the victim "
            "organization (where the victim is based/headquartered). "
            "Rules:\n"
            "- Use standard English country names\n"
            "- If multiple victim countries, separate with ', '\n"
            "- If the victim's country is NOT explicitly stated, respond with exactly: NULL\n"
            "- Do NOT guess or infer — only extract what is clearly stated\n"
            "- Respond with ONLY the country name(s) or NULL, nothing else"
        ),
        "user": "What is the country of the victim organization?\n\nTitle: {title}\n\nArticle text:\n{text}",
    },
    "victim_identity": {
        "system": (
            "You are a cybersecurity analyst. You must extract ONLY the name of the victim "
            "organization, company, or entity that was targeted in this cyber incident. "
            "Rules:\n"
            "- Use the official name of the organization as mentioned in the article\n"
            "- If multiple victims, separate with ', '\n"
            "- If the specific victim is NOT named in the article, respond with exactly: NULL\n"
            "- Do NOT guess — only extract what is explicitly named\n"
            "- Respond with ONLY the organization name(s) or NULL, nothing else"
        ),
        "user": "What is the name of the victim organization or company?\n\nTitle: {title}\n\nArticle text:\n{text}",
    },
    "summary": {
        "system": (
            "You are a cybersecurity analyst. Write a factual, detailed summary of this "
            "maritime cyber incident in 3-5 sentences. "
            "Rules:\n"
            "- Include: who was attacked, what happened, how, when, and what the consequences were\n"
            "- Be factual — do NOT add information not in the article\n"
            "- Do NOT include opinions or speculation\n"
            "- Write in past tense\n"
            "- If financial damages are mentioned, include them\n"
            "- Respond with ONLY the summary text, nothing else"
        ),
        "user": "Write a factual summary of this maritime cyber incident.\n\nTitle: {title}\n\nArticle text:\n{text}",
    },
}


# ══════════════════════════════════════════════════════════════════════════
# Phase 1: Scrape the MarCyberSec listing pages (unchanged)
# ══════════════════════════════════════════════════════════════════════════

def create_driver():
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
    """Parse DD.MM.YY → (day, month, year_full)."""
    parts = date_str.strip().split(".")
    if len(parts) == 3:
        try:
            day   = int(parts[0])
            month = int(parts[1])
            year  = int(parts[2])
            if year < 100:
                year += 2000
            return day, month, year
        except ValueError:
            pass
    return None, None, None


def scrape_entries_from_page(driver):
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
                nl = lines[j]
                if date_pattern.match(nl):
                    date_raw = nl
                elif nl in categories:
                    break
                elif nl in link_map:
                    title = nl
                    url = link_map[nl]
                elif not source and not date_pattern.match(nl):
                    if not title:
                        source = nl
                j += 1
            if title:
                day, month, year = parse_date(date_raw)
                entries.append({
                    "category": category,
                    "date_raw": date_raw,
                    "day": day,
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
    print(f"[Phase 1] Loading {BASE_URL}...")
    driver.get(BASE_URL)
    try:
        WebDriverWait(driver, PAGE_LOAD_WAIT).until(
            EC.presence_of_element_located((By.TAG_NAME, "h5"))
        )
    except TimeoutException:
        print("  [WARN] Timeout, continuing...")

    all_entries = []
    print("  Scraping page 1...")
    entries = scrape_entries_from_page(driver)
    print(f"  → {len(entries)} entries")
    all_entries.extend(entries)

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
# Phase 2: Fetch article text
# ══════════════════════════════════════════════════════════════════════════

def fetch_article_text(url):
    """Fetch a web article and extract clean text content."""
    try:
        resp = req_lib.get(
            url, headers=HEADERS, timeout=ARTICLE_FETCH_TIMEOUT, allow_redirects=True
        )
        resp.raise_for_status()

        soup = BeautifulSoup(resp.text, "html.parser")

        # Remove noise
        for tag in soup(["script", "style", "nav", "footer", "header", "aside",
                         "form", "iframe", "noscript", "svg", "button"]):
            tag.decompose()

        # Try to find main content
        article = (
            soup.find("article")
            or soup.find("main")
            or soup.find("div", class_=re.compile(
                r"(article|content|post|entry|story|body)", re.I))
            or soup.find("div", id=re.compile(
                r"(article|content|post|entry|story|body)", re.I))
        )

        if article:
            text = article.get_text(separator="\n", strip=True)
        else:
            body = soup.find("body")
            text = body.get_text(separator="\n", strip=True) if body else ""

        # Clean
        lines = [l.strip() for l in text.split("\n") if l.strip()]
        text = "\n".join(lines)

        if len(text) > MAX_ARTICLE_CHARS:
            text = text[:MAX_ARTICLE_CHARS] + "\n[... truncated]"

        return text if len(text) > 80 else None

    except Exception as e:
        print(f"    [WARN] Fetch failed: {e}")
        return None


def load_articles_cache():
    if os.path.exists(ARTICLES_CACHE_FILE):
        try:
            with open(ARTICLES_CACHE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def save_articles_cache(cache):
    with open(ARTICLES_CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=2, ensure_ascii=False)


def fetch_all_articles(entries):
    """Phase 2: Fetch raw text from all article URLs (with caching)."""
    cache = load_articles_cache()
    total = len(entries)
    cached_count = sum(1 for e in entries if e.get("url", "") in cache)

    print(f"\n[Phase 2] Fetching {total} articles...")
    if cached_count:
        print(f"  {cached_count} articles already cached")

    for idx, entry in enumerate(entries):
        url = entry.get("url", "")
        if url in cache:
            entry["article_text"] = cache[url]
            continue

        print(f"  [{idx + 1}/{total}] Fetching: {url[:70]}...")
        text = fetch_article_text(url)

        if text:
            print(f"    → {len(text)} chars extracted")
        else:
            print(f"    → Failed to extract text")

        entry["article_text"] = text
        cache[url] = text
        save_articles_cache(cache)
        time.sleep(0.5)  # polite delay

    fetched = sum(1 for e in entries if e.get("article_text"))
    print(f"  Articles with text: {fetched}/{total}")
    return entries


# ══════════════════════════════════════════════════════════════════════════
# Phase 3: Per-field LLM extraction
# ══════════════════════════════════════════════════════════════════════════

def call_llm(client, system_prompt, user_prompt, retries=2):
    """Make a single LLM call with retry logic."""
    for attempt in range(retries + 1):
        try:
            response = client.chat.completions.create(
                model=LLM_MODEL,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user",   "content": user_prompt},
                ],
                temperature=0.0,
                max_tokens=400,
            )
            content = response.choices[0].message.content.strip()
            return content
        except Exception as e:
            if attempt < retries:
                print(f"    [RETRY] LLM error: {e}, retrying in 3s...")
                time.sleep(3)
            else:
                print(f"    [ERROR] LLM failed after {retries + 1} attempts: {e}")
                return None


def extract_field(client, field_name, entry):
    """Extract a single field from an article using a dedicated LLM call."""
    prompts = FIELD_PROMPTS[field_name]
    article_text = entry.get("article_text", "")

    if not article_text:
        return "NULL" if field_name != "summary" else entry.get("title", "")

    user_prompt = prompts["user"].format(
        title=entry.get("title", ""),
        text=article_text,
        category=entry.get("category", ""),
    )

    result = call_llm(client, prompts["system"], user_prompt)

    if result is None:
        return "NULL" if field_name != "summary" else entry.get("title", "")

    # Clean up the response
    result = result.strip().strip('"').strip("'")

    # If the model returned nothing useful
    if not result or result.lower() in ("n/a", "unknown", "not specified",
                                         "not mentioned", "not stated",
                                         "not available", "none"):
        return "NULL" if field_name != "summary" else entry.get("title", "")

    return result


def load_progress():
    if os.path.exists(PROGRESS_FILE):
        try:
            with open(PROGRESS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def save_progress(progress):
    with open(PROGRESS_FILE, "w", encoding="utf-8") as f:
        json.dump(progress, f, indent=2, ensure_ascii=False)


def enrich_entries(entries):
    """Phase 3: Extract each field individually via LLM."""
    if not LLM_API_KEY or "REPLACE" in LLM_API_KEY:
        print("\n[Phase 3] ⚠️  No valid LLM API key found in .env!")
        print("  Set LLM_API_KEY in .env and re-run.")
        return entries

    client = OpenAI(
        api_key=LLM_API_KEY,
        base_url=f"{LLM_ENDPOINT}/v1",
    )

    progress = load_progress()
    fields_to_extract = list(FIELD_PROMPTS.keys())
    total = len(entries)
    total_calls = total * len(fields_to_extract)

    print(f"\n[Phase 3] Extracting {len(fields_to_extract)} fields × {total} entries = {total_calls} LLM calls")
    print(f"  Model: {LLM_MODEL}")
    print(f"  Endpoint: {LLM_ENDPOINT}")
    print(f"  Fields: {', '.join(fields_to_extract)}")

    call_count = 0

    for idx, entry in enumerate(entries):
        url = entry.get("url", "")
        entry_key = url or entry.get("title", f"entry_{idx}")

        # Initialize LLM data dict for this entry
        if entry_key not in progress:
            progress[entry_key] = {}

        entry_progress = progress[entry_key]

        print(f"\n  [{idx + 1}/{total}] {entry['title'][:60]}...")

        if not entry.get("article_text"):
            print(f"    → No article text, using defaults")
            for field in fields_to_extract:
                if field not in entry_progress:
                    if field == "summary":
                        entry_progress[field] = entry.get("title", "")
                    elif field == "impact_area":
                        entry_progress[field] = entry.get("category", "")
                    elif field == "victim_type":
                        entry_progress[field] = entry.get("category", "")
                    else:
                        entry_progress[field] = "NULL"
            progress[entry_key] = entry_progress
            save_progress(progress)
            entry["llm_data"] = entry_progress
            continue

        for field in fields_to_extract:
            if field in entry_progress:
                # Already extracted in a previous run
                continue

            call_count += 1
            print(f"    → Extracting '{field}' (call {call_count})...")

            result = extract_field(client, field, entry)
            entry_progress[field] = result

            print(f"      = {result[:80]}{'...' if len(str(result)) > 80 else ''}")

            # Save progress after each field
            progress[entry_key] = entry_progress
            save_progress(progress)

            time.sleep(LLM_DELAY)

        entry["llm_data"] = entry_progress

        # Summary line for this entry
        print(f"    ✓ Done: Method={entry_progress.get('method', '?')} | "
              f"Country={entry_progress.get('incident_country', '?')} | "
              f"Victim={entry_progress.get('victim_identity', '?')}")

    print(f"\n  Total LLM calls made this run: {call_count}")
    return entries


# ══════════════════════════════════════════════════════════════════════════
# CSV Generation
# ══════════════════════════════════════════════════════════════════════════

def entries_to_csv_rows(entries):
    rows = []
    for idx, entry in enumerate(entries, 1):
        month_name = MONTH_NAMES.get(entry.get("month"), "") if entry.get("month") else ""
        llm = entry.get("llm_data", {}) or {}

        # Build reference number as YYYYMMDD
        day   = entry.get("day")
        month = entry.get("month")
        year  = entry.get("year")
        if year and month and day:
            ref_number = f"{year:04d}{month:02d}{day:02d}"
        elif year and month:
            ref_number = f"{year:04d}{month:02d}01"
        else:
            ref_number = ""

        # Clean NULL values for CSV
        def clean(val):
            if val is None or val == "NULL":
                return ""
            return str(val).strip()

        row = {
            "Attacker country":  clean(llm.get("attacker_country", "")),
            "Detail URL":        BASE_URL,
            "Impact area":       clean(llm.get("impact_area", entry.get("category", ""))),
            "Incident country":  clean(llm.get("incident_country", "")),
            "Incident location": clean(llm.get("incident_location", "")),
            "Method":            clean(llm.get("method", "")),
            "Month":             month_name,
            "Reference URLs":    entry.get("url", ""),
            "Reference number":  ref_number,
            "Summary":           clean(llm.get("summary", entry.get("title", ""))),
            "Title":             entry.get("title", ""),
            "Victim Type":      clean(llm.get("victim_type", entry.get("category", ""))),
            "Victim country":    clean(llm.get("victim_country", "")),
            "Victim identity":   clean(llm.get("victim_identity", "")),
            "Year":              str(year) if year else "",
        }
        rows.append(row)

    return rows


# ══════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════

def main():
    print("=" * 70)
    print("MarCyberSec Scraper — High-Fidelity LLM Extraction")
    print("=" * 70)
    print(f"Target:   {BASE_URL}")
    print(f"Output:   {OUTPUT_FILE}")
    print(f"Model:    {LLM_MODEL}")
    print(f"Strategy: 1 LLM call per field per article")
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

    # ── Phase 2: Fetch all articles ──────────────────────────────────────
    all_entries = fetch_all_articles(all_entries)

    # ── Phase 3: Per-field LLM extraction ────────────────────────────────
    all_entries = enrich_entries(all_entries)

    # ── Phase 4: Write CSV ───────────────────────────────────────────────
    print("\n[Phase 4] Writing CSV...")
    csv_rows = entries_to_csv_rows(all_entries)

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(csv_rows)

    print(f"  → Saved {len(csv_rows)} rows to {OUTPUT_FILE}")

    # Stats
    enriched = sum(1 for e in all_entries if e.get("llm_data"))
    with_text = sum(1 for e in all_entries if e.get("article_text"))
    print(f"\n  Summary:")
    print(f"    Total entries:        {len(all_entries)}")
    print(f"    Articles fetched:     {with_text}")
    print(f"    LLM enriched:         {enriched}")

    # Preview
    print("\n" + "=" * 70)
    print("Preview (first 3 enriched entries):")
    print("=" * 70)
    shown = 0
    for entry in all_entries:
        llm = entry.get("llm_data", {}) or {}
        if llm.get("method") and llm.get("method") != "NULL" and shown < 3:
            print(f"\n  Title:    {entry['title'][:65]}")
            print(f"  Method:   {llm.get('method', '?')}")
            print(f"  Victim:   {llm.get('victim_identity', '?')}")
            print(f"  Country:  {llm.get('incident_country', '?')}")
            print(f"  Location: {llm.get('incident_location', '?')}")
            print(f"  Attacker: {llm.get('attacker_country', '?')}")
            print(f"  Type:     {llm.get('victim_type', '?')}")
            print(f"  Summary:  {llm.get('summary', '?')[:100]}...")
            shown += 1

    print("\n\nDone!")


if __name__ == "__main__":
    main()
