import requests
from bs4 import BeautifulSoup
import csv
import time
from urllib.parse import urljoin

BASE_URL = "https://maritimecybersecurity.nl/listview"
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
}

def get_incident_urls():
    """Scrape ALL pages of /listview (?page=1, ?page=2, ...) until no more incidents."""
    print("Starting full pagination scrape on listview...")
    urls = set()                    # deduplicate
    page = 1
    max_pages = 50                  # safety limit (you'll never need this many)
    
    while page <= max_pages:
        current_url = f"{BASE_URL}?page={page}" if page > 1 else BASE_URL
        print(f"   Fetching page {page} → {current_url}")
        
        try:
            response = requests.get(current_url, headers=HEADERS, timeout=15)
            response.raise_for_status()
        except requests.exceptions.RequestException as e:
            print(f"    Failed to fetch page {page}: {e}")
            break
            
        soup = BeautifulSoup(response.text, "html.parser")
        
        new_on_this_page = 0
        for a in soup.find_all("a", href=True):
            href = a.get("href", "")
            if "/incident/" in href:
                full_url = urljoin(BASE_URL, href)
                if full_url not in urls:
                    urls.add(full_url)
                    new_on_this_page += 1
        
        print(f"      → Found {new_on_this_page} new incidents on this page")
        
        if new_on_this_page == 0:
            print(f"    No more incidents on page {page}. Pagination finished.")
            break
            
        page += 1
        time.sleep(1.3)  # polite delay between pages
    
    incident_list = sorted(list(urls))
    print(f"TOTAL unique incidents collected: {len(incident_list)} (across {page-1} pages)")
    return incident_list

def parse_incident(url):
    """Parse one detail page (exactly matches the HTML you showed)."""
    print(f"   Scraping → {url}")
    try:
        r = requests.get(url, headers=HEADERS, timeout=12)
        r.raise_for_status()
        soup = BeautifulSoup(r.text, "html.parser")

        data = {"Detail URL": url}

        # Title
        h1 = soup.find("h1")
        if h1:
            data["Title"] = h1.get_text(strip=True)

        # Data table (Year, Month, Reference number, etc.)
        table = soup.find("table", class_="data")
        if table:
            for row in table.find_all("tr", class_="dataitem"):
                for td in row.find_all("td"):
                    h2 = td.find("h2")
                    p = td.find("p")
                    if h2 and p:
                        field = h2.get_text(strip=True)
                        value = p.get_text(strip=True)
                        if field:
                            data[field] = value

        # Summary + Reference URLs
        summary = soup.find("div", class_="summary")
        if summary:
            p = summary.find("p")
            if p:
                data["Summary"] = p.get_text(strip=True).replace("\n", " ").strip()

            refs = []
            for a in summary.find_all("a", href=True):
                refs.append(a["href"])
            if refs:
                data["Reference URLs"] = " | ".join(refs)

        return data

    except Exception as e:
        print(f"    Error: {e}")
        return {"Detail URL": url, "Error": str(e)}


# def main():
def extract_mcad_data(output_filename):
    """
    Orchestrates the scraping of MCAD incident URLs, processes each incident page,
    and exports the aggregated incident dictionaries to a specified CSV file.
    """
    urls = get_incident_urls()
    
    all_data = []
    for url in urls:
        row = parse_incident(url)
        all_data.append(row)
        time.sleep(1.1)  # be nice to the server

    # Build CSV with all possible columns
    fieldnames = sorted(set().union(*(d.keys() for d in all_data)))
    with open(output_filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows([{k: row.get(k, "") for k in fieldnames} for row in all_data])

    print(f"DONE! Saved {len(all_data)} incidents to {output_filename}")
