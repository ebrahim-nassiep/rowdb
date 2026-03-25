#!/usr/bin/env python3
"""
ROW Member OSINT Scraper v2
============================
Populates empty database fields using:
1. Multi-engine search (DuckDuckGo → Bing → Google) with rate-limit mitigation
2. Website scraping to extract contact emails, phone, about info
3. LinkedIn public search for contact names/titles
4. SSL certificate inspection for organization data
5. WHOIS lookups for registrant/company info
6. Optional Hunter.io API for email discovery

Rate-limit mitigation:
- Rotating User-Agent strings
- Randomized jitter delays
- Local disk cache to avoid re-querying

Usage:
    python3 osint_scraper.py              # Process all empty records
    python3 osint_scraper.py --limit 10   # Process first 10 empty records
    python3 osint_scraper.py --id 42      # Process specific record by ID
    python3 osint_scraper.py --dry-run    # Show what would be done without updating DB
    python3 osint_scraper.py --no-cache   # Ignore cached search results
"""

import sqlite3
import re
import json
import time
import sys
import ssl
import socket
import hashlib
import argparse
import urllib.parse
import random
from pathlib import Path

import requests
from bs4 import BeautifulSoup
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    import whois as python_whois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False
    print("[!] python-whois not installed — WHOIS lookups disabled. Install: pip3 install python-whois")

# ── Config ──────────────────────────────────────────────────────────────────

DB_PATH = Path(__file__).parent / "row_members.db"
LOG_PATH = Path(__file__).parent / "osint_log.json"
CACHE_PATH = Path(__file__).parent / ".osint_cache.json"

# Load .env file and API keys
import os
from dotenv import load_dotenv
load_dotenv(Path(__file__).parent / ".env")
BRAVE_API_KEY = os.environ.get("BRAVE_API_KEY", "")
HUNTER_API_KEY = os.environ.get("HUNTER_API_KEY", "")

# ── Rotating User-Agents ────────────────────────────────────────────────────

USER_AGENTS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36 Edg/118.0.2088.76",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/106.0.0.0",
]


def _random_headers():
    """Return headers with a randomly selected User-Agent."""
    return {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": random.choice(["en-US,en;q=0.9", "en-GB,en;q=0.8", "en;q=0.9"]),
        "Accept-Encoding": "gzip, deflate",
    }


REQUEST_TIMEOUT = 15
DELAY_MIN = 5   # minimum delay between requests
DELAY_MAX = 12  # maximum delay
SEARCH_BACKOFF = 15  # extra delay after rate limit hit
_rate_limited = False  # track if we've been rate limited


def _jitter_sleep(base_min=None, base_max=None):
    """Sleep for a random duration to mimic human browsing."""
    lo = base_min or DELAY_MIN
    hi = base_max or DELAY_MAX
    delay = random.uniform(lo, hi)
    time.sleep(delay)


# ── Search Cache ────────────────────────────────────────────────────────────

_cache = {}


def _load_cache():
    global _cache
    if CACHE_PATH.exists():
        try:
            _cache = json.loads(CACHE_PATH.read_text())
        except (json.JSONDecodeError, OSError):
            _cache = {}


def _save_cache():
    try:
        CACHE_PATH.write_text(json.dumps(_cache, indent=1, ensure_ascii=False))
    except OSError:
        pass


def _cache_key(query):
    return hashlib.md5(query.strip().lower().encode()).hexdigest()


def _cached_search(query):
    """Return cached results or None."""
    key = _cache_key(query)
    entry = _cache.get(key)
    if entry:
        # Cache entries expire after 7 days
        if time.time() - entry.get("ts", 0) < 7 * 86400:
            return entry.get("results")
    return None


def _store_cache(query, results):
    key = _cache_key(query)
    _cache[key] = {"ts": time.time(), "query": query, "results": results}
    _save_cache()


# ── Search Engines ──────────────────────────────────────────────────────────

def search_duckduckgo(query, max_results=8):
    """Search DuckDuckGo HTML and return list of {title, url, snippet}."""
    url = "https://html.duckduckgo.com/html/"
    params = {"q": query}
    results = []
    try:
        resp = requests.post(url, data=params, headers=_random_headers(), timeout=REQUEST_TIMEOUT)
        resp.raise_for_status()
        soup = BeautifulSoup(resp.text, "html.parser")
        for r in soup.select(".result")[:max_results]:
            title_el = r.select_one(".result__title a")
            snippet_el = r.select_one(".result__snippet")
            if title_el:
                href = title_el.get("href", "")
                actual_url = extract_ddg_url(href)
                results.append({
                    "title": title_el.get_text(strip=True),
                    "url": actual_url,
                    "snippet": snippet_el.get_text(strip=True) if snippet_el else "",
                })
    except Exception as e:
        print(f"    [!] DDG search failed: {e}")
    return results


def extract_ddg_url(href):
    """Extract actual URL from DuckDuckGo redirect link."""
    if "uddg=" in href:
        match = re.search(r'uddg=([^&]+)', href)
        if match:
            return urllib.parse.unquote(match.group(1))
    return href


def search_google(query, max_results=8):
    """Search Google and return list of {title, url, snippet}."""
    url = "https://www.google.com/search"
    params = {"q": query, "num": max_results, "hl": "en"}
    results = []
    try:
        resp = requests.get(url, params=params, headers=_random_headers(), timeout=REQUEST_TIMEOUT)
        resp.raise_for_status()
        soup = BeautifulSoup(resp.text, "html.parser")
        for div in soup.select("div.g, div.tF2Cxc"):
            link = div.select_one("a[href]")
            title = div.select_one("h3")
            snippet = div.select_one("div.VwiC3b, span.aCOpRe")
            if link and title:
                href = link["href"]
                if href.startswith("/url?"):
                    m = re.search(r'url\?q=([^&]+)', href)
                    href = urllib.parse.unquote(m.group(1)) if m else href
                if href.startswith("http"):
                    results.append({
                        "title": title.get_text(strip=True),
                        "url": href,
                        "snippet": snippet.get_text(strip=True) if snippet else "",
                    })
    except Exception as e:
        print(f"    [!] Google search failed: {e}")
    return results


def search_bing(query, max_results=8):
    """Search Bing as alternative engine."""
    url = "https://www.bing.com/search"
    params = {"q": query, "count": max_results}
    results = []
    try:
        resp = requests.get(url, params=params, headers=_random_headers(), timeout=REQUEST_TIMEOUT)
        resp.raise_for_status()
        soup = BeautifulSoup(resp.text, "html.parser")
        for li in soup.select("li.b_algo")[:max_results]:
            link = li.select_one("h2 a")
            snippet = li.select_one("p, .b_caption p")
            if link:
                href = link.get("href", "")
                # Skip Bing internal/tracking URLs
                if "bing.com" in href or not href.startswith("http"):
                    continue
                results.append({
                    "title": link.get_text(strip=True),
                    "url": href,
                    "snippet": snippet.get_text(strip=True) if snippet else "",
                })
    except Exception as e:
        print(f"    [!] Bing search failed: {e}")
    return results


def search_brave(query, max_results=8):
    """Search via Brave Search API (free: 2000 req/month, 1 req/sec)."""
    if not BRAVE_API_KEY:
        return []
    results = []
    try:
        resp = requests.get(
            "https://api.search.brave.com/res/v1/web/search",
            params={"q": query, "count": max_results},
            headers={"Accept": "application/json", "Accept-Encoding": "gzip",
                     "X-Subscription-Token": BRAVE_API_KEY},
            timeout=REQUEST_TIMEOUT,
        )
        if resp.status_code == 200:
            data = resp.json()
            for r in data.get("web", {}).get("results", [])[:max_results]:
                results.append({
                    "title": r.get("title", ""),
                    "url": r.get("url", ""),
                    "snippet": r.get("description", ""),
                })
        elif resp.status_code == 429:
            print("    [!] Brave API rate limited (1 req/sec)")
            time.sleep(2)
        else:
            print(f"    [!] Brave API error: {resp.status_code}")
    except Exception as e:
        print(f"    [!] Brave search failed: {e}")
    return results


def search_searxng(query, max_results=8):
    """Search via public SearXNG instances (meta-search, rarely rate-limited)."""
    instances = [
        "https://search.sapti.me",
        "https://searx.be",
        "https://search.bus-hit.me",
        "https://paulgo.io",
    ]
    for base in instances:
        try:
            resp = requests.get(
                f"{base}/search",
                params={"q": query, "format": "json", "categories": "general"},
                headers=_random_headers(),
                timeout=REQUEST_TIMEOUT,
            )
            if resp.status_code == 200:
                data = resp.json()
                results = []
                for r in data.get("results", [])[:max_results]:
                    results.append({
                        "title": r.get("title", ""),
                        "url": r.get("url", ""),
                        "snippet": r.get("content", ""),
                    })
                if results:
                    return results
        except Exception:
            continue
    return []


def search_web(query, max_results=8, use_cache=True):
    """Try multiple search engines with rate limit handling and caching."""
    global _rate_limited

    # Check cache first
    if use_cache:
        cached = _cached_search(query)
        if cached is not None:
            print(f"    [cache hit]")
            return cached

    if _rate_limited:
        _jitter_sleep(SEARCH_BACKOFF, SEARCH_BACKOFF + 5)

    # Try Brave API first (most reliable — proper API, no scraping)
    results = search_brave(query, max_results)
    if results:
        _rate_limited = False
        _store_cache(query, results)
        time.sleep(1.1)  # Brave free tier: 1 req/sec
        return results

    # DuckDuckGo disabled — currently timing out on every request
    # results = search_duckduckgo(query, max_results)
    # if results:
    #     _rate_limited = False
    #     _store_cache(query, results)
    #     return results

    # Try SearXNG (meta-search, rarely blocked)
    results = search_searxng(query, max_results)
    if results:
        _rate_limited = False
        _store_cache(query, results)
        return results

    _jitter_sleep(3, 6)
    # Try Bing
    results = search_bing(query, max_results)
    if results:
        _rate_limited = False
        _store_cache(query, results)
        return results

    # Google disabled — currently 429ing every request
    # results = search_google(query, max_results)
    # if not results:
    #     _rate_limited = True
    # else:
    #     _rate_limited = False
    #     _store_cache(query, results)
    return results


# ── Website Scraping ────────────────────────────────────────────────────────

def scrape_website(url):
    """Scrape a website for contact info, about text, and metadata."""
    info = {"emails": [], "phones": [], "about": "", "title": "", "social": {}}
    try:
        resp = requests.get(url, headers=_random_headers(), timeout=REQUEST_TIMEOUT, allow_redirects=True, verify=False)
        resp.raise_for_status()
        text = resp.text
        soup = BeautifulSoup(text, "html.parser")

        # Title
        title_tag = soup.find("title")
        if title_tag:
            info["title"] = title_tag.get_text(strip=True)

        # Meta description
        meta_desc = soup.find("meta", attrs={"name": "description"})
        if meta_desc:
            info["about"] = meta_desc.get("content", "").strip()

        # Extract emails from page text
        page_text = soup.get_text()
        emails = set(re.findall(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}', page_text))
        # Also check mailto: links
        for a in soup.find_all("a", href=True):
            href = a["href"]
            if href.startswith("mailto:"):
                email = href.replace("mailto:", "").split("?")[0].strip()
                emails.add(email)
        # Filter out common junk emails
        junk_patterns = ['example.com', 'sentry.io', 'wixpress', 'cloudflare', 'wordpress',
                         'gravatar', 'schema.org', 'w3.org', 'googleapis', 'noreply', 'no-reply']
        info["emails"] = sorted([e for e in emails if not any(j in e.lower() for j in junk_patterns)])

        # Extract phones
        phones = re.findall(r'[\+]?[\d\s\-\(\)]{8,20}', page_text)
        # Filter to likely phone numbers
        info["phones"] = list(set(p.strip() for p in phones if len(re.sub(r'\D', '', p)) >= 8))[:3]

        # Social links
        for a in soup.find_all("a", href=True):
            href = a["href"].lower()
            if "linkedin.com" in href:
                info["social"]["linkedin"] = a["href"]
            elif "facebook.com" in href:
                info["social"]["facebook"] = a["href"]
            elif "instagram.com" in href:
                info["social"]["instagram"] = a["href"]

    except Exception as e:
        print(f"    [!] Scrape failed for {url}: {e}")

    return info


def scrape_contact_page(base_url):
    """Try to find and scrape the contact page."""
    contact_paths = ["/contact", "/contact-us", "/about/contact", "/kontakt",
                     "/contactus", "/get-in-touch", "/about-us", "/about"]
    info = {"emails": [], "about": "", "social": {}}

    for path in contact_paths:
        try:
            url = base_url.rstrip("/") + path
            resp = requests.get(url, headers=_random_headers(), timeout=REQUEST_TIMEOUT, allow_redirects=True, verify=False)
            if resp.status_code == 200:
                soup = BeautifulSoup(resp.text, "html.parser")
                page_text = soup.get_text()

                # Emails
                emails = set(re.findall(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}', page_text))
                for a in soup.find_all("a", href=True):
                    if a["href"].startswith("mailto:"):
                        emails.add(a["href"].replace("mailto:", "").split("?")[0].strip())
                junk = ['example.com', 'sentry.io', 'wixpress', 'cloudflare', 'wordpress',
                        'gravatar', 'schema.org', 'w3.org', 'googleapis', 'noreply']
                info["emails"].extend([e for e in emails if not any(j in e.lower() for j in junk)])

                # About text (from about page)
                if "about" in path:
                    paragraphs = soup.find_all("p")
                    about_text = " ".join(p.get_text(strip=True) for p in paragraphs[:5])
                    if len(about_text) > len(info["about"]):
                        info["about"] = about_text[:500]

                # LinkedIn from contact/about pages
                for a in soup.find_all("a", href=True):
                    href = a["href"]
                    if "linkedin.com/company" in href.lower() or "linkedin.com/in/" in href.lower():
                        info["social"]["linkedin"] = href

                if info["emails"]:
                    break  # Found emails, stop searching
        except Exception:
            continue

    info["emails"] = sorted(set(info["emails"]))
    return info


# ── LinkedIn Search ─────────────────────────────────────────────────────────

def search_linkedin_person(company_name, country=""):
    """Search for key contact person at a company via web search."""
    queries = [
        f'site:linkedin.com/in "{company_name}" Africa travel',
        f'"{company_name}" director OR founder OR manager linkedin',
        f'"{company_name}" {country} travel contact person',
    ]

    for query in queries:
        results = search_web(query, max_results=5)
        for r in results:
            url = r.get("url", "")
            if "linkedin.com/in/" in url:
                # Extract name from title (usually "Name - Title - Company | LinkedIn")
                title = r.get("title", "")
                name_match = re.match(r'^([^-–|]+)', title)
                if name_match:
                    name = name_match.group(1).strip()
                    # Extract title
                    title_match = re.search(r'[-–]\s*([^-–|]+)', title)
                    job_title = title_match.group(1).strip() if title_match else ""
                    return {
                        "name": name,
                        "title": job_title,
                        "linkedin": url,
                    }
        _jitter_sleep()

    return None


# ── New Data Sources ───────────────────────────────────────────────────────

def get_ssl_org(domain):
    """Extract organization name from a domain's SSL certificate."""
    try:
        clean_domain = domain.replace("www.", "")
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=clean_domain) as s:
            s.settimeout(10)
            s.connect((clean_domain, 443))
            cert = s.getpeercert()
        # Extract organization from subject
        subject = dict(x[0] for x in cert.get("subject", ()))
        org = subject.get("organizationName", "")
        # Filter out generic CDN/hosting orgs
        junk_orgs = ["cloudflare", "let's encrypt", "sectigo", "digicert",
                      "godaddy", "amazon", "google", "microsoft", "squarespace",
                      "wix", "shopify", "wordpress", "automattic"]
        if org and not any(j in org.lower() for j in junk_orgs):
            return org
    except Exception:
        pass
    return ""


def get_whois_info(domain):
    """Get registrant info from WHOIS lookup."""
    if not HAS_WHOIS:
        return {}
    info = {}
    try:
        clean_domain = domain.replace("www.", "")
        w = python_whois.whois(clean_domain)
        # Organization
        org = w.get("org") or w.get("registrant_name") or ""
        if org and len(org) > 2:
            junk = ["privacy", "redacted", "whoisguard", "domains by proxy",
                    "contact privacy", "data protected", "withheld"]
            if not any(j in org.lower() for j in junk):
                info["org"] = org.strip()
        # Country
        country = w.get("country") or ""
        if country and len(country) <= 3:
            info["country"] = country.strip()
        # Creation date (company age indicator)
        creation = w.get("creation_date")
        if creation:
            if isinstance(creation, list):
                creation = creation[0]
            info["created"] = str(creation)[:10]
        # Registrant email
        emails = w.get("emails")
        if emails:
            if isinstance(emails, str):
                emails = [emails]
            # Filter out abuse@ and privacy proxy emails
            real_emails = [e for e in emails if "abuse" not in e.lower()
                          and "privacy" not in e.lower() and "proxy" not in e.lower()]
            if real_emails:
                info["emails"] = real_emails
    except Exception as e:
        print(f"    [!] WHOIS failed: {e}")
    return info


def hunter_email_lookup(domain):
    """Use Hunter.io API to find email addresses for a domain (requires API key)."""
    if not HUNTER_API_KEY:
        return []
    try:
        resp = requests.get(
            "https://api.hunter.io/v2/domain-search",
            params={"domain": domain, "api_key": HUNTER_API_KEY, "limit": 5},
            timeout=REQUEST_TIMEOUT,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            emails = []
            for entry in data.get("emails", []):
                emails.append({
                    "email": entry.get("value", ""),
                    "name": f"{entry.get('first_name', '')} {entry.get('last_name', '')}".strip(),
                    "position": entry.get("position", ""),
                    "confidence": entry.get("confidence", 0),
                })
            return emails
    except Exception as e:
        print(f"    [!] Hunter.io failed: {e}")
    return []


# ── Main OSINT Pipeline ────────────────────────────────────────────────────

def find_website(company_name, country):
    """Find the official website for a company."""
    # Try exact quoted query first, then a simpler one for APIs that struggle with quotes
    query = f'"{company_name}" {country} travel tourism official website'
    results = search_web(query, max_results=5)
    if not results:
        # Simpler query works better with Brave API
        simple_query = f'{company_name} {country} travel official website'
        results = search_web(simple_query, max_results=5)

    # Score results
    company_words = set(re.sub(r'[^a-z0-9\s]', '', company_name.lower()).split())
    company_words -= {'the', 'and', 'of', 'for', 'in', 'sa', 'pty', 'ltd', 'travel', 'tours', 'safari', 'safaris'}

    best_url = None
    best_score = 0

    for r in results:
        url = r.get("url", "")
        if not url.startswith("http"):
            continue
        # Skip aggregator sites
        skip_domains = ['facebook.com', 'linkedin.com', 'twitter.com', 'instagram.com',
                        'tripadvisor.com', 'safaribookings.com', 'youtube.com', 'wikipedia.org',
                        'zoominfo.com', 'rocketreach.co', 'crunchbase.com', 'bloomberg.com',
                        'google.com', 'bing.com', 'duckduckgo.com', 'yahoo.com', 'baidu.com',
                        'yandex.com', 'ask.com', 'aol.com', 'yelp.com', 'bbb.org',
                        'glassdoor.com', 'indeed.com', 'pinterest.com', 'tiktok.com']
        domain = urllib.parse.urlparse(url).netloc.lower()
        if any(s in domain for s in skip_domains):
            continue

        score = 0
        domain_clean = domain.replace("www.", "").split(".")[0]
        for w in company_words:
            if w in domain_clean:
                score += 5
        if r.get("title", "").lower().find(company_name.lower()[:10]) >= 0:
            score += 3

        if score > best_score:
            best_score = score
            best_url = url

    # If no strong match, take the first non-aggregator result
    if not best_url and results:
        for r in results:
            url = r.get("url", "")
            domain = urllib.parse.urlparse(url).netloc.lower()
            skip = ['facebook.com', 'linkedin.com', 'twitter.com', 'instagram.com',
                    'tripadvisor.com', 'youtube.com', 'wikipedia.org', 'zoominfo.com',
                    'google.com', 'bing.com', 'duckduckgo.com', 'yahoo.com',
                    'glassdoor.com', 'indeed.com', 'pinterest.com', 'yelp.com']
            if not any(s in domain for s in skip) and url.startswith("http"):
                best_url = url
                break

    return best_url


def pick_best_email(emails, company_name):
    """Pick the most likely contact email from a list."""
    if not emails:
        return ""
    # Prefer info@, contact@, hello@, enquiries@, then personal emails
    priority_prefixes = ['info', 'contact', 'hello', 'enquiries', 'enquiry',
                         'reservations', 'bookings', 'sales', 'mail']
    for prefix in priority_prefixes:
        for e in emails:
            if e.lower().startswith(prefix + "@"):
                return e
    # Return first one that isn't super generic
    return emails[0]


def extract_hq_from_text(text, country):
    """Try to extract HQ location from about text."""
    # Look for "based in X" or "located in X" patterns
    patterns = [
        r'(?:based|located|headquartered|offices?) (?:in|at) ([A-Z][a-zA-Z\s,]+(?:South Africa|Germany|Netherlands|Belgium|France|UK|Australia|Canada|USA|Kenya|Spain|Italy|Ireland|Switzerland|Norway|Denmark|Singapore|Brazil|Argentina|Mexico|Peru|Chile|Guatemala|Malta|Botswana|Namibia|New Zealand|United Arab Emirates|Republic of Korea|Madagascar|Turkey))',
        r'(?:based|located|headquartered|offices?) (?:in|at) ([A-Z][a-zA-Z\s,]{3,40})',
        r'([A-Z][a-z]+(?:,\s*[A-Z][a-z]+)*)\s*[-–]\s*based',
    ]
    for pattern in patterns:
        match = re.search(pattern, text)
        if match:
            return match.group(1).strip().rstrip(",. ")
    return ""


def process_member(member, dry_run=False, use_cache=True):
    """Run full OSINT pipeline for a single member."""
    mid = member["id"]
    company = member["company"]
    country = member["country"]

    print(f"\n[{mid}] {company} ({country})")
    updates = {}

    # ── Step 1: Find website if missing ──
    website = member.get("website", "").strip()
    if not website:
        print("  -> Searching for website...")
        website = find_website(company, country)
        if website:
            parsed = urllib.parse.urlparse(website)
            website = f"{parsed.scheme}://{parsed.netloc}"
            updates["website"] = website
            print(f"     Found: {website}")
        else:
            print("     Not found")
        _jitter_sleep()

    # ── Step 2: Scrape website for emails, about info, social links ──
    if website:
        print("  -> Scraping website...")
        home_info = scrape_website(website)
        _jitter_sleep(2, 5)
        contact_info = scrape_contact_page(website)

        # Merge emails from all sources
        all_emails = list(set(home_info.get("emails", []) + contact_info.get("emails", [])))

        # ── Step 2b: SSL certificate org ──
        domain = urllib.parse.urlparse(website).netloc
        print("  -> Checking SSL certificate...")
        ssl_org = get_ssl_org(domain)
        if ssl_org:
            print(f"     SSL Org: {ssl_org}")

        # ── Step 2c: WHOIS lookup ──
        print("  -> WHOIS lookup...")
        whois_info = get_whois_info(domain)
        if whois_info:
            print(f"     WHOIS: {whois_info}")
            # Add WHOIS emails to pool
            if whois_info.get("emails"):
                all_emails.extend(whois_info["emails"])

        # ── Step 2d: Hunter.io email discovery ──
        if HUNTER_API_KEY and not all_emails:
            print("  -> Hunter.io lookup...")
            hunter_results = hunter_email_lookup(domain)
            for h in hunter_results:
                if h.get("email"):
                    all_emails.append(h["email"])
                # Use Hunter contact info if we lack a contact name
                if h.get("name") and not member.get("contact_name") and not updates.get("contact_name"):
                    if h.get("confidence", 0) >= 70:
                        updates["contact_name"] = h["name"]
                        print(f"     Hunter contact: {h['name']}")
                        if h.get("position"):
                            updates["contact_title"] = h["position"]
                            print(f"     Hunter title: {h['position']}")

        # Deduplicate emails
        all_emails = list(set(all_emails))

        # Email
        if not member.get("contact_email"):
            email = pick_best_email(all_emails, company)
            if email:
                updates["contact_email"] = email
                print(f"     Email: {email}")

        # About / description — enrich with SSL org and WHOIS data
        if not member.get("company_description"):
            about = contact_info.get("about") or home_info.get("about", "")
            # Supplement with SSL/WHOIS org name if about is thin
            if (not about or len(about) < 30) and ssl_org:
                about = f"{ssl_org}. {about}".strip()
            if about and len(about) > 20:
                updates["company_description"] = about[:500]
                print(f"     Description: {about[:80]}...")

        # LinkedIn (company)
        if not member.get("linkedin"):
            li = (home_info.get("social", {}).get("linkedin") or
                  contact_info.get("social", {}).get("linkedin", ""))
            if li:
                updates["linkedin"] = li
                print(f"     LinkedIn: {li}")

        # HQ location — also check WHOIS country
        if not member.get("hq_location"):
            all_text = home_info.get("about", "") + " " + contact_info.get("about", "")
            hq = extract_hq_from_text(all_text, country)
            if not hq and whois_info.get("country"):
                hq = whois_info["country"]
            if hq:
                updates["hq_location"] = hq
                print(f"     HQ: {hq}")

        _jitter_sleep()

    # ── Step 3: Search for LinkedIn contact person if still missing ──
    if not _rate_limited and not member.get("contact_name") and not updates.get("contact_name"):
        print("  -> Searching LinkedIn for contact...")
        person = search_linkedin_person(company, country)
        if person:
            if person.get("name"):
                updates["contact_name"] = person["name"]
                print(f"     Contact: {person['name']}")
            if person.get("title"):
                updates["contact_title"] = person["title"]
                print(f"     Title: {person['title']}")
            if person.get("linkedin") and not updates.get("linkedin") and not member.get("linkedin"):
                updates["linkedin"] = person["linkedin"]
                print(f"     LinkedIn: {person['linkedin']}")
        _jitter_sleep()

    # ── Step 4: Market segment from search snippets if missing ──
    if not _rate_limited and not member.get("market_segment") and not updates.get("market_segment"):
        query = f'"{company}" {country} safari travel tour operator type'
        results = search_web(query, max_results=3, use_cache=use_cache)
        snippets = " ".join(r.get("snippet", "") for r in results)
        if len(snippets) > 20:
            segment = snippets[:200].strip()
            if segment:
                updates["market_segment"] = segment
                print(f"     Segment: {segment[:80]}...")
        _jitter_sleep()

    # ── Apply updates ──
    if updates and not dry_run:
        conn = sqlite3.connect(str(DB_PATH))
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [mid]
        conn.execute(f"UPDATE members SET {set_clause} WHERE id = ?", values)
        conn.commit()
        conn.close()
        print(f"  => Updated {len(updates)} fields")
    elif updates:
        print(f"  => [DRY RUN] Would update {len(updates)} fields: {list(updates.keys())}")
    else:
        print("  => No new data found")

    return updates


# ── Main ────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="ROW Member OSINT Scraper")
    parser.add_argument("--limit", type=int, default=0, help="Max records to process (0=all)")
    parser.add_argument("--id", type=int, default=0, help="Process specific member ID")
    parser.add_argument("--dry-run", action="store_true", help="Show what would be done without updating")
    parser.add_argument("--all-fields", action="store_true", help="Process records missing ANY field (not just all empty)")
    parser.add_argument("--no-cache", action="store_true", help="Ignore cached search results")
    parser.add_argument("--segment", type=str, default="", help="Filter by market_segment (e.g. 'DMC / Tourism')")
    args = parser.parse_args()

    # Load search cache
    if not args.no_cache:
        _load_cache()
        print(f"Search cache: {len(_cache)} entries loaded")

    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row

    if args.id:
        rows = conn.execute("SELECT * FROM members WHERE id = ?", (args.id,)).fetchall()
    elif args.segment:
        rows = conn.execute("""
            SELECT * FROM members WHERE market_segment = ?
            AND (contact_email = '' OR contact_email IS NULL)
            ORDER BY company
        """, (args.segment,)).fetchall()
    elif args.all_fields:
        # Records missing at least one key field
        rows = conn.execute("""
            SELECT * FROM members WHERE
            website = '' OR contact_email = '' OR contact_name = '' OR linkedin = ''
            OR company_description = '' OR market_segment = ''
            ORDER BY company
        """).fetchall()
    else:
        # Records missing website (likely means all fields are empty)
        rows = conn.execute("""
            SELECT * FROM members WHERE
            (website = '' OR website IS NULL)
            AND (contact_email = '' OR contact_email IS NULL)
            ORDER BY company
        """).fetchall()

    conn.close()

    if args.limit > 0:
        rows = rows[:args.limit]

    print(f"=" * 60)
    print(f"ROW Member OSINT Scraper")
    print(f"Records to process: {len(rows)}")
    print(f"Mode: {'DRY RUN' if args.dry_run else 'LIVE UPDATE'}")
    print(f"=" * 60)

    log = []
    total_updates = 0

    for i, row in enumerate(rows):
        member = dict(row)
        print(f"\n--- [{i+1}/{len(rows)}] ---")
        try:
            updates = process_member(member, dry_run=args.dry_run, use_cache=not args.no_cache)
            total_updates += len(updates)
            log.append({"id": member["id"], "company": member["company"], "updates": updates})
        except KeyboardInterrupt:
            print("\n\nInterrupted! Saving log...")
            break
        except Exception as e:
            print(f"  [ERROR] {e}")
            log.append({"id": member["id"], "company": member["company"], "error": str(e)})

    # Save log
    with open(LOG_PATH, "w") as f:
        json.dump(log, f, indent=2, ensure_ascii=False)

    # Print summary
    print(f"\n{'=' * 60}")
    print(f"OSINT Complete")
    print(f"Processed: {len(log)} records")
    print(f"Total field updates: {total_updates}")
    print(f"Log saved: {LOG_PATH}")

    # Show final DB stats
    conn = sqlite3.connect(str(DB_PATH))
    cur = conn.cursor()
    total = cur.execute("SELECT COUNT(*) FROM members").fetchone()[0]
    fields = ['website', 'contact_email', 'contact_name', 'linkedin', 'company_description', 'market_segment']
    print(f"\nDatabase coverage:")
    for f in fields:
        filled = cur.execute(f"SELECT COUNT(*) FROM members WHERE {f} != '' AND {f} IS NOT NULL").fetchone()[0]
        print(f"  {f:25s} {filled:3d}/{total} ({100*filled//total}%)")
    conn.close()
    print(f"{'=' * 60}")


if __name__ == "__main__":
    main()
