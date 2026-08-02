# api_checks.py
import os
import time
import requests
from dotenv import load_dotenv

load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

VT_BASE      = 'https://www.virustotal.com/api/v3'
ABUSEIPDB_BASE = 'https://api.abuseipdb.com/api/v2'


# ──────────────────────────────────────────────
# VirusTotal — URL reputation check
# ──────────────────────────────────────────────

def check_url_vt(url):
    """
    Submit a URL to VirusTotal and return reputation result.
    Returns dict with: url, malicious, suspicious, harmless, undetected, status
    """
    headers = {'x-apikey': VT_API_KEY}

    # Step 1 — Submit URL
    try:
        response = requests.post(
            f'{VT_BASE}/urls',
            headers=headers,
            data={'url': url},
            timeout=10
        )
        response.raise_for_status()
    except requests.RequestException as e:
        return {'url': url, 'error': str(e), 'status': 'error'}

    analysis_id = response.json().get('data', {}).get('id')
    if not analysis_id:
        return {'url': url, 'error': 'No analysis ID returned', 'status': 'error'}

    # Step 2 — Poll for result (max 5 attempts, 15s apart)
    for attempt in range(5):
        time.sleep(15)
        try:
            poll = requests.get(
                f'{VT_BASE}/analyses/{analysis_id}',
                headers=headers,
                timeout=10
            )
            poll.raise_for_status()
        except requests.RequestException as e:
            return {'url': url, 'error': str(e), 'status': 'error'}

        data   = poll.json().get('data', {})
        status = data.get('attributes', {}).get('status')

        if status == 'completed':
            stats = data['attributes']['stats']
            return {
                'url':         url,
                'malicious':   stats.get('malicious', 0),
                'suspicious':  stats.get('suspicious', 0),
                'harmless':    stats.get('harmless', 0),
                'undetected':  stats.get('undetected', 0),
                'status':      'completed'
            }

    return {'url': url, 'error': 'Timed out waiting for analysis', 'status': 'timeout'}


# ──────────────────────────────────────────────
# VirusTotal — File hash check
# ──────────────────────────────────────────────

def check_hash_vt(sha256):
    """
    Check a file hash against VirusTotal.
    Returns dict with: hash, malicious, suspicious, harmless, undetected, status
    """
    headers = {'x-apikey': VT_API_KEY}

    try:
        response = requests.get(
            f'{VT_BASE}/files/{sha256}',
            headers=headers,
            timeout=10
        )
    except requests.RequestException as e:
        return {'hash': sha256, 'error': str(e), 'status': 'error'}

    if response.status_code == 404:
        return {'hash': sha256, 'status': 'not_found', 'malicious': 0}

    if response.status_code != 200:
        return {'hash': sha256, 'error': f'HTTP {response.status_code}', 'status': 'error'}

    stats = response.json()['data']['attributes']['last_analysis_stats']
    return {
        'hash':        sha256,
        'malicious':   stats.get('malicious', 0),
        'suspicious':  stats.get('suspicious', 0),
        'harmless':    stats.get('harmless', 0),
        'undetected':  stats.get('undetected', 0),
        'status':      'completed'
    }


# ──────────────────────────────────────────────
# AbuseIPDB — IP reputation check
# ──────────────────────────────────────────────

def check_ip_abuseipdb(ip):
    """
    Check an IP address against AbuseIPDB.
    Returns dict with: ip, abuse_score, country, isp, total_reports, status
    """
    headers = {
        'Key':    ABUSEIPDB_API_KEY,
        'Accept': 'application/json'
    }
    params = {
        'ipAddress':    ip,
        'maxAgeInDays': 90
    }

    try:
        response = requests.get(
            f'{ABUSEIPDB_BASE}/check',
            headers=headers,
            params=params,
            timeout=10
        )
        response.raise_for_status()
    except requests.RequestException as e:
        return {'ip': ip, 'error': str(e), 'status': 'error'}

    data = response.json().get('data', {})
    return {
        'ip':            ip,
        'abuse_score':   data.get('abuseConfidenceScore', 0),
        'country':       data.get('countryCode', 'N/A'),
        'isp':           data.get('isp', 'N/A'),
        'total_reports': data.get('totalReports', 0),
        'status':        'completed'
    }


# ──────────────────────────────────────────────
# Rate-limit safe wrapper for multiple URLs
# ──────────────────────────────────────────────

def check_urls_batch(urls):
    """
    Check a list of URLs with a 16s delay between each call
    to stay under VT free tier (4 req/min limit).
    """
    results = []
    for i, url in enumerate(urls):
        print(f'  Checking URL {i+1}/{len(urls)}: {url[:60]}...')
        result = check_url_vt(url)
        results.append(result)
        if i < len(urls) - 1:
            time.sleep(16)  # VT free tier rate limit buffer
    return results