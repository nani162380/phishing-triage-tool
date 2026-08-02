# utils.py
import re
from colorama import init, Fore, Style

init(autoreset=True)


# ──────────────────────────────────────────────
# Email Parsing Helpers
# ──────────────────────────────────────────────

def extract_sender_ip(received_headers, extra_headers=None):
    """
    Pull first external IP from Received headers.
    Checks both [bracket] and (parenthesis) IP formats.
    Falls back to X-Sender-IP header if nothing found in Received.
    """
    ip_pattern = re.compile(r'[\[\(](\d{1,3}(?:\.\d{1,3}){3})[\]\)]')

    for header in reversed(received_headers):
        match = ip_pattern.search(header)
        if match:
            ip = match.group(1)
            if not (ip.startswith('127.') or
                    ip.startswith('10.') or
                    ip.startswith('192.168.') or
                    ip.startswith('172.')):
                return ip

    # Fallback: X-Sender-IP header (used by Microsoft/Exchange)
    if extra_headers:
        for h in extra_headers:
            match = re.search(r'(\d{1,3}(?:\.\d{1,3}){3})', h)
            if match:
                return match.group(1)

    return None


def extract_urls(text):
    """
    Extract all URLs from email body.
    """
    url_pattern = re.compile(r'https?://[^\s<>"\'{}|\\^`\[\]]+')
    urls = url_pattern.findall(text)
    cleaned = [u.rstrip('.,;)>') for u in urls]
    return list(set(cleaned))


# ──────────────────────────────────────────────
# Authentication Helpers
# ──────────────────────────────────────────────

def parse_auth_results(auth_header):
    """
    Parse Authentication-Results header.
    Handles: pass, fail, softfail, temperror, none, neutral
    Also extracts compauth (Microsoft composite auth).
    """
    auth_lower = auth_header.lower()

    def extract_result(protocol):
        pattern = re.compile(rf'{protocol}=(\w+)')
        match = pattern.search(auth_lower)
        return match.group(1) if match else 'none'

    compauth = extract_result('compauth')
    compauth_reason = None
    reason_match = re.search(r'compauth=\w+\s+reason=(\d+)', auth_lower)
    if reason_match:
        compauth_reason = reason_match.group(1)

    return {
        'spf':             extract_result('spf'),
        'dkim':            extract_result('dkim'),
        'dmarc':           extract_result('dmarc'),
        'compauth':        compauth,
        'compauth_reason': compauth_reason
    }


def extract_domain(email_str):
    """
    Extract domain from an email address string.
    """
    match = re.search(r'@([\w.\-]+)', email_str)
    return match.group(1).lower() if match else None


def check_spoofing_indicators(parsed_email):
    """
    Compare From vs Reply-To and Return-Path domains.
    Domain mismatches alone are LOW confidence — normal in marketing mail.
    """
    flags = []

    from_domain        = extract_domain(parsed_email['from'])
    reply_to_domain    = extract_domain(parsed_email['reply_to'])
    return_path_domain = extract_domain(parsed_email['return_path'])

    if reply_to_domain and from_domain and reply_to_domain != from_domain:
        flags.append(
            f'[LOW] Reply-To domain mismatch: '
            f'{from_domain} → {reply_to_domain} '
            f'(normal in marketing mail, low signal alone)'
        )

    if return_path_domain and from_domain and return_path_domain != from_domain:
        flags.append(
            f'[LOW] Return-Path domain mismatch: '
            f'{from_domain} → {return_path_domain} '
            f'(normal in bulk mail, low signal alone)'
        )

    return flags


def check_return_path_anomalies(return_path):
    """
    Flag suspicious Return-Path patterns never seen in legitimate mail.
    """
    flags = []
    rp = return_path.lower()

    if rp.startswith('root@'):
        flags.append(
            '[HIGH] Return-Path sent as root@ — no legitimate mail server does this'
        )

    vps_patterns = [
        r'ubuntu-s-\d+vcpu',    # DigitalOcean slug
        r'ip-\d+-\d+-\d+-\d+',  # AWS EC2 internal hostname
        r'linode\.com',
        r'vultr\.com',
    ]

    for pattern in vps_patterns:
        if re.search(pattern, rp):
            flags.append(
                '[HIGH] Return-Path contains raw VPS hostname — phishing infrastructure indicator'
            )
            break

    return flags


# ──────────────────────────────────────────────
# Terminal Colors
# ──────────────────────────────────────────────

SEVERITY_COLORS = {
    '[CRITICAL]':   Fore.RED + Style.BRIGHT,
    '[HIGH]':       Fore.RED,
    '[MEDIUM]':     Fore.YELLOW,
    '[LOW-MEDIUM]': Fore.YELLOW,
    '[LOW]':        Fore.CYAN,
    '[INFO]':       Fore.WHITE,
}

VERDICT_COLORS = {
    'MALICIOUS':  Fore.RED   + Style.BRIGHT,
    'SUSPICIOUS': Fore.YELLOW + Style.BRIGHT,
    'CLEAN':      Fore.GREEN  + Style.BRIGHT,
}


# ──────────────────────────────────────────────
# Report Printer
# ──────────────────────────────────────────────

def print_report(parsed_email, ip_result, url_results, hash_results, verdict_result):

    sep = '─' * 60

    print(f'\n{sep}')
    print('  PHISHING EMAIL TRIAGE REPORT')
    print(sep)

    # ── Email metadata ───────────────────────────────────────
    print(f'\n{Style.BRIGHT}EMAIL METADATA{Style.RESET_ALL}')
    print(f'  Subject     : {parsed_email["subject"]}')
    print(f'  From        : {parsed_email["from"]}')
    print(f'  Reply-To    : {parsed_email["reply_to"] or "N/A"}')
    print(f'  Return-Path : {parsed_email["return_path"] or "N/A"}')
    print(f'  Sender IP   : {parsed_email["sender_ip"] or "Not found"}')

    # ── Auth results ─────────────────────────────────────────
    print(f'\n{Style.BRIGHT}AUTHENTICATION{Style.RESET_ALL}')
    auth = verdict_result['auth']
    for protocol in ('spf', 'dkim', 'dmarc'):
        result = auth[protocol]
        if result == 'pass':
            color = Fore.GREEN
        elif result in ('fail', 'softfail'):
            color = Fore.RED
        else:
            color = Fore.YELLOW
        print(f'  {protocol.upper():<6}: {color}{result.upper()}{Style.RESET_ALL}')

    # ── IP reputation ────────────────────────────────────────
    print(f'\n{Style.BRIGHT}IP REPUTATION{Style.RESET_ALL}')
    if ip_result and ip_result.get('status') == 'completed':
        abuse = ip_result['abuse_score']
        color = Fore.RED if abuse >= 80 else (Fore.YELLOW if abuse >= 40 else Fore.GREEN)
        print(f'  IP      : {ip_result["ip"]}')
        print(f'  Score   : {color}{abuse}/100{Style.RESET_ALL}')
        print(f'  ISP     : {ip_result.get("isp", "N/A")}')
        print(f'  Country : {ip_result.get("country", "N/A")}')
        print(f'  Reports : {ip_result.get("total_reports", 0)}')
    elif ip_result and ip_result.get('status') == 'error':
        print(f'  {Fore.YELLOW}Could not retrieve IP data{Style.RESET_ALL}')
    else:
        print('  No IP reputation available.')

    # ── URL results ──────────────────────────────────────────
    print(f'\n{Style.BRIGHT}URL ANALYSIS{Style.RESET_ALL}')
    if not url_results:
        print('  Skipped or no URLs.')
    for r in url_results:
        if r.get('status') == 'completed':
            mal = r.get('malicious', 0)
            sus = r.get('suspicious', 0)
            color = Fore.RED if mal > 0 else (Fore.YELLOW if sus > 0 else Fore.GREEN)
            label = 'MALICIOUS' if mal > 0 else ('SUSPICIOUS' if sus > 0 else 'CLEAN')
            print(f'  {color}[{label}]{Style.RESET_ALL} {r["url"][:70]}')
            print(f'           Malicious: {mal} | Suspicious: {sus} | Harmless: {r.get("harmless", 0)}')
        else:
            print(f'  {Fore.YELLOW}[ERROR]{Style.RESET_ALL} {r["url"][:70]}')

    # ── Attachments ──────────────────────────────────────────
    print(f'\n{Style.BRIGHT}ATTACHMENTS{Style.RESET_ALL}')
    if not hash_results:
        print('  No attachments.')
    for r in hash_results:
        mal = r.get('malicious', 0)
        color = Fore.RED if mal > 0 else Fore.GREEN
        label = 'MALICIOUS' if mal > 0 else 'CLEAN'
        print(f'  {color}[{label}]{Style.RESET_ALL} {r.get("filename", "unknown")} — {mal} engines flagged')

    # ── Flags ────────────────────────────────────────────────
    print(f'\n{Style.BRIGHT}TRIAGE FLAGS{Style.RESET_ALL}')
    if not verdict_result['flags']:
        print(f'  {Fore.GREEN}No suspicious indicators detected.{Style.RESET_ALL}')
    for flag in verdict_result['flags']:
        color = Fore.WHITE
        for level, c in SEVERITY_COLORS.items():
            if flag.startswith(level):
                color = c
                break
        print(f'  {color}{flag}{Style.RESET_ALL}')

    # ── Verdict ──────────────────────────────────────────────
    verdict = verdict_result['verdict']
    score   = verdict_result['score']
    color   = VERDICT_COLORS[verdict]

    print(f'\n{sep}')
    print(f'  VERDICT : {color}{verdict}{Style.RESET_ALL}')
    print(f'  SCORE   : {score}/100')
    print(f'{sep}\n')