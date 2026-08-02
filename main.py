# main.py
import argparse
import json
import os
from parser import parse_email
from api_checks import check_ip_abuseipdb, check_url_vt, check_urls_batch, check_hash_vt
from verdict import score_email
from utils import print_report


def run_triage(filepath, skip_urls=False, json_output=False):

    print(f'\n[*] Loading email: {filepath}')

    # ── Step 1: Parse email ──────────────────────────────────
    parsed = parse_email(filepath)
    print(f'[*] Subject   : {parsed["subject"]}')
    print(f'[*] From      : {parsed["from"]}')
    print(f'[*] Sender IP : {parsed["sender_ip"] or "Not detected"}')
    print(f'[*] URLs found: {len(parsed["urls"])}')
    print(f'[*] Attachments: {len(parsed["attachments"])}')

    # ── Step 2: IP reputation ────────────────────────────────
    ip_result = None
    if parsed['sender_ip']:
        print(f'\n[*] Checking IP reputation: {parsed["sender_ip"]}')
        ip_result = check_ip_abuseipdb(parsed['sender_ip'])
        print(f'    Abuse score: {ip_result.get("abuse_score", "N/A")}')
    else:
        print('\n[!] No external sender IP found in headers — skipping IP check')

    # ── Step 3: URL reputation ───────────────────────────────
    url_results = []
    if parsed['urls'] and not skip_urls:
        print(f'\n[*] Checking {len(parsed["urls"])} URL(s) via VirusTotal...')
        print('    Note: ~15s per URL due to VT free tier rate limit')
        url_results = check_urls_batch(parsed['urls'])
    elif skip_urls:
        print('\n[!] URL checks skipped (--skip-urls flag)')
    else:
        print('\n[!] No URLs found in email body')

    # ── Step 4: Attachment hash check ────────────────────────
    hash_results = []
    if parsed['attachments']:
        print(f'\n[*] Checking {len(parsed["attachments"])} attachment(s) via VirusTotal...')
        for att in parsed['attachments']:
            print(f'    Checking: {att["filename"]} (sha256: {att["sha256"][:20]}...)')
            result = check_hash_vt(att['sha256'])
            result['filename'] = att['filename']
            hash_results.append(result)
    else:
        print('\n[!] No attachments found')

    # ── Step 5: Score + verdict ──────────────────────────────
    verdict_result = score_email(parsed, ip_result, url_results, hash_results)

    # ── Step 6: Print report ─────────────────────────────────
    print_report(parsed, ip_result, url_results, hash_results, verdict_result)

    # ── Step 7: JSON export ──────────────────────────────────
    if json_output:
        output = {
            'email':   {
                'subject':     parsed['subject'],
                'from':        parsed['from'],
                'reply_to':    parsed['reply_to'],
                'return_path': parsed['return_path'],
                'sender_ip':   parsed['sender_ip'],
                'urls':        parsed['urls'],
                'attachments': [
                    {'filename': a['filename'], 'sha256': a['sha256']}
                    for a in parsed['attachments']
                ]
            },
            'ip_result':    ip_result,
            'url_results':  url_results,
            'hash_results': hash_results,
            'verdict':      verdict_result
        }

        os.makedirs('output', exist_ok=True)
        outfile = f'output/report_{os.path.basename(filepath)}.json'
        with open(outfile, 'w') as f:
            json.dump(output, f, indent=2)
        print(f'[*] JSON report saved to: {outfile}')


# ── CLI ──────────────────────────────────────────────────────
if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        description='Phishing Email Triage Tool — analyze .eml files for threat indicators'
    )
    parser.add_argument(
        'file',
        help='Path to the .eml file to analyze'
    )
    parser.add_argument(
        '--skip-urls',
        action='store_true',
        help='Skip VirusTotal URL checks (faster, useful for testing)'
    )
    parser.add_argument(
        '--json',
        action='store_true',
        dest='json_output',
        help='Export full report as JSON to output/ folder'
    )

    args = parser.parse_args()
    run_triage(args.file, skip_urls=args.skip_urls, json_output=args.json_output)