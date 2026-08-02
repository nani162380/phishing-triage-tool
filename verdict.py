# verdict.py
from utils import parse_auth_results, check_spoofing_indicators, check_return_path_anomalies


def score_email(parsed_email, ip_result, url_results, hash_results):
    """
    Score all signals and return a verdict dict.

    Scoring philosophy:
    - Domain mismatches alone = low weight (common in legit bulk mail)
    - Mismatches only become meaningful when stacked with auth failures / bad IP / bad URLs
    - Each signal category has a cap to prevent one noisy signal dominating the score

    Risk score: 0-100
    0-30  → CLEAN
    31-60 → SUSPICIOUS
    61+   → MALICIOUS
    """
    score = 0
    flags = []

    # ── Auth checks ──────────────────────────────────────────────────────────
    auth          = parse_auth_results(parsed_email['auth_results'])
    auth_failures = 0

    if auth['spf'] in ('fail', 'softfail'):
        score        += 20
        auth_failures += 1
        label         = 'FAIL' if auth['spf'] == 'fail' else 'SOFTFAIL'
        flags.append(f'[HIGH] SPF {label} — sender domain not authorised')

    elif auth['spf'] == 'temperror':
        score        += 10
        auth_failures += 1
        flags.append('[MEDIUM] SPF TEMPERROR — DNS lookup failed, suspicious on a claimed bank domain')

    if auth['dkim'] == 'fail':
        score        += 20
        auth_failures += 1
        flags.append('[HIGH] DKIM FAIL — email signature invalid or missing')

    elif auth['dkim'] == 'none':
        score        += 15
        auth_failures += 1
        flags.append('[MEDIUM] DKIM NONE — email not signed at all, expected for any legitimate financial institution')

    if auth['dmarc'] == 'fail':
        score        += 20
        auth_failures += 1
        flags.append('[HIGH] DMARC FAIL — domain policy violated')

    elif auth['dmarc'] == 'temperror':
        score        += 10
        auth_failures += 1
        flags.append('[MEDIUM] DMARC TEMPERROR — DNS error during DMARC lookup')

    if auth.get('compauth') == 'fail':
        score        += 20
        auth_failures += 1
        reason = auth.get('compauth_reason', 'unknown')
        flags.append(f'[HIGH] Microsoft composite auth FAIL (reason={reason}) — Exchange flagged as likely spoofed')

    # ── Spoofing indicators ──────────────────────────────────────────────────
    spoof_flags = check_spoofing_indicators(parsed_email)
    for f in spoof_flags:
        if auth_failures >= 2:
            score += 15
            flags.append(f.replace('[LOW]', '[MEDIUM] Domain mismatch stacked with auth failures —'))
        elif auth_failures == 1:
            score += 8
            flags.append(f.replace('[LOW]', '[LOW-MEDIUM]'))
        else:
            score += 5
            flags.append(f)

    # ── Return-Path anomalies ────────────────────────────────────────────────
    rp_flags = check_return_path_anomalies(parsed_email.get('return_path', ''))
    for f in rp_flags:
        score += 20
        flags.append(f)

    # ── IP reputation ────────────────────────────────────────────────────────
    if ip_result and ip_result.get('status') == 'completed':
        abuse_score = ip_result.get('abuse_score', 0)

        if abuse_score >= 80:
            score += 30
            flags.append(
                f"[HIGH] Sender IP {ip_result['ip']} abuse score: "
                f"{abuse_score}/100 ({ip_result.get('total_reports', 0)} reports, "
                f"ISP: {ip_result.get('isp', 'N/A')}, "
                f"Country: {ip_result.get('country', 'N/A')})"
            )
        elif abuse_score >= 40:
            score += 15
            flags.append(
                f"[MEDIUM] Sender IP {ip_result['ip']} abuse score: "
                f"{abuse_score}/100 (moderate risk)"
            )
        elif abuse_score > 0:
            score += 5
            flags.append(
                f"[LOW] Sender IP {ip_result['ip']} has minor abuse history "
                f"(score: {abuse_score}/100)"
            )

    # ── URL reputation ───────────────────────────────────────────────────────
    for url_result in url_results:
        if url_result.get('status') == 'completed':
            mal = url_result.get('malicious', 0)
            sus = url_result.get('suspicious', 0)

            if mal > 0:
                score += 30
                flags.append(
                    f"[HIGH] Malicious URL detected: {url_result['url'][:70]} "
                    f"({mal} engines flagged malicious, {sus} suspicious)"
                )
            elif sus > 0:
                score += 15
                flags.append(
                    f"[MEDIUM] Suspicious URL: {url_result['url'][:70]} "
                    f"({sus} engines flagged suspicious)"
                )

        elif url_result.get('status') == 'error':
            flags.append(f"[INFO] Could not check URL: {url_result['url'][:70]}")

    # ── Attachment hash reputation ───────────────────────────────────────────
    for hash_result in hash_results:
        if hash_result.get('status') == 'completed':
            mal = hash_result.get('malicious', 0)
            sus = hash_result.get('suspicious', 0)

            if mal > 0:
                score += 40
                flags.append(
                    f"[CRITICAL] Malicious attachment: hash {hash_result['hash'][:20]}... "
                    f"flagged by {mal} engines"
                )
            elif sus > 0:
                score += 20
                flags.append(
                    f"[MEDIUM] Suspicious attachment: hash flagged by {sus} engines"
                )

        elif hash_result.get('status') == 'not_found':
            score += 10
            flags.append(
                f"[LOW] Attachment hash not found on VirusTotal — unseen file, treat with caution"
            )

    # ── Cap + verdict ────────────────────────────────────────────────────────
    score = min(score, 100)

    if score >= 61:
        verdict = 'MALICIOUS'
    elif score >= 31:
        verdict = 'SUSPICIOUS'
    else:
        verdict = 'CLEAN'

    return {
        'verdict':     verdict,
        'score':       score,
        'flags':       flags,
        'auth':        auth,
        'spoof_flags': spoof_flags
    }