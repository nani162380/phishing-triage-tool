# parser.py
import email
import hashlib
from email import policy
from email.parser import BytesParser
from utils import extract_sender_ip, extract_urls


def parse_email(filepath):
    """
    Parse a .eml file and return a structured dict with all triage-relevant data.
    """
    with open(filepath, 'rb') as f:
        msg = BytesParser(policy=policy.default).parse(f)

    # --- Headers ---
    from_header    = str(msg['From'] or '')
    reply_to       = str(msg['Reply-To'] or '')
    return_path    = str(msg['Return-Path'] or '')
    subject        = str(msg['Subject'] or '')
    auth_results   = str(msg['Authentication-Results'] or '')
    received_hdrs  = msg.get_all('Received') or []

    # --- Sender IP ---
    x_sender_ip_hdrs = msg.get_all('X-Sender-IP') or []
    sender_ip = extract_sender_ip(received_hdrs, extra_headers=x_sender_ip_hdrs)
    # --- Body + URLs ---
    body_text = ''
    body_html = ''

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition  = str(part.get_content_disposition() or '')

            if 'attachment' in disposition:
                continue  # handle attachments separately below

            if content_type == 'text/plain':
                body_text = part.get_payload(decode=True).decode('utf-8', errors='ignore')
            elif content_type == 'text/html':
                body_html = part.get_payload(decode=True).decode('utf-8', errors='ignore')
    else:
        body_text = msg.get_payload(decode=True).decode('utf-8', errors='ignore')

    # Extract URLs from both plain text and HTML
    all_text = body_text + ' ' + body_html
    urls = extract_urls(all_text)

    # --- Attachments ---
    attachments = []
    if msg.is_multipart():
        for part in msg.walk():
            disposition = str(part.get_content_disposition() or '')
            if 'attachment' in disposition:
                filename = part.get_filename() or 'unknown'
                data     = part.get_payload(decode=True) or b''
                md5      = hashlib.md5(data).hexdigest()
                sha256   = hashlib.sha256(data).hexdigest()
                attachments.append({
                    'filename': filename,
                    'md5':      md5,
                    'sha256':   sha256,
                    'size':     len(data)
                })

    return {
        'subject':        subject,
        'from':           from_header,
        'reply_to':       reply_to,
        'return_path':    return_path,
        'auth_results':   auth_results,
        'received':       received_hdrs,
        'sender_ip':      sender_ip,
        'body_text':      body_text,
        'body_html':      body_html,
        'urls':           urls,
        'attachments':    attachments
    }