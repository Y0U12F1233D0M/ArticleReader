"""curl_cffi-based fetcher for DataDome-protected sites (e.g. WSJ).
Called as subprocess: py wsj_fetch.py <url> [cookie]
Outputs JSON: {"html","status","finalUrl","referer","documentKey"}

# [ZeroLabs] 2026-08-21 7:58 PM - edited: run the full drudge unlock chain in-session
BPC's rule for wsj.com is referer_custom="https://www.drudgereport.com/". WSJ honours it,
but the decision is made on the /client?legacy=false call, NOT on the article fetch - and
only when that call carries the right header set:

    Referer: https://www.drudgereport.com/      (drudge, not the article URL)
    x-encrypted-document-key: <pageProps.encryptedDocumentKey from THIS page response>
    x-original-host: www.wsj.com
    x-original-url:  <article path only>
    x-original-referrer: (empty)

It then returns paywall.experienceOutcome.server_side_experience="wsj-refer-drudgereport",
isFree=true and a real documentKey for a NON-subscriber. That key AES-256-CTR-decrypts
pageProps.encryptedDataHash into the full body (server.js does the decrypt).

The IV rotates per request, so the key must be paired with the ciphertext from the same
page response - hence page fetch and /client happen in one session here.

DataDome 401s drudge-referred requests with no datadome cookie, while google-referred ones
pass but only ever yield the 2-paragraph teaser. So we try drudge, fall back to google, and
return whatever we got: a teaser beats nothing. Pass a datadome cookie
(SITE_CONFIGS['wsj.com'].cookie) to make the drudge attempt stick.
"""
import sys, json, re
from urllib.parse import urlparse
import curl_cffi.requests as req

DRUDGE = 'https://www.drudgereport.com/'
GOOGLE = 'https://www.google.com/'
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:154.0) Gecko/20100101 Firefox/154.0'


def doc_headers(referer):
    return {
        'User-Agent': UA,
        'Referer': referer,
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
        'Upgrade-Insecure-Requests': '1',
        'Sec-Fetch-Dest': 'document',
        'Sec-Fetch-Mode': 'navigate',
        'Sec-Fetch-Site': 'none',
        'Sec-Fetch-User': '?1',
    }


def next_data(html):
    m = re.search(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', html, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(1))['props']['pageProps']
    except Exception:
        return None


def get_document_key(session, final_url, encrypted_document_key):
    """Ask /client for the AES key, with the header set WSJ evaluates the experience on."""
    headers = {
        'User-Agent': UA,
        'Accept': '*/*',
        'Accept-Language': 'en-US,en;q=0.9',
        'Referer': DRUDGE,
        'x-encrypted-document-key': encrypted_document_key,
        'x-original-host': 'www.wsj.com',
        'x-original-referrer': '',
        'x-original-url': urlparse(final_url).path,
        'Sec-Fetch-Dest': 'empty',
        'Sec-Fetch-Mode': 'cors',
        'Sec-Fetch-Site': 'same-origin',
    }
    try:
        r = session.get('https://www.wsj.com/client?legacy=false', headers=headers, timeout=20)
        if r.status_code >= 400:
            return None
        return (r.json() or {}).get('documentKey') or None
    except Exception:
        return None


def fetch(url, cookie=None):
    # impersonation MUST match the UA above - a Firefox UA on a Chrome TLS/HTTP2
    # fingerprint is an obvious tell and DataDome 401s it.
    session = req.Session(impersonate='firefox133')
    if cookie:
        for part in cookie.split(';'):
            if '=' in part:
                k, v = part.strip().split('=', 1)
                session.cookies.set(k, v, domain='.wsj.com')

    last = None
    for referer in (DRUDGE, GOOGLE):
        r = session.get(url, headers=doc_headers(referer), timeout=25, allow_redirects=True)
        last = {
            'html': r.text,
            'status': r.status_code,
            'finalUrl': str(r.url),
            'referer': referer,
            'documentKey': None,
        }
        if r.status_code >= 400:
            continue

        pp = next_data(r.text)
        edk = (pp or {}).get('encryptedDocumentKey')
        if edk and (pp or {}).get('encryptedDataHash', {}).get('content'):
            last['documentKey'] = get_document_key(session, last['finalUrl'], edk)
        return last
    return last


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(json.dumps({'error': 'No URL provided'}))
        sys.exit(1)
    try:
        print(json.dumps(fetch(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)))
    except Exception as e:
        print(json.dumps({'error': str(e), 'status': 0, 'html': '', 'finalUrl': sys.argv[1]}))
