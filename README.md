# phish-analyzer

![CI](https://github.com/satzgits/phish-analyzer/actions/workflows/ci.yml/badge.svg)

**Triage a reported phishing email the way a SOC analyst does.** Give it raw `.eml` files.
It checks email authentication, sender identity, the mail route, links, attachments and wording.
Each finding is scored with a written reason, and the email gets a verdict
(**PHISHING / SUSPICIOUS / LOW RISK**). The indicators it finds can be exported to
[ioc-hunter](https://github.com/satzgits/ioc-hunter), which enriches them and searches the logs to see who clicked.
Python standard library only.

```bash
python samples/make_samples.py                 # 3 fictional emails
python -m phishscan samples --json out/report.json --iocs out/iocs.json
python -m pytest -q                            # 28 tests
```

## What it checks

| Area | Check | Why it matters |
|---|---|---|
| Authentication | SPF / DKIM / DMARC from the receiving server's `Authentication-Results` | Shows whether the sending server and signature really belong to the From domain |
| Sender | Reply-To or Return-Path domain different from the From domain | Replies go to the attacker |
| Sender | Display-name spoofing (`"Microsoft 365 Security" <x@random.test>`) | Phones show the name, not the address |
| Sender & links | Lookalike domains: homoglyphs (`rn`→`m`, `0`→`o`, `1`→`l`), brand + extra words (`microsoft-login`), edit distance 1, punycode `xn--` | Typosquatting |
| Route | `Received` hops read bottom-up; first public sending IP | Origin for blocking and enrichment |
| Links | Visible link text vs real `href`, raw-IP URLs, URL shorteners | The classic credential-harvest trick |
| Attachments | Risky types (`.exe .js .iso .lnk .html .one`...), macro Office files (`.xlsm .docm`), archives, double extensions (`invoice.pdf.xlsm`), SHA-256 | Malware delivery |
| Language | Urgency / credential phrases ("verify your account", "final notice") | Social-engineering pressure |

## Sample output

```
02_password_reset_lookalike.eml: PHISHING (score 95)
  From: no-reply@rnicrosoft-support.test   Subject: Action required: unusual sign-in activity - verify your account
  SPF=pass DKIM=pass DMARC=pass   origin IP: 198.51.100.23   hops: 2
  +15  display_name_spoof: display name 'Microsoft 365 Security' suggests someone other than no-reply@rnicrosoft-support.test
  +30  lookalike_domain: sender domain rnicrosoft-support.test imitates microsoft
  +20  link_text_mismatch: link shows login.microsoftonline.example but goes to 203.0.113.45
  +15  ip_url: link points to a raw IP address: 203.0.113.45
  +5   shortener: URL shortener hides the destination: bit.ly
  +10  urgency: pressure language: within 24 hours, account will be suspended, verify your account, unusual sign-in
```

That sample shows the key lesson: **SPF, DKIM and DMARC all pass**, but they only prove the mail
really came from `rnicrosoft-support.test`, not that it came from Microsoft. Authentication results alone
do not clear an email.

The invoice sample (failed authentication, a Reply-To pointing elsewhere, `Invoice_88421.pdf.xlsm`
with macros) scores 100. The legitimate newsletter scores 0.

## Analyst workflow

1. A user reports an email. Export it as `.eml` and run `phishscan` on it.
2. If the verdict is PHISHING or SUSPICIOUS, run `--iocs out/iocs.json`, then
   `python -m ioc_hunter enrich ...` and `python -m ioc_hunter hunt out/iocs.json proxy_logs/` to find
   **who else clicked**.
3. Purge the email from other mailboxes, block the sender, domain and URL, and reset passwords of anyone who
   entered credentials.

## Limitations

- It trusts the topmost `Authentication-Results` header (the one your own mail server added) and does
  not re-verify DKIM signatures cryptographically.
- The brand list for lookalikes is small and configurable in code. It does not detect every
  Unicode homoglyph.
- It does not open attachments or follow links. Use a sandbox for those.
- The samples are fictional (reserved `.example`/`.test` domains, RFC 5737 IPs, harmless placeholder
  attachments).
