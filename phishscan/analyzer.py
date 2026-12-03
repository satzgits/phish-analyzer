"""Analyse a raw email (.eml) the way a SOC analyst triages a reported phish.

Checks
  authentication   SPF / DKIM / DMARC results from the receiving server's Authentication-Results
  sender           From vs Reply-To vs Return-Path domains, display-name spoofing, lookalike domains
  route            Received hops (read bottom-up), first external sending IP
  links            visible text vs real href, IP-literal URLs, URL shorteners, lookalike domains
  attachments      risky extensions, double extensions, macro-enabled Office files, SHA-256
  language         urgency / credential-request phrases
Every finding adds points with a written reason; the total gives a verdict.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

BRANDS = ["microsoft", "office365", "outlook", "google", "paypal", "amazon", "apple", "netflix",
          "linkedin", "dhl", "fedex", "sbi", "hdfcbank", "icicibank", "sophos"]
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a")]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy", "shorturl.at"}
RISKY_EXT = {".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".bat", ".cmd", ".ps1", ".lnk",
             ".iso", ".img", ".vhd", ".html", ".htm", ".svg", ".one", ".msi", ".jar"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".xlsb"}
ARCHIVE_EXT = {".zip", ".rar", ".7z"}
URGENCY = ["urgent", "immediately", "within 24 hours", "account will be suspended", "verify your account",
           "unusual sign-in", "confirm your password", "payment overdue", "final notice", "action required",
           "click below", "invoice attached", "reset your password"]
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
RECEIVED_IP_RE = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")
AUTH_RE = {k: re.compile(rf"\b{k}=(\w+)", re.I) for k in ("spf", "dkim", "dmarc")}

WEIGHTS = {
    "spf_fail": 20, "dkim_fail": 10, "dmarc_fail": 25, "reply_to_mismatch": 15, "return_path_mismatch": 5,
    "display_name_spoof": 15, "lookalike_domain": 30, "link_text_mismatch": 20, "ip_url": 15,
    "shortener": 5, "risky_attachment": 35, "macro_attachment": 30, "double_extension": 20,
    "archive_attachment": 10, "urgency": 10,
}


@dataclass
class Finding:
    check: str
    points: int
    detail: str


@dataclass
class Report:
    file: str
    subject: str
    sender: str
    auth: dict[str, str]
    hops: list[str]
    origin_ip: str | None
    urls: list[str]
    attachments: list[dict]
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(100, sum(f.points for f in self.findings))

    @property
    def verdict(self) -> str:
        return "PHISHING" if self.score >= 60 else "SUSPICIOUS" if self.score >= 30 else "LOW RISK"

    def iocs(self) -> list[dict]:
        """Indicators in ioc-hunter's JSON format, so they can be enriched and hunted."""
        out = [{"type": "url", "value": u} for u in self.urls]
        out += [{"type": "domain", "value": d} for d in sorted({host_of(u) for u in self.urls} - {""})]
        if self.origin_ip:
            out.append({"type": "ipv4", "value": self.origin_ip})
        if self.sender:
            out.append({"type": "email", "value": self.sender})
        out += [{"type": "sha256", "value": a["sha256"]} for a in self.attachments]
        return out

    def to_dict(self) -> dict:
        return {"file": self.file, "subject": self.subject, "sender": self.sender, "verdict": self.verdict,
                "score": self.score, "auth": self.auth, "origin_ip": self.origin_ip, "hops": self.hops,
                "urls": self.urls, "attachments": self.attachments,
                "findings": [f.__dict__ for f in self.findings], "iocs": self.iocs()}


def domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip(">") if "@" in address else ""


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def registered_name(domain: str) -> str:
    """'login.micros0ft-support.test' -> 'micros0ft-support' (the label before the TLD)."""
    labels = domain.lower().split(".")
    return labels[-2] if len(labels) >= 2 else domain


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike_brand(domain: str) -> str | None:
    """Return the brand a domain imitates (paypa1, rnicrosoft, microsoft-support), else None."""
    if not domain:
        return None
    if "xn--" in domain:
        return "punycode (internationalised) domain"
    name = registered_name(domain)
    normalised = name
    for fake, real in HOMOGLYPHS:
        normalised = normalised.replace(fake, real)
    for brand in BRANDS:
        if name == brand:
            return None                         # the real brand's own domain name
        parts = re.split(r"[-_.]", normalised)
        if normalised == brand or brand in parts or (len(brand) >= 5 and levenshtein(name, brand) <= 1):
            return brand
    return None


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def _is_public(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    private = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                  "127.0.0.0/8", "169.254.0.0/16")]
    return not any(addr in n for n in private)


def analyze_message(msg: EmailMessage, file: str = "") -> Report:
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    from_dom = domain_of(from_addr)
    reply_dom = domain_of(parseaddr(str(msg.get("Reply-To", "")))[1])
    return_dom = domain_of(parseaddr(str(msg.get("Return-Path", "")))[1])

    auth_header = str(msg.get("Authentication-Results", ""))   # topmost = added by our own server
    auth = {k: (m.group(1).lower() if (m := rx.search(auth_header)) else "none") for k, rx in AUTH_RE.items()}

    received = [str(h) for h in msg.get_all("Received", [])]
    hops = list(reversed(received))                            # oldest first
    origin_ip = next((ip for h in hops for ip in RECEIVED_IP_RE.findall(h) if _is_public(ip)), None)

    text_parts, html_parts, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        if name or part.get_content_disposition() == "attachment":
            payload = part.get_payload(decode=True) or b""
            attachments.append({"filename": name or "(unnamed)", "content_type": part.get_content_type(),
                                "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()})
        elif part.get_content_type() == "text/plain":
            text_parts.append(part.get_content())
        elif part.get_content_type() == "text/html":
            html_parts.append(part.get_content())

    links: list[tuple[str, str]] = []
    for html in html_parts:
        p = _LinkParser()
        p.feed(html)
        links += p.links
    urls = sorted({u.rstrip(".,") for t in text_parts + html_parts for u in URL_RE.findall(t)}
                  | {h for h, _ in links if h and h.lower().startswith("http")})

    report = Report(file=file, subject=str(msg.get("Subject", "")), sender=from_addr.lower(), auth=auth,
                    hops=hops, origin_ip=origin_ip, urls=urls, attachments=attachments)
    add = lambda check, detail: report.findings.append(Finding(check, WEIGHTS[check], detail))  # noqa: E731

    # --- authentication
    if auth["spf"] in ("fail", "softfail"):
        add("spf_fail", f"SPF {auth['spf']}: the sending server is not allowed to send for {from_dom}")
    if auth["dkim"] in ("fail", "none", "neutral"):
        add("dkim_fail", f"DKIM {auth['dkim']}: message not signed (or signature broken) by the sender's domain")
    if auth["dmarc"] in ("fail",):
        add("dmarc_fail", f"DMARC fail: From domain {from_dom} is not aligned with a passing SPF/DKIM")
    # --- sender identity
    if reply_dom and reply_dom != from_dom:
        add("reply_to_mismatch", f"replies go to {reply_dom}, not the sender's domain {from_dom}")
    if return_dom and return_dom != from_dom:
        add("return_path_mismatch", f"bounce address domain {return_dom} differs from From domain {from_dom}")
    name_l = from_name.lower()
    shown = re.search(r"[\w.+-]+@[\w.-]+", name_l)
    if (shown and domain_of(shown.group(0)) != from_dom) or any(
            b in name_l.replace(" ", "") and b not in from_dom for b in BRANDS):
        add("display_name_spoof", f"display name '{from_name}' suggests someone other than {from_addr}")
    if brand := lookalike_brand(from_dom):
        add("lookalike_domain", f"sender domain {from_dom} imitates {brand}")
    # --- links
    for href, text in links:
        shown_url = URL_RE.search(text)
        if shown_url and host_of(shown_url.group(0)) != host_of(href):
            add("link_text_mismatch", f"link shows {host_of(shown_url.group(0))} but goes to {host_of(href)}")
    seen_hosts = set()
    for url in urls:
        host = host_of(url)
        if host in seen_hosts:
            continue
        seen_hosts.add(host)
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            add("ip_url", f"link points to a raw IP address: {host}")
        if host in SHORTENERS:
            add("shortener", f"URL shortener hides the destination: {host}")
        if (brand := lookalike_brand(host)) and host != from_dom:
            add("lookalike_domain", f"link domain {host} imitates {brand}")
    # --- attachments
    for a in attachments:
        name = a["filename"].lower()
        exts = re.findall(r"\.[a-z0-9]{1,5}", name)
        last = exts[-1] if exts else ""
        if last in RISKY_EXT:
            add("risky_attachment", f"attachment {a['filename']} has a dangerous type ({last})")
        if last in MACRO_EXT:
            add("macro_attachment", f"attachment {a['filename']} is a macro-enabled Office file")
        if last in ARCHIVE_EXT:
            add("archive_attachment", f"attachment {a['filename']} is an archive (can hide executables)")
        if len(exts) >= 2 and exts[-2] in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"} \
                and last in RISKY_EXT | MACRO_EXT | ARCHIVE_EXT:
            add("double_extension", f"attachment {a['filename']} uses a double extension to look harmless")
    # --- language
    body = " ".join(text_parts + html_parts + [report.subject]).lower()
    hits = [w for w in URGENCY if w in body]
    if len(hits) >= 2:
        add("urgency", f"pressure language: {', '.join(hits[:4])}")
    return report


def analyze_file(path: str) -> Report:
    with open(path, "rb") as fh:
        msg = BytesParser(policy=policy.default).parse(fh)
    return analyze_message(msg, file=path)
