import json
import sys
from email.message import EmailMessage
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phishscan.analyzer import analyze_file, analyze_message, levenshtein, lookalike_brand  # noqa: E402
from phishscan.cli import main  # noqa: E402

SAMPLES = ROOT / "samples"


def msg(frm="a@good.example", auth="spf=pass; dkim=pass; dmarc=pass", text="hello", html=None,
        reply_to=None, attachments=(), received=()):
    m = EmailMessage()
    for r in received:
        m["Received"] = r
    m["Authentication-Results"] = "mx; " + auth
    m["From"] = frm
    m["Return-Path"] = frm.split("<")[-1].strip(">")
    if reply_to:
        m["Reply-To"] = reply_to
    m["Subject"] = "hi"
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    for name, data in attachments:
        m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return analyze_message(m)


def checks(report):
    return {f.check for f in report.findings}


def test_clean_mail_is_low_risk():
    r = msg()
    assert r.findings == [] and r.verdict == "LOW RISK"


def test_auth_failures():
    r = msg(auth="spf=softfail; dkim=none; dmarc=fail")
    assert {"spf_fail", "dkim_fail", "dmarc_fail"} <= checks(r)
    assert r.auth == {"spf": "softfail", "dkim": "none", "dmarc": "fail"}


def test_missing_auth_header_counts_as_unsigned():
    m = EmailMessage()
    m["From"] = "a@good.example"
    m.set_content("x")
    assert analyze_message(m).auth["dkim"] == "none"


def test_reply_to_and_display_name_spoof():
    r = msg(frm='"PayPal Support" <help@random-mailer.example>', reply_to="x@other.example")
    assert {"reply_to_mismatch", "display_name_spoof"} <= checks(r)


def test_display_name_with_other_email_address():
    r = msg(frm='"ceo@corp.example" <ceo.office@freemail.example>')
    assert "display_name_spoof" in checks(r)


@pytest.mark.parametrize("domain,brand", [
    ("rnicrosoft-support.test", "microsoft"), ("paypa1.example", "paypal"), ("microsoft-login.example", "microsoft"),
    ("amazonn.example", "amazon"), ("xn--pypal-4ve.example", "punycode (internationalised) domain"),
])
def test_lookalike_domains(domain, brand):
    assert lookalike_brand(domain) == brand


@pytest.mark.parametrize("domain", ["microsoft.com", "shop.example.org", "corp.example", "applebees.example"])
def test_not_lookalikes(domain):
    assert lookalike_brand(domain) is None


def test_levenshtein():
    assert levenshtein("paypal", "paypa1") == 1 and levenshtein("abc", "abc") == 0 and levenshtein("", "ab") == 2


def test_link_text_mismatch_ip_url_and_shortener():
    html = ('<a href="http://203.0.113.45/login">https://bank.example/login</a>'
            '<a href="https://bit.ly/abc">here</a>')
    r = msg(html=html)
    assert {"link_text_mismatch", "ip_url", "shortener"} <= checks(r)


def test_honest_link_is_fine():
    r = msg(html='<a href="https://good.example/a">https://good.example/a</a>')
    assert "link_text_mismatch" not in checks(r)


@pytest.mark.parametrize("name,check", [
    ("invoice.pdf.exe", "double_extension"), ("report.xlsm", "macro_attachment"), ("scan.iso", "risky_attachment"),
    ("files.zip", "archive_attachment"), ("payload.js", "risky_attachment"),
])
def test_attachment_checks(name, check):
    r = msg(attachments=[(name, b"data")])
    assert check in checks(r)
    assert r.attachments[0]["sha256"] == "3a6eb0790f39ac87c94f3856b2dd2c5d110e6811602261a9a923d3bb23adc8b7"


def test_plain_pdf_attachment_is_fine():
    assert msg(attachments=[("report.pdf", b"%PDF")]).findings == []


def test_urgency_needs_two_phrases():
    assert "urgency" not in checks(msg(text="this is urgent"))
    assert "urgency" in checks(msg(text="URGENT: verify your account immediately"))


def test_origin_ip_is_first_public_hop():
    r = msg(received=["from edge ([10.0.0.25]) by mx01; date",
                      "from evil ([198.51.100.23]) by edge; date"])
    assert r.origin_ip == "198.51.100.23"
    assert r.hops[0].startswith("from evil")      # oldest first


def test_samples_verdicts():
    verdicts = {p.name: analyze_file(str(p)).verdict for p in sorted(SAMPLES.glob("*.eml"))}
    assert verdicts == {"01_invoice_macro.eml": "PHISHING", "02_password_reset_lookalike.eml": "PHISHING",
                        "03_legit_newsletter.eml": "LOW RISK"}


def test_lookalike_passes_auth_but_still_phishing():
    """SPF/DKIM/DMARC 'pass' only proves the mail came from rnicrosoft-support.test - not that it is Microsoft."""
    r = analyze_file(str(SAMPLES / "02_password_reset_lookalike.eml"))
    assert r.auth == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert {"lookalike_domain", "link_text_mismatch", "ip_url", "display_name_spoof"} <= checks(r)


def test_cli_writes_json_and_iocs(tmp_path, capsys):
    out, iocs = tmp_path / "r.json", tmp_path / "iocs.json"
    assert main([str(SAMPLES), "--json", str(out), "--iocs", str(iocs)]) == 2
    data = json.loads(out.read_text(encoding="utf-8"))
    assert [d["verdict"] for d in data] == ["PHISHING", "PHISHING", "LOW RISK"]
    ind = {(i["type"], i["value"]) for i in json.loads(iocs.read_text(encoding="utf-8"))}
    assert ("url", "http://203.0.113.45/o365/login.php?u=r.iyer") in ind
    assert ("email", "billing@invoice-portal.test") in ind
    assert not any("shop.example.org" in v for _, v in ind)        # low-risk mail not exported
    capsys.readouterr()
