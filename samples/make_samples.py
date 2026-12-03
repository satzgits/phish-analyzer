"""Write three fictional .eml files (reserved .example/.test domains, RFC 5737 IPs, harmless attachments).

  python samples/make_samples.py
"""
from email.message import EmailMessage
from pathlib import Path

OUT = Path(__file__).resolve().parent


def hops(*pairs):
    """Received headers, newest first (as servers prepend them)."""
    return [f"from {src} ([{ip}]) by {dst}; Fri, 27 Nov 2026 09:12:{40 + i:02d} +0000"
            for i, (src, ip, dst) in enumerate(pairs)]


def build(name, *, frm, to, subject, auth, received, text, html=None, reply_to=None, return_path=None,
          attachments=()):
    m = EmailMessage()
    m["Return-Path"] = return_path or frm.split("<")[-1].strip(">")
    for r in received:
        m["Received"] = r
    m["Authentication-Results"] = auth
    m["From"] = frm
    m["To"] = to
    if reply_to:
        m["Reply-To"] = reply_to
    m["Subject"] = subject
    m["Date"] = "Fri, 27 Nov 2026 09:12:44 +0000"
    m["Message-ID"] = f"<{name}@sample.example>"
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    for fname, ctype, data in attachments:
        maintype, subtype = ctype.split("/")
        m.add_attachment(data, maintype=maintype, subtype=subtype, filename=fname)
    (OUT / f"{name}.eml").write_bytes(bytes(m))


def main():
    # 1. invoice lure with a macro attachment (the Grey Cedar related case)
    build(
        "01_invoice_macro",
        frm='"Accounts Payable" <billing@invoice-portal.test>',
        to="a.sharma@corp.example",
        reply_to="payments@fastpay-desk.test",
        return_path="bounce@mailer.invoice-portal.test",
        subject="URGENT: Invoice #88421 payment overdue - final notice",
        auth="mx01.corp.example; spf=softfail smtp.mailfrom=invoice-portal.test; dkim=none; dmarc=fail "
             "header.from=invoice-portal.test",
        received=hops(("mx-edge.corp.example", "10.0.0.25", "mx01.corp.example"),
                      ("mail.invoice-portal.test", "192.0.2.140", "mx-edge.corp.example")),
        text="Dear customer,\n\nYour payment is overdue. Please review the invoice attached and pay "
             "immediately to avoid late fees. Enable editing and content to view the document.\n\nAccounts",
        attachments=[("Invoice_88421.pdf.xlsm", "application/vnd.ms-excel.sheet.macroEnabled.12",
                      b"PK fictional training placeholder - not a real macro document")],
    )
    # 2. credential harvesting: lookalike sender, link text that lies about its destination
    build(
        "02_password_reset_lookalike",
        frm='"Microsoft 365 Security" <no-reply@rnicrosoft-support.test>',
        to="r.iyer@corp.example",
        subject="Action required: unusual sign-in activity - verify your account",
        auth="mx01.corp.example; spf=pass smtp.mailfrom=rnicrosoft-support.test; dkim=pass "
             "header.d=rnicrosoft-support.test; dmarc=pass header.from=rnicrosoft-support.test",
        received=hops(("mx-edge.corp.example", "10.0.0.25", "mx01.corp.example"),
                      ("smtp.rnicrosoft-support.test", "198.51.100.23", "mx-edge.corp.example")),
        text="We detected an unusual sign-in. Verify your account within 24 hours or your account will be "
             "suspended: https://login.microsoftonline.example/verify",
        html='<p>We detected an unusual sign-in to your account.</p>'
             '<p><a href="http://203.0.113.45/o365/login.php?u=r.iyer">https://login.microsoftonline.example/verify</a></p>'
             '<p>Or use <a href="https://bit.ly/3xFakeLink">this link</a> within 24 hours.</p>',
    )
    # 3. a legitimate newsletter: passes everything, no tricks (should be LOW RISK)
    build(
        "03_legit_newsletter",
        frm='"Example Shop" <news@shop.example.org>',
        to="a.sharma@corp.example",
        subject="Your November newsletter",
        auth="mx01.corp.example; spf=pass smtp.mailfrom=shop.example.org; dkim=pass header.d=shop.example.org; "
             "dmarc=pass header.from=shop.example.org",
        received=hops(("mx-edge.corp.example", "10.0.0.25", "mx01.corp.example"),
                      ("out.shop.example.org", "192.0.2.10", "mx-edge.corp.example")),
        text="Hi! Here are this month's new arrivals: https://shop.example.org/new\n\nUnsubscribe: "
             "https://shop.example.org/unsubscribe",
        html='<p>New arrivals: <a href="https://shop.example.org/new">shop.example.org/new</a></p>',
    )
    print("wrote 3 sample emails")


if __name__ == "__main__":
    main()
