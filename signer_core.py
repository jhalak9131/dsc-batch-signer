"""
signer_core.py

Core logic for batch-signing PDF files using a PKCS#11 USB token (DSC).
Kept separate from the GUI so it can also be reused from a CLI script
or a scheduled/unattended job if needed later.

Uses:
  - PyKCS11   -> low level talk to the token to list slots/certs
  - pyHanko   -> builds a proper PAdES digital signature and embeds it
                 into the PDF (visible stamp + certificate chain)
"""

import csv
import os
from datetime import datetime


class TokenError(Exception):
    """Raised for any problem talking to the USB token (wrong PIN, no
    token inserted, wrong library path, etc.)."""
    pass


def list_slots_with_token(lib_path: str):
    """Return a list of (slot_id, slot_description) for slots that have
    a token physically present. Call this after the user picks the
    PKCS#11 library file, before asking for the PIN."""
    try:
        import PyKCS11
    except ImportError as exc:
        raise TokenError(f"PyKCS11 is not installed: {exc}")

    pkcs11 = PyKCS11.PyKCS11Lib()
    try:
        pkcs11.load(lib_path)
    except Exception as exc:
        raise TokenError(f"Could not load PKCS#11 library: {exc}")

    slots = pkcs11.getSlotList(tokenPresent=True)
    if not slots:
        raise TokenError(
            "No token detected. Check the USB token is inserted and "
            "the correct library file was selected."
        )

    result = []
    for slot_id in slots:
        info = pkcs11.getTokenInfo(slot_id)
        label = info.label.strip() if hasattr(info, "label") else str(slot_id)
        result.append((slot_id, label))
    return result


def list_certificates(lib_path: str, slot_id: int, pin: str):
    """
    Log in to the token with the given PIN and list available signing
    certificates on it. Most tokens have exactly one, but some have
    several (e.g. separate signing and encryption certs).

    Returns a list of dicts: {"label": str, "subject_cn": str, "id": bytes}
    """
    import PyKCS11
    from asn1crypto import x509 as asn1_x509

    pkcs11 = PyKCS11.PyKCS11Lib()
    pkcs11.load(lib_path)
    session = pkcs11.openSession(
        slot_id, PyKCS11.CKF_SERIAL_SESSION | PyKCS11.CKF_RW_SESSION
    )
    try:
        session.login(pin)
    except PyKCS11.PyKCS11Error as exc:
        raise TokenError(f"PIN rejected by token: {exc}")

    certs = session.findObjects(
        [(PyKCS11.CKA_CLASS, PyKCS11.CKO_CERTIFICATE)]
    )
    if not certs:
        session.logout()
        session.closeSession()
        raise TokenError("No certificates found on this token/slot.")

    out = []
    for cert_obj in certs:
        attrs = session.getAttributeValue(
            cert_obj, [PyKCS11.CKA_LABEL, PyKCS11.CKA_ID, PyKCS11.CKA_VALUE]
        )
        label, cert_id, der_value = attrs
        try:
            cert = asn1_x509.Certificate.load(bytes(der_value))
            cn = cert.subject.native.get("common_name", label)
        except Exception:
            cn = label
        out.append({"label": label, "subject_cn": cn, "id": bytes(bytearray(cert_id))})

    session.logout()
    session.closeSession()
    return out


def build_pkcs11_signer(lib_path: str, token_label: str, pin: str, cert_label: str,
                         cert_id: bytes = None):
    """
    Construct a pyHanko PKCS11Signer bound to a specific certificate on
    the token. This object is reused across ALL the PDFs in the batch,
    so the PIN is entered only ONCE per batch run, not once per file.

    NOTE: we match the token by its LABEL (token_label), not by slot
    number. PyKCS11 (used for detection in list_slots_with_token) and
    the lower-level PKCS11 library pyHanko uses internally can assign
    different raw slot IDs/indices to the same physical token, so a
    slot ID from one is not safe to feed into the other as a "slot
    index". Matching by label sidesteps that mismatch entirely.

    NOTE 2: we ALSO pass cert_id (the CKA_ID of the certificate object,
    as returned by list_certificates()) and use it to look up the
    matching PRIVATE KEY object. If only cert_label is given, pyHanko
    defaults key_label to that same string and searches for a private
    key object with that exact CKA_LABEL - but on many tokens
    (including Watchdata ProXKey / (n)Code DSC tokens) the private key
    object isn't labelled the same as the certificate, so that lookup
    fails with "Could not find private key with label '...'" even
    though the certificate itself was found fine. Matching on CKA_ID
    instead sidesteps this, since cert and key objects on a PKCS#11
    token reliably share the same ID even when their labels differ.
    """
    try:
        from pyhanko.sign.pkcs11 import PKCS11Signer, open_pkcs11_session
        from pyhanko.config.pkcs11 import TokenCriteria
        session = open_pkcs11_session(
            lib_location=lib_path,
            token_criteria=TokenCriteria(label=token_label),
            user_pin=pin,
        )
        signer = PKCS11Signer(
            pkcs11_session=session,
            cert_label=cert_label if not cert_id else None,
            cert_id=cert_id,
            key_id=cert_id,
        )
    except Exception as exc:
        raise TokenError(f"Could not initialise signer: {exc}")
    return signer


def stamp_every_page(input_path: str, output_path: str, label: str = "Digitally Signed",
                      signer_name: str = ""):
    """
    Draw a small badge (checkmark + "Digitally Signed" + "Page X of N" +
    timestamp) in the TOP-RIGHT corner of EVERY page of the PDF, not just
    the last one. Pure visual overlay — no cryptography involved here.

    WHY THIS EXISTS / important to understand:
    A PDF digital signature (PAdES, what sign_single_pdf() below produces)
    is always exactly ONE signature that cryptographically covers the
    ENTIRE byte range of the file — all pages at once. There is no such
    thing in the PDF spec as "5 separate signatures, one per page" the
    way you might sign 5 separate paper sheets. One valid signature
    already proves every single page is untouched.

    What people usually mean by "I want every page signed" is: they want
    a VISIBLE mark on every page (not just the last), so someone flipping
    through a printout or scrolling the PDF can tell at a glance that the
    whole document is part of a signed batch, instead of only seeing a
    signature box on the final page. That's what this function adds.
    It is called automatically by both sign_single_pdf() and
    demo_sign_single_pdf() before the real/demo signature is applied, so
    the one real signature ends up cryptographically covering these
    per-page marks too (they can't be stripped off without invalidating
    the signature).
    """
    import io
    from reportlab.pdfgen import canvas
    from reportlab.lib.colors import HexColor
    from pypdf import PdfReader, PdfWriter

    reader = PdfReader(input_path)
    writer = PdfWriter()
    total = len(reader.pages)
    now_str = datetime.now().strftime("%Y.%m.%d %H:%M:%S")
    green = HexColor("#2e7d32")
    dark = HexColor("#222222")
    bg = HexColor("#eef7ee")

    for i, page in enumerate(reader.pages, start=1):
        page_w = float(page.mediabox.width)
        page_h = float(page.mediabox.height)

        overlay_buf = io.BytesIO()
        c = canvas.Canvas(overlay_buf, pagesize=(page_w, page_h))

        badge_w, badge_h = 160, 34
        badge_x, badge_y = page_w - badge_w - 15, page_h - badge_h - 15

        c.setFillColor(bg)
        c.setStrokeColor(green)
        c.setLineWidth(1)
        c.roundRect(badge_x, badge_y, badge_w, badge_h, 4, fill=1, stroke=1)

        c.setFillColor(green)
        c.setFont("Helvetica-Bold", 8)
        c.drawString(badge_x + 8, badge_y + badge_h - 13, f"\u2713 {label}")

        detail = f"Page {i} of {total}  |  {now_str}"
        c.setFillColor(dark)
        c.setFont("Helvetica", 6.5)
        c.drawString(badge_x + 8, badge_y + badge_h - 24, detail)

        c.save()
        overlay_buf.seek(0)
        overlay_page = PdfReader(overlay_buf).pages[0]
        page.merge_page(overlay_page)
        writer.add_page(page)

    with open(output_path, "wb") as f:
        writer.write(f)


def sign_single_pdf(input_path: str, output_path: str, pkcs11_signer,
                     reason: str = "", location: str = "",
                     field_name: str = "Signature1",
                     mark_every_page: bool = True, signer_name: str = ""):
    """
    Sign one PDF file in place-to-a-new-file.

    If mark_every_page=True (default), a small visual "Digitally Signed"
    badge is first stamped on the TOP-RIGHT corner of every page via
    stamp_every_page(). The real cryptographic PAdES signature field is
    then added on top of that, still bottom-right of the LAST page (see
    box= below) — that field is what Adobe/other readers actually
    validate, and because it's one signature over the whole file, it
    also covers (and thus protects) the per-page badges from tampering.

    Raises on failure; caller decides whether to continue the batch.
    """
    import tempfile

    from pyhanko.sign import signers, fields
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter

    source_path = input_path
    tmp_stamped_path = None
    if mark_every_page:
        fd, tmp_stamped_path = tempfile.mkstemp(suffix=".pdf")
        os.close(fd)
        stamp_every_page(input_path, tmp_stamped_path, signer_name=signer_name)
        source_path = tmp_stamped_path

    try:
        with open(source_path, "rb") as f:
            writer = IncrementalPdfFileWriter(f)

            meta = signers.PdfSignatureMetadata(
                field_name=field_name,
                reason=reason or None,
                location=location or None,
            )

            sig_field_spec = fields.SigFieldSpec(
                sig_field_name=field_name,
                box=(350, 25, 570, 100),   # x1, y1, x2, y2 — bottom-right, last page
            )

            pdf_signer = signers.PdfSigner(
                meta,
                signer=pkcs11_signer,
                new_field_spec=sig_field_spec,
            )

            with open(output_path, "wb") as outf:
                pdf_signer.sign_pdf(writer, output=outf)
    finally:
        if tmp_stamped_path and os.path.exists(tmp_stamped_path):
            os.remove(tmp_stamped_path)


def demo_sign_single_pdf(input_path: str, output_path: str,
                          reason: str = "", location: str = "",
                          signer_name: str = "Demo Signer"):
    """
    DEMO ONLY — stamps a visible signature-style box on the last page of
    the PDF (styled like the classic "Signature Valid" checkmark box),
    using plain Python (reportlab + pypdf). This performs NO real
    cryptographic signing and involves no USB token at all. It exists
    purely so the rest of the app (multi-file upload, batch loop,
    output folder, audit log) can be tested without hardware.

    Do NOT use output from this function as a legally valid signed
    document — swap back to sign_single_pdf() with a real token for
    that. There is no green "Signed and all signatures are valid" bar
    in Adobe Reader for this file, because that only appears for a
    real cryptographic signature Adobe can verify.
    """
    import io
    import tempfile
    from reportlab.pdfgen import canvas
    from reportlab.lib.colors import HexColor
    from pypdf import PdfReader, PdfWriter

    # Stamp the small "Digitally Signed" badge on EVERY page first (same
    # helper the real signer uses), then add the big detail box to the
    # last page only, same as before.
    fd, tmp_stamped_path = tempfile.mkstemp(suffix=".pdf")
    os.close(fd)
    stamp_every_page(input_path, tmp_stamped_path, label="Demo Signed",
                      signer_name=signer_name)

    reader = PdfReader(tmp_stamped_path)
    writer = PdfWriter()

    now_str = datetime.now().strftime("%Y.%m.%d %H:%M:%S")
    green = HexColor("#2e7d32")
    dark = HexColor("#222222")

    last_page = reader.pages[-1]
    page_w = float(last_page.mediabox.width)
    page_h = float(last_page.mediabox.height)

    overlay_buf = io.BytesIO()
    c = canvas.Canvas(overlay_buf, pagesize=(page_w, page_h))

    box_w, box_h = 300, 100
    box_x, box_y = page_w - box_w - 20, 20

    # Outer border
    c.setStrokeColor(dark)
    c.setLineWidth(1)
    c.rect(box_x, box_y, box_w, box_h)

    # Checkmark drawn as two simple line strokes (no external image needed)
    tick_x, tick_y = box_x + 22, box_y + box_h - 38
    c.setStrokeColor(green)
    c.setLineWidth(4)
    c.line(tick_x - 10, tick_y, tick_x - 2, tick_y - 9)
    c.line(tick_x - 2, tick_y - 9, tick_x + 14, tick_y + 12)

    # Header line
    c.setFillColor(dark)
    c.setFont("Helvetica-Bold", 13)
    c.drawString(box_x + 44, box_y + box_h - 28, "Signature Valid (Demo)")

    # Detail lines
    c.setFont("Helvetica", 9)
    lines = [
        f"Digitally signed by {signer_name}",
        f"Date: {now_str}",
        f"Reason: {reason or '-'}",
        f"Location: {location or '-'}",
    ]
    text_y = box_y + box_h - 46
    for line in lines:
        c.drawString(box_x + 12, text_y, line)
        text_y -= 12

    c.setFont("Helvetica-Oblique", 6.5)
    c.setFillColor(HexColor("#b00020"))
    c.drawString(box_x + 12, box_y + 4, "DEMO STAMP ONLY — not a real cryptographic signature")

    c.save()
    overlay_buf.seek(0)

    overlay_reader = PdfReader(overlay_buf)
    overlay_page = overlay_reader.pages[0]

    for i, page in enumerate(reader.pages):
        if i == len(reader.pages) - 1:
            page.merge_page(overlay_page)
        writer.add_page(page)

    with open(output_path, "wb") as outf:
        writer.write(outf)

    if os.path.exists(tmp_stamped_path):
        os.remove(tmp_stamped_path)


def batch_sign(file_paths, output_dir, pkcs11_signer, reason="", location="",
                progress_callback=None, demo_mode=False, demo_signer_name="Demo Signer"):
    """
    Sign every PDF in file_paths.

    If demo_mode=True, pkcs11_signer is ignored (can be None) and every
    file gets a fake 'DEMO SIGNED' stamp via demo_sign_single_pdf(),
    with no token/PIN needed at all — useful for testing the rest of
    the app without hardware.

    Otherwise, uses the same (already-authenticated) pkcs11_signer for
    every file via sign_single_pdf() for a real PAdES signature.

    Writes an audit_log.csv into output_dir recording what happened to
    each file.

    progress_callback(index, total, filename, status, error_msg) is
    called after each file so the GUI can update a progress bar/log.
    """
    os.makedirs(output_dir, exist_ok=True)
    audit_path = os.path.join(output_dir, "audit_log.csv")
    is_new_log = not os.path.exists(audit_path)

    results = []
    with open(audit_path, "a", newline="") as audit_f:
        writer_csv = csv.writer(audit_f)
        if is_new_log:
            writer_csv.writerow(
                ["timestamp", "input_file", "output_file", "status", "error"]
            )

        total = len(file_paths)
        for i, path in enumerate(file_paths, start=1):
            base = os.path.basename(path)
            name, ext = os.path.splitext(base)
            out_path = os.path.join(output_dir, f"{name}_signed{ext}")
            status, error_msg = "SUCCESS", ""

            try:
                if demo_mode:
                    demo_sign_single_pdf(path, out_path, reason, location, demo_signer_name)
                else:
                    sign_single_pdf(path, out_path, pkcs11_signer, reason, location)
            except Exception as exc:
                status, error_msg = "FAILED", str(exc)

            writer_csv.writerow(
                [datetime.now().isoformat(timespec="seconds"),
                 base, os.path.basename(out_path), status, error_msg]
            )
            results.append((base, status, error_msg))

            if progress_callback:
                progress_callback(i, total, base, status, error_msg)

    return results
