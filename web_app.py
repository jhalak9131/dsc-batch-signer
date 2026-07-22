"""
web_app.py — LAN-accessible Batch PDF Digital Signing (Flask)

ARCHITECTURE / IMPORTANT ASSUMPTION
------------------------------------
The USB DSC token must be physically plugged into the machine that RUNS
this server (call it the "signing PC"). The private key never leaves
that USB token, so only that PC can perform the actual signing.

What this app gives you:
  - Anyone else on the same LAN opens a browser to
    http://<signing-pc-ip>:5000  and uploads multiple PDFs.
    Those PDFs land in a pending "batch" queue on the signing PC.
  - The authorized officer, sitting at the signing PC (token inserted),
    opens the same site's "/admin" page, enters the PIN ONCE, and signs
    every file in a batch in one click.
  - The signed files can then be downloaded (as a zip) by anyone who
    knows the batch ID, from any LAN PC.

This is still 100% offline — Flask's dev server needs no internet, and
all signing happens locally against the physical token.

Run:
    python web_app.py

Then, from the SAME PC or any OTHER PC on the same LAN/offline network:
    http://<signing-pc-ip>:5000

To find the signing PC's LAN IP on Windows: run `ipconfig` and look for
"IPv4 Address" under your active network adapter.

SECURITY NOTE: This dev setup sends the PIN over plain HTTP. That is
acceptable only on a trusted, physically isolated LAN. Do not expose
this server to the internet or an untrusted network without adding
HTTPS and authentication.
"""

import os
import shutil
import threading
import uuid

from flask import (
    Flask, request, redirect, url_for, render_template,
    send_file, flash, abort
)
from werkzeug.utils import secure_filename

import signer_core
import token_profiles

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "batches", "uploads")
SIGNED_DIR = os.path.join(BASE_DIR, "batches", "signed")
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(SIGNED_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.urandom(24)  # only for flash messages; not persisted anywhere

# In-memory batch registry. Fine for a single-server, LAN-only tool.
# batch_id -> {"files": [...], "status": "pending"/"signing"/"done", "log": [...]}
BATCHES = {}
BATCH_LOCK = threading.Lock()


@app.route("/", methods=["GET"])
def index():
    with BATCH_LOCK:
        batches = dict(BATCHES)
    return render_template("index.html", batches=batches)


@app.route("/upload", methods=["POST"])
def upload():
    files = request.files.getlist("pdfs")
    files = [f for f in files if f and f.filename.lower().endswith(".pdf")]
    if not files:
        flash("Please choose at least one PDF file.")
        return redirect(url_for("index"))

    batch_id = uuid.uuid4().hex[:10]
    batch_upload_dir = os.path.join(UPLOAD_DIR, batch_id)
    os.makedirs(batch_upload_dir, exist_ok=True)

    saved_names = []
    for f in files:
        fname = secure_filename(f.filename)
        f.save(os.path.join(batch_upload_dir, fname))
        saved_names.append(fname)

    with BATCH_LOCK:
        BATCHES[batch_id] = {"files": saved_names, "status": "pending", "log": []}

    flash(f"Uploaded {len(saved_names)} file(s). Your batch ID is: {batch_id}")
    return redirect(url_for("index"))


@app.route("/admin", methods=["GET"])
def admin():
    with BATCH_LOCK:
        batches = dict(BATCHES)
    profiles = token_profiles.get_profiles()
    return render_template("admin.html", batches=batches, profiles=profiles)


@app.route("/admin/detect", methods=["POST"])
def admin_detect():
    lib_path = request.form.get("lib_path", "").strip()
    try:
        slots = signer_core.list_slots_with_token(lib_path)
    except signer_core.TokenError as exc:
        flash(f"Token error: {exc}")
        return redirect(url_for("admin"))

    slot_desc = ", ".join(f"[slot {sid}] {label}" for sid, label in slots)
    flash(f"Detected token(s): {slot_desc}")
    return redirect(url_for("admin"))


@app.route("/admin/sign/<batch_id>", methods=["POST"])
def admin_sign(batch_id):
    with BATCH_LOCK:
        batch = BATCHES.get(batch_id)
    if not batch:
        abort(404)

    demo_mode = request.form.get("demo_mode") == "on"
    demo_signer_name = request.form.get("demo_signer_name", "").strip() or "Demo Signer"

    lib_path = request.form.get("lib_path", "").strip()
    slot_id_raw = request.form.get("slot_id", "").strip()
    pin = request.form.get("pin", "").strip()
    cert_label = request.form.get("cert_label", "").strip()
    reason = request.form.get("reason", "").strip()
    location = request.form.get("location", "").strip()

    pkcs11_signer = None

    if not demo_mode:
        if not lib_path or not slot_id_raw or not pin:
            flash("Library path, slot ID and PIN are all required.")
            return redirect(url_for("admin"))

        try:
            slot_id = int(slot_id_raw)
        except ValueError:
            flash("Slot ID must be a number (use 'Detect Token' to see valid slot numbers).")
            return redirect(url_for("admin"))

        try:
            certs = signer_core.list_certificates(lib_path, slot_id, pin)
            chosen_cert = next(
                (c for c in certs if c["label"] == cert_label), certs[0]
            ) if cert_label else certs[0]
            pkcs11_signer = signer_core.build_pkcs11_signer(
                lib_path, slot_id, pin, chosen_cert["label"], cert_id=chosen_cert.get("id")
            )
        except signer_core.TokenError as exc:
            flash(f"Token error: {exc}")
            return redirect(url_for("admin"))

    batch_upload_dir = os.path.join(UPLOAD_DIR, batch_id)
    batch_signed_dir = os.path.join(SIGNED_DIR, batch_id)
    file_paths = [os.path.join(batch_upload_dir, fname) for fname in batch["files"]]

    with BATCH_LOCK:
        BATCHES[batch_id]["status"] = "signing"

    def progress_cb(i, total, filename, status, error_msg):
        with BATCH_LOCK:
            entry = f"[{i}/{total}] {status} - {filename}"
            if error_msg:
                entry += f" ({error_msg})"
            BATCHES[batch_id]["log"].append(entry)

    if demo_mode:
        with BATCH_LOCK:
            BATCHES[batch_id]["log"].append("Demo Mode is ON — fake stamp, no token used.")

    results = signer_core.batch_sign(
        file_paths, batch_signed_dir, pkcs11_signer,
        reason=reason, location=location, progress_callback=progress_cb,
        demo_mode=demo_mode, demo_signer_name=demo_signer_name,
    )

    with BATCH_LOCK:
        BATCHES[batch_id]["status"] = "done"

    ok_count = sum(1 for _, status, _ in results if status == "SUCCESS")
    flash(f"Batch {batch_id}: {ok_count}/{len(results)} file(s) signed successfully.")
    return redirect(url_for("admin"))


@app.route("/download/<batch_id>", methods=["GET"])
def download(batch_id):
    batch_signed_dir = os.path.join(SIGNED_DIR, batch_id)
    if not os.path.isdir(batch_signed_dir):
        abort(404, "This batch has not been signed yet.")

    zip_base = os.path.join(SIGNED_DIR, f"{batch_id}_signed")
    zip_path = shutil.make_archive(zip_base, "zip", batch_signed_dir)
    return send_file(zip_path, as_attachment=True, download_name=f"{batch_id}_signed.zip")


if __name__ == "__main__":
    # host="0.0.0.0" is what makes this reachable from OTHER PCs on the LAN,
    # not just from this machine (127.0.0.1 would only work locally).
    app.run(host="0.0.0.0", port=5000, debug=False)
