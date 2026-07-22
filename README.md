# Batch PDF Digital Signing (Offline, USB DSC Token)

A desktop application for signing **multiple PDF files at once** using a
hardware digital signature token (the USB pen-drive style DSC issued to
government/nodal officers), instead of signing one document at a time.

Runs entirely **offline** — no internet connection is used anywhere in this
application, at install time or at runtime (after the one-time offline
package installation described below).

---

## 0. Two ways to run this project

This project now includes **two front-ends** over the same signing logic
(`signer_core.py`):

| File | Use case |
|---|---|
| `app.py` | Desktop GUI (Tkinter) — one officer, one PC, local use only |
| `web_app.py` | **LAN web app (Flask)** — anyone on the same LAN can upload PDFs from their own browser; the officer signs them all from an admin page, from the PC where the USB token is plugged in |

If you want the "anyone on the network can upload, one officer signs
them all" workflow, use `web_app.py`. Instructions below cover both.

---

## 0.1 Running the LAN web version (`web_app.py`)

**Important:** the USB token must be physically plugged into whichever PC
you run `web_app.py` on — call this the **signing PC**. The private key
never leaves the token, so the actual signing can only happen there.
Everyone else just uploads/downloads over the LAN through their browser.

**On the signing PC:**
```bash
python web_app.py
```
This starts a local web server on port 5000, reachable from any device on
the same LAN (not just the signing PC itself).

**Find the signing PC's LAN IP address** (Windows):
```powershell
ipconfig
```
Look for "IPv4 Address" under your active network adapter, e.g. `192.168.1.25`.

**From ANY PC on the same LAN** (including the signing PC itself), open a
browser to:
```
http://<signing-pc-ip>:5000
```
e.g. `http://192.168.1.25:5000`

**Workflow:**
1. Any user opens that URL, uploads multiple PDFs → gets a **Batch ID**.
2. The officer, sitting at the signing PC (token inserted), opens
   `http://<signing-pc-ip>:5000/admin`.
3. Officer enters the PKCS#11 library path, clicks **Detect Token** to see
   the slot number.
4. For the relevant pending batch, officer enters the slot ID + PIN,
   clicks **Sign This Batch** — all files in that batch get signed in one go.
5. Anyone with the Batch ID can then download the signed files as a zip
   from the Upload page or Admin page.

**Security note:** this uses plain HTTP, which sends the PIN as normal
form data across your LAN. That's acceptable only on a trusted, physically
isolated office network. Do **not** expose port 5000 to the internet or an
untrusted network without adding HTTPS (e.g. a self-signed certificate)
and login authentication first.

---



1. The officer plugs in their USB DSC token.
2. The app talks to the token through its **PKCS#11 library** (a `.dll` on
   Windows, `.so` on Linux) that came with the token's driver software —
   this is the same mechanism used by browsers/Windows Certificate Store
   to access the token, just accessed directly.
3. The officer enters their PIN **once**.
4. The app signs every selected PDF with that token, producing a proper
   PAdES digital signature (visible stamp + embedded certificate chain),
   exactly like signing them one-by-one would — just in a loop.
5. An `audit_log.csv` is written into the output folder recording every
   file signed, timestamp, and success/failure.

The private key **never leaves the USB token** at any point — the app only
sends the document hash to the token and receives back a signature. This
is the standard, legally-recognised way DSC signing works in India (same
principle used by income-tax e-filing, GST portal, e-tendering, etc.).

---

## 2. Project structure

```
pdf_batch_signer/
├── requirements.txt     # pip dependencies
├── README.md            # this file
├── app.py               # Tkinter GUI — run this
├── signer_core.py       # PKCS#11 + pyHanko signing logic
└── token_profiles.py    # known PKCS#11 library paths per token vendor
```

---

## 3. Offline installation (important)

Since the target PC has **no internet access**, install dependencies on a
different machine that does have internet, then copy them over.

**On an internet-connected machine (same OS/architecture as the target PC):**

```bash
pip download -r requirements.txt -d offline_packages/
```

This downloads all `.whl` files into `offline_packages/`.

**Copy to the offline/LAN PC** (via USB drive):
- the whole `pdf_batch_signer/` project folder
- the `offline_packages/` folder

**On the offline PC:**

```bash
pip install --no-index --find-links=offline_packages -r requirements.txt
```

`--no-index` guarantees pip does **not** attempt to reach the internet.

### Token driver software

The PKCS#11 library itself is **not** something you pip-install — it comes
from the token manufacturer's driver/utility CD or installer (e.g.
ePass2003 client, SafeNet Authentication Client, ProxKey utility). Install
that first on the target PC using the vendor's offline installer. See
`token_profiles.py` for typical file locations once installed.

---

## 4. Running the app

```bash
python app.py
```

Steps in the GUI:

1. **Step 1** — Pick your token vendor from the dropdown (auto-fills the
   library path) or Browse to the `.dll`/`.so` manually. Click
   **Detect Token**.
2. **Step 2** — Enter the PIN, click **Unlock & List Certificates**, then
   pick the signing certificate (most tokens have only one).
3. **Step 3** — Click **Add PDF Files...** (multi-select) or
   **Add Whole Folder...** to load many PDFs at once.
4. **Step 4** — Set the signature "Reason" / "Location" text and choose an
   output folder.
5. **Step 5** — Click **Sign All PDFs**. Every file is signed using the
   single PIN entry from Step 2. Progress and per-file status appear in
   the log panel.

Signed files are written as `<originalname>_signed.pdf` in the output
folder, alongside `audit_log.csv`.

---

## 5. Signature placement

Every PDF now gets marked on **every page**, not just the last one:

- A small green **"✓ Digitally Signed / Page X of N / timestamp"** badge is
  stamped in the **top-right corner of every page** (`signer_core.py::stamp_every_page`).
  This is a visual marker only — it runs automatically before signing, for
  both real signing and demo mode.
- The one **real cryptographic signature field** (the actual legally-valid
  PAdES signature that Adobe/other readers validate) is still placed at the
  bottom-right of the **last page** — see the `box=(350, 25, 570, 100)`
  coordinate in `signer_core.py::sign_single_pdf`.

**Why only one real signature field even though every page is marked:** a
PDF digital signature always covers the *entire file* in one cryptographic
operation — there's no such thing as "5 independent signatures, one per
page" the way you'd sign 5 separate paper sheets. One valid signature
already proves every page (including the badges) is untampered. Because
the badges are stamped in *before* the real signature is applied, the
signature also covers and protects them — a badge can't be edited or a
page swapped out afterward without breaking the signature.

To adjust badge size/position, edit `stamp_every_page()`. To adjust the
real signature field's box or page, edit `sign_single_pdf()`. Pass
`mark_every_page=False` to `sign_single_pdf()` / `batch_sign()` if you ever
want the old last-page-only behavior back.

---

## 6. Security notes

- The PIN is only held in memory for the duration of the batch run and is
  never written to disk or to the log/audit file.
- Consider adding OS-level access control (Windows login, disk encryption)
  on the LAN PC since anyone with physical access to an **unlocked** token
  session could sign documents — the PIN itself is still required to open
  a session.
- Review `audit_log.csv` after every batch run to confirm all files
  intended to be signed actually succeeded (a token can time out mid-batch
  on very large batches; failed files are still listed so nothing is
  silently skipped).

---

## 7. Known things to verify/adjust for your environment

- **`pyHanko` API surface changes between versions.** The `PKCS11Signer`
  constructor arguments in `signer_core.py` match pyHanko 0.25.x — if you
  install a different version, check `pyhanko.sign.pkcs11` for the current
  signature and adjust `build_pkcs11_signer()` accordingly.
- **Token library path** varies by vendor/version — `token_profiles.py`
  has common defaults but always confirm with your token's driver install
  folder or vendor documentation.
- Test on **one PDF first** before running a large batch, to confirm the
  signature appearance/position looks right for your documents.

---

## 8. Next steps you may want to add

- A "preview signature position" screen before running the batch
- PAN/Aadhaar-style signer name auto-filled from the certificate into the
  visible stamp text
- Role-based access (different officers, different certs) if this will be
  a shared workstation
- Digital signature verification tool (checking `_signed.pdf` files) as a
  companion utility
