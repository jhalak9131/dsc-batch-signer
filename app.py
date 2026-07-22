"""
app.py — Batch PDF Digital Signing Desktop App

Offline, LAN-PC friendly GUI for signing MULTIPLE PDF files at once
using a PKCS#11 USB DSC (Digital Signature Certificate) token.

Flow for the user (e.g. a nodal / government officer):
  1. Browse to the token's PKCS#11 library file (once; see token_profiles.py
     for common defaults) OR pick a known vendor from the dropdown.
  2. Click "Detect Token" -> app lists slots with a token inserted.
  3. Enter the token PIN, click "Unlock & List Certificates".
  4. Pick the certificate to sign with (usually only one).
  5. Add multiple PDF files (or a whole folder).
  6. Choose an output folder.
  7. Click "Sign All PDFs". Every file gets signed with ONE PIN entry.

No internet access is used anywhere in this app.
"""

import os
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

import signer_core
import token_profiles


class BatchSignApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Batch PDF Digital Signing (Offline DSC Token Signer)")
        self.geometry("780x640")
        self.resizable(False, False)

        self.lib_path = tk.StringVar()
        self.selected_slot_id = None
        self.certs_on_token = []
        self.selected_cert_label = tk.StringVar()
        self.pkcs11_signer = None

        self.pdf_files = []
        self.output_dir = tk.StringVar()

        self.reason_var = tk.StringVar(value="Approved")
        self.location_var = tk.StringVar(value="")
        self.demo_mode = tk.BooleanVar(value=False)
        self.demo_signer_name_var = tk.StringVar(value="Demo Signer")

        self._build_ui()

    # ------------------------------------------------------------------ UI
    def _build_ui(self):
        pad = {"padx": 10, "pady": 6}

        # --- Step 1: PKCS11 library ---
        step1 = ttk.LabelFrame(self, text="Step 1: Token Library (PKCS#11)")
        step1.pack(fill="x", **pad)

        demo_check = ttk.Checkbutton(
            step1, text="Demo Mode — no real token needed (stamps a fake "
                        "'DEMO SIGNED' mark, for testing only)",
            variable=self.demo_mode
        )
        demo_check.grid(row=2, column=0, columnspan=4, padx=5, pady=(0, 5), sticky="w")


        profiles = token_profiles.get_profiles()
        self.profile_names = ["-- choose known token, or Browse --"] + list(profiles.keys())
        self.profile_dropdown = ttk.Combobox(
            step1, values=self.profile_names, state="readonly", width=45
        )
        self.profile_dropdown.current(0)
        self.profile_dropdown.grid(row=0, column=0, padx=5, pady=5)
        self.profile_dropdown.bind("<<ComboboxSelected>>", self._on_profile_pick)

        ttk.Entry(step1, textvariable=self.lib_path, width=45).grid(row=0, column=1, padx=5)
        ttk.Button(step1, text="Browse...", command=self._browse_lib).grid(row=0, column=2, padx=5)
        ttk.Button(step1, text="Detect Token", command=self._detect_token).grid(row=0, column=3, padx=5)

        self.slot_dropdown = ttk.Combobox(step1, state="readonly", width=60)
        self.slot_dropdown.grid(row=1, column=0, columnspan=4, padx=5, pady=5, sticky="w")

        # --- Step 2: PIN & certificate ---
        step2 = ttk.LabelFrame(self, text="Step 2: Unlock Token & Choose Certificate")
        step2.pack(fill="x", **pad)

        ttk.Label(step2, text="Token PIN:").grid(row=0, column=0, padx=5, pady=5, sticky="w")
        self.pin_entry = ttk.Entry(step2, show="*", width=20)
        self.pin_entry.grid(row=0, column=1, padx=5)
        ttk.Button(step2, text="Unlock & List Certificates",
                   command=self._unlock_token).grid(row=0, column=2, padx=5)

        self.cert_dropdown = ttk.Combobox(step2, state="readonly", width=60)
        self.cert_dropdown.grid(row=1, column=0, columnspan=3, padx=5, pady=5, sticky="w")

        # --- Step 3: PDF files ---
        step3 = ttk.LabelFrame(self, text="Step 3: PDF Files to Sign (multiple allowed)")
        step3.pack(fill="both", expand=False, **pad)

        btn_row = ttk.Frame(step3)
        btn_row.pack(fill="x")
        ttk.Button(btn_row, text="Add PDF Files...", command=self._add_files).pack(side="left", padx=5, pady=5)
        ttk.Button(btn_row, text="Add Whole Folder...", command=self._add_folder).pack(side="left", padx=5)
        ttk.Button(btn_row, text="Remove Selected", command=self._remove_selected).pack(side="left", padx=5)
        ttk.Button(btn_row, text="Clear All", command=self._clear_files).pack(side="left", padx=5)

        list_frame = ttk.Frame(step3)
        list_frame.pack(fill="both", expand=True, padx=5, pady=5)
        self.file_listbox = tk.Listbox(list_frame, selectmode="extended", height=8)
        self.file_listbox.pack(side="left", fill="both", expand=True)
        scrollbar = ttk.Scrollbar(list_frame, command=self.file_listbox.yview)
        scrollbar.pack(side="right", fill="y")
        self.file_listbox.config(yscrollcommand=scrollbar.set)

        # --- Step 4: Signature details & output ---
        step4 = ttk.LabelFrame(self, text="Step 4: Signature Details & Output Folder")
        step4.pack(fill="x", **pad)

        ttk.Label(step4, text="Reason:").grid(row=0, column=0, padx=5, pady=5, sticky="w")
        ttk.Entry(step4, textvariable=self.reason_var, width=25).grid(row=0, column=1, padx=5)
        ttk.Label(step4, text="Location:").grid(row=0, column=2, padx=5, sticky="w")
        ttk.Entry(step4, textvariable=self.location_var, width=25).grid(row=0, column=3, padx=5)

        ttk.Label(step4, text="Demo signer name:").grid(row=2, column=0, padx=5, pady=5, sticky="w")
        ttk.Entry(step4, textvariable=self.demo_signer_name_var, width=25).grid(row=2, column=1, padx=5)

        ttk.Label(step4, text="Output folder:").grid(row=1, column=0, padx=5, pady=5, sticky="w")
        ttk.Entry(step4, textvariable=self.output_dir, width=45).grid(row=1, column=1, columnspan=2, padx=5)
        ttk.Button(step4, text="Browse...", command=self._browse_output).grid(row=1, column=3, padx=5)

        # --- Step 5: Sign ---
        step5 = ttk.Frame(self)
        step5.pack(fill="x", **pad)
        self.sign_button = ttk.Button(
            step5, text="Sign All PDFs", command=self._start_batch_sign
        )
        self.sign_button.pack(side="left", padx=5)

        self.progress = ttk.Progressbar(step5, length=400, mode="determinate")
        self.progress.pack(side="left", padx=10)

        # --- Log ---
        log_frame = ttk.LabelFrame(self, text="Log")
        log_frame.pack(fill="both", expand=True, **pad)
        self.log_text = tk.Text(log_frame, height=8, state="disabled")
        self.log_text.pack(fill="both", expand=True, padx=5, pady=5)

    # ------------------------------------------------------------- helpers
    def _log(self, message: str):
        self.log_text.config(state="normal")
        self.log_text.insert("end", message + "\n")
        self.log_text.see("end")
        self.log_text.config(state="disabled")

    def _on_profile_pick(self, event=None):
        name = self.profile_dropdown.get()
        profiles = token_profiles.get_profiles()
        if name in profiles:
            self.lib_path.set(profiles[name])

    def _browse_lib(self):
        path = filedialog.askopenfilename(
            title="Select PKCS#11 library file",
            filetypes=[("Library files", "*.dll *.so"), ("All files", "*.*")],
        )
        if path:
            self.lib_path.set(path)

    def _detect_token(self):
        lib = self.lib_path.get().strip()
        if not lib or not os.path.exists(lib):
            messagebox.showerror("Error", "Please select a valid PKCS#11 library file first.")
            return
        try:
            slots = signer_core.list_slots_with_token(lib)
        except signer_core.TokenError as exc:
            messagebox.showerror("Token Error", str(exc))
            return

        self._slots = slots
        display = [f"Slot {sid}: {label}" for sid, label in slots]
        self.slot_dropdown["values"] = display
        if display:
            self.slot_dropdown.current(0)
        self._log(f"Detected {len(slots)} token slot(s).")

    def _unlock_token(self):
        if not hasattr(self, "_slots") or not self._slots:
            messagebox.showerror("Error", "Detect the token first.")
            return
        idx = self.slot_dropdown.current()
        if idx < 0:
            messagebox.showerror("Error", "Select a token slot first.")
            return
        slot_id, token_label = self._slots[idx]
        pin = self.pin_entry.get()
        if not pin:
            messagebox.showerror("Error", "Enter the token PIN.")
            return

        lib = self.lib_path.get().strip()
        try:
            certs = signer_core.list_certificates(lib, slot_id, pin)
        except signer_core.TokenError as exc:
            messagebox.showerror("Token Error", str(exc))
            return

        self.selected_slot_id = slot_id
        self.selected_token_label = token_label
        self._certs = certs
        self._pin = pin
        display = [f"{c['subject_cn']}  (label: {c['label']})" for c in certs]
        self.cert_dropdown["values"] = display
        if display:
            self.cert_dropdown.current(0)
        self._log(f"Token unlocked. Found {len(certs)} certificate(s).")

    def _add_files(self):
        paths = filedialog.askopenfilenames(
            title="Select PDF files", filetypes=[("PDF files", "*.pdf")]
        )
        for p in paths:
            if p not in self.pdf_files:
                self.pdf_files.append(p)
                self.file_listbox.insert("end", p)

    def _add_folder(self):
        folder = filedialog.askdirectory(title="Select folder containing PDFs")
        if not folder:
            return
        for fname in sorted(os.listdir(folder)):
            if fname.lower().endswith(".pdf"):
                full = os.path.join(folder, fname)
                if full not in self.pdf_files:
                    self.pdf_files.append(full)
                    self.file_listbox.insert("end", full)

    def _remove_selected(self):
        selected = list(self.file_listbox.curselection())
        for idx in reversed(selected):
            path = self.file_listbox.get(idx)
            self.pdf_files.remove(path)
            self.file_listbox.delete(idx)

    def _clear_files(self):
        self.pdf_files = []
        self.file_listbox.delete(0, "end")

    def _browse_output(self):
        folder = filedialog.askdirectory(title="Select output folder for signed PDFs")
        if folder:
            self.output_dir.set(folder)

    # --------------------------------------------------------------- sign
    def _start_batch_sign(self):
        if not self.pdf_files:
            messagebox.showerror("Error", "Add at least one PDF file.")
            return
        if not self.output_dir.get():
            messagebox.showerror("Error", "Choose an output folder.")
            return

        if self.demo_mode.get():
            # Demo mode: skip all token/PIN checks entirely.
            self.pkcs11_signer = None
            self._log("Demo Mode is ON — signing with a fake stamp, no token used.")
            self.sign_button.config(state="disabled")
            self.progress["value"] = 0
            self.progress["maximum"] = len(self.pdf_files)
            thread = threading.Thread(target=self._run_batch, daemon=True)
            thread.start()
            return

        if not hasattr(self, "_certs") or not self._certs:
            messagebox.showerror("Error", "Unlock the token and select a certificate first.")
            return

        cert_idx = self.cert_dropdown.current()
        if cert_idx < 0:
            messagebox.showerror("Error", "Select a certificate.")
            return
        cert_label = self._certs[cert_idx]["label"]
        cert_id = self._certs[cert_idx].get("id")

        try:
            self.pkcs11_signer = signer_core.build_pkcs11_signer(
                self.lib_path.get().strip(), self.selected_token_label, self._pin,
                cert_label, cert_id=cert_id
            )
        except signer_core.TokenError as exc:
            messagebox.showerror("Token Error", str(exc))
            return

        self.sign_button.config(state="disabled")
        self.progress["value"] = 0
        self.progress["maximum"] = len(self.pdf_files)

        thread = threading.Thread(target=self._run_batch, daemon=True)
        thread.start()

    def _run_batch(self):
        def on_progress(i, total, filename, status, error_msg):
            self.progress["value"] = i
            if status == "SUCCESS":
                self._log(f"[{i}/{total}] OK   - {filename}")
            else:
                self._log(f"[{i}/{total}] FAIL - {filename} - {error_msg}")

        results = signer_core.batch_sign(
            self.pdf_files,
            self.output_dir.get(),
            self.pkcs11_signer,
            reason=self.reason_var.get(),
            location=self.location_var.get(),
            progress_callback=on_progress,
            demo_mode=self.demo_mode.get(),
            demo_signer_name=self.demo_signer_name_var.get(),
        )

        ok_count = sum(1 for _, status, _ in results if status == "SUCCESS")
        fail_count = len(results) - ok_count
        self._log(f"Done. {ok_count} signed, {fail_count} failed. "
                   f"See audit_log.csv in the output folder.")
        self.sign_button.config(state="normal")
        messagebox.showinfo(
            "Batch signing complete",
            f"{ok_count} PDF(s) signed successfully.\n{fail_count} failed.\n\n"
            f"Check audit_log.csv in:\n{self.output_dir.get()}",
        )


if __name__ == "__main__":
    app = BatchSignApp()
    app.mainloop()
