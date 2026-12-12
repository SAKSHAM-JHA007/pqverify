"""PQVerify — Native Tkinter Desktop Application for Post-Quantum Package Verification."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from core.benchmarks import run_benchmarks
from core.crypto_engine import ALGORITHMS, DEFAULT_ALGORITHM, b64_decode, b64_encode, generate_keypair
from core.package_signer import VerificationResult, bootstrap_workspace, sign_package, verify_package
from core.revocation import list_revoked, restore_key, revoke_key

BASE_DIR = (
    Path(sys.executable).resolve().parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent
)
WORKSPACE_DIR = BASE_DIR / "workspace"
REVOCATION_FILE = BASE_DIR / "keys" / "revoked_keys.json"
DEMO_ZIP = WORKSPACE_DIR / "sample_app_v1.0.zip"
DEMO_SIG = WORKSPACE_DIR / "sample_app_v1.0.zip.pqsig.json"
DEMO_PRIV = WORKSPACE_DIR / "publisher_private.key.json"
DEMO_PUB = WORKSPACE_DIR / "publisher_public.key.json"

STATUS_STYLES = {
    "AUTHENTIC": ("#dcfce7", "#166534"),
    "REVOKED_KEY": ("#fef3c7", "#92400e"),
    "TAMPERED": ("#fee2e2", "#991b1b"),
    "INVALID_SIGNATURE": ("#fee2e2", "#991b1b"),
}


def _read_json_safe(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


class PQVerifyDesktopApp(tk.Tk):
    """5-tab Tkinter desktop application sharing the PQVerify core engine."""

    def __init__(self) -> None:
        super().__init__()
        self.title("PQVerify — Post-Quantum Software Package Verification")
        self.geometry("1040x720")
        self.minsize(920, 640)

        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Header.TLabel", font=("Segoe UI", 14, "bold"))
        style.configure("Sub.TLabel", font=("Segoe UI", 9), foreground="#475569")
        style.configure("Section.TLabelframe.Label", font=("Segoe UI", 10, "bold"))

        bootstrap_workspace(WORKSPACE_DIR, REVOCATION_FILE, force=False)

        self.status_var = tk.StringVar()
        self._build_header()
        self._build_tabs()
        self.refresh_status()

    def _build_header(self) -> None:
        bar = ttk.Frame(self, padding=(14, 10))
        bar.pack(fill="x")

        left = ttk.Frame(bar)
        left.pack(side="left", fill="x", expand=True)
        ttk.Label(left, text="PQVerify — NIST ML-DSA (FIPS 204) Desktop", style="Header.TLabel").pack(anchor="w")
        ttk.Label(left, textvariable=self.status_var, style="Sub.TLabel").pack(anchor="w", pady=(2, 0))

        ttk.Button(bar, text="Reset Demo Workspace", command=self._reset_workspace).pack(side="right")
        ttk.Separator(self, orient="horizontal").pack(fill="x")

    def _build_tabs(self) -> None:
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=12, pady=10)

        self._build_publisher_tab()
        self._build_verifier_tab()
        self._build_batch_tab()
        self._build_benchmark_tab()
        self._build_revocation_tab()

    def refresh_status(self) -> None:
        pub = _read_json_safe(DEMO_PUB)
        revoked = list_revoked(REVOCATION_FILE)
        key_id = pub.get("key_id", "N/A")
        algo = pub.get("algorithm", "N/A")
        self.status_var.set(f"Active Demo Key ID: {key_id}   |   Algorithm: {algo}   |   Revoked Keys: {len(revoked)}")
        if hasattr(self, "rev_key_var") and not self.rev_key_var.get():
            self.rev_key_var.set(key_id if key_id != "N/A" else "")
        if hasattr(self, "_refresh_revocation_table"):
            self._refresh_revocation_table()

    def _reset_workspace(self) -> None:
        bootstrap_workspace(WORKSPACE_DIR, REVOCATION_FILE, force=True)
        pub = _read_json_safe(DEMO_PUB)
        self.rev_key_var.set(pub.get("key_id", ""))
        self.refresh_status()
        messagebox.showinfo("Workspace Reset", "Demo keys, sample package, signature, and revocation registry were reset.")

    # ── Tab 1: Publisher ──────────────────────────────────────────────────────
    def _build_publisher_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="1. Publisher (KeyGen & Sign)")

        kg_frame = ttk.LabelFrame(tab, text="Generate Workspace ML-DSA Keypair", style="Section.TLabelframe", padding=10)
        kg_frame.pack(fill="x", pady=(0, 10))

        ttk.Label(kg_frame, text="Algorithm:").pack(side="left")
        self.algo_var = tk.StringVar(value=DEFAULT_ALGORITHM)
        ttk.Combobox(
            kg_frame, textvariable=self.algo_var, values=list(ALGORITHMS.keys()), state="readonly", width=16
        ).pack(side="left", padx=(6, 14))
        ttk.Button(kg_frame, text="Generate New Workspace Keypair", command=self._generate_keys).pack(side="left")

        sign_frame = ttk.LabelFrame(tab, text="Sign a Software Package", style="Section.TLabelframe", padding=10)
        sign_frame.pack(fill="x", pady=(0, 10))
        sign_frame.columnconfigure(1, weight=1)

        self.sign_pkg_var = tk.StringVar(value=str(DEMO_ZIP))
        self.sign_key_var = tk.StringVar(value=str(DEMO_PRIV))

        ttk.Label(sign_frame, text="Package File:").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(sign_frame, textvariable=self.sign_pkg_var).grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(sign_frame, text="Browse...", command=lambda: self._pick_file(self.sign_pkg_var)).grid(row=0, column=2)

        ttk.Label(sign_frame, text="Private Key JSON:").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(sign_frame, textvariable=self.sign_key_var).grid(row=1, column=1, sticky="ew", padx=6)
        ttk.Button(
            sign_frame,
            text="Browse...",
            command=lambda: self._pick_file(self.sign_key_var, [("JSON files", "*.json"), ("All files", "*.*")]),
        ).grid(row=1, column=2)

        ttk.Button(sign_frame, text="Sign Package -> .pqsig.json", command=self._sign_selected).grid(
            row=2, column=1, sticky="w", pady=(8, 2), padx=6
        )

        out_frame = ttk.LabelFrame(tab, text="Generated Manifest Output", style="Section.TLabelframe", padding=8)
        out_frame.pack(fill="both", expand=True)
        self.pub_output = tk.Text(out_frame, height=12, font=("Consolas", 9), wrap="word")
        self.pub_output.pack(fill="both", expand=True)

    def _generate_keys(self) -> None:
        algo = self.algo_var.get()
        _, pub, priv_path, pub_path = generate_keypair(algorithm=algo, out_dir=WORKSPACE_DIR)
        if DEMO_ZIP.exists():
            sign_package(DEMO_ZIP, priv_path, DEMO_SIG)
        self.rev_key_var.set(pub["key_id"])
        self.refresh_status()
        self.pub_output.delete("1.0", "end")
        self.pub_output.insert(
            "end",
            f"Generated {algo} keypair (key_id: {pub['key_id']})\n"
            f"Private: {priv_path}\nPublic:  {pub_path}\n\n"
            + json.dumps(pub, indent=2),
        )

    def _sign_selected(self) -> None:
        pkg = Path(self.sign_pkg_var.get().strip())
        key = Path(self.sign_key_var.get().strip())
        try:
            manifest, sig_path = sign_package(pkg, key)
        except Exception as exc:
            messagebox.showerror("Signing Failed", str(exc))
            return
        self.pub_output.delete("1.0", "end")
        self.pub_output.insert("end", f"Saved signature manifest to:\n{sig_path}\n\n" + json.dumps(manifest, indent=2))
        messagebox.showinfo("Package Signed", f"Created {sig_path.name}")

    # ── Tab 2: Verifier & Tamper Lab ──────────────────────────────────────────
    def _build_verifier_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="2. Verifier & Tamper Lab")

        vf = ttk.LabelFrame(tab, text="Verify Package & Manifest", style="Section.TLabelframe", padding=10)
        vf.pack(fill="x", pady=(0, 10))
        vf.columnconfigure(1, weight=1)

        self.ver_pkg_var = tk.StringVar(value=str(DEMO_ZIP))
        self.ver_sig_var = tk.StringVar(value=str(DEMO_SIG))
        self.ver_pub_var = tk.StringVar(value=str(DEMO_PUB))

        for row, (label, var, ftypes) in enumerate(
            [
                ("Package File:", self.ver_pkg_var, None),
                ("Manifest (.pqsig.json):", self.ver_sig_var, [("JSON files", "*.json"), ("All files", "*.*")]),
                ("Public Key JSON:", self.ver_pub_var, [("JSON files", "*.json"), ("All files", "*.*")]),
            ]
        ):
            ttk.Label(vf, text=label).grid(row=row, column=0, sticky="w", pady=4)
            ttk.Entry(vf, textvariable=var).grid(row=row, column=1, sticky="ew", padx=6)
            ttk.Button(vf, text="Browse...", command=lambda v=var, ft=ftypes: self._pick_file(v, ft)).grid(
                row=row, column=2
            )

        ttk.Button(vf, text="Verify Selected Package", command=self._verify_selected).grid(
            row=3, column=1, sticky="w", pady=(8, 2), padx=6
        )

        lab = ttk.LabelFrame(
            tab,
            text="Interactive Tamper Attack Lab (Runs on Temp Copies of Demo Package)",
            style="Section.TLabelframe",
            padding=10,
        )
        lab.pack(fill="x", pady=(0, 10))
        for text, mode in [
            ("Verify Clean Demo", "clean"),
            ("Binary Tamper (1-bit flip)", "binary"),
            ("Signature Forgery (1-byte flip)", "sig"),
            ("Metadata Spoofing", "meta"),
        ]:
            ttk.Button(lab, text=text, command=lambda m=mode: self._run_tamper_lab(m)).pack(side="left", padx=(0, 8))

        res_frame = ttk.LabelFrame(tab, text="Verification Result", style="Section.TLabelframe", padding=10)
        res_frame.pack(fill="both", expand=True)

        self.res_banner = tk.Label(
            res_frame,
            text="Click 'Verify Selected Package' or run a Tamper Lab scenario.",
            font=("Segoe UI", 11, "bold"),
            bg="#e2e8f0",
            fg="#1e293b",
            anchor="w",
            padx=12,
            pady=10,
        )
        self.res_banner.pack(fill="x", pady=(0, 8))

        self.res_details = tk.Text(res_frame, height=8, font=("Consolas", 10), wrap="word", state="disabled")
        self.res_details.pack(fill="both", expand=True)

    def _display_verification_result(self, res: VerificationResult, prefix: str = "") -> None:
        bg, fg = STATUS_STYLES.get(res.status, ("#fee2e2", "#991b1b"))
        self.res_banner.configure(text=f"{res.status} — {res.title}", bg=bg, fg=fg)
        body = (
            (f"{prefix}\n\n" if prefix else "")
            + f"Details:        {res.details}\n"
            + f"Algorithm:      {res.algorithm or '-'}\n"
            + f"Key ID:         {res.key_id or '-'}\n"
            + f"Expected Hash:  {res.expected_hash or '-'}\n"
            + f"Actual Hash:    {res.actual_hash or '-'}\n"
        )
        self.res_details.configure(state="normal")
        self.res_details.delete("1.0", "end")
        self.res_details.insert("end", body)
        self.res_details.configure(state="disabled")

    def _verify_selected(self) -> None:
        res = verify_package(
            self.ver_pkg_var.get().strip(),
            self.ver_sig_var.get().strip(),
            self.ver_pub_var.get().strip(),
            REVOCATION_FILE,
        )
        self._display_verification_result(res)

    def _run_tamper_lab(self, mode: str) -> None:
        bootstrap_workspace(WORKSPACE_DIR, REVOCATION_FILE, force=False)
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            tmp_zip = tmp / DEMO_ZIP.name
            tmp_sig = tmp / DEMO_SIG.name
            tmp_zip.write_bytes(DEMO_ZIP.read_bytes())
            tmp_sig.write_bytes(DEMO_SIG.read_bytes())

            note = "Clean demo package verified without modification."
            if mode == "binary":
                raw = bytearray(tmp_zip.read_bytes())
                raw[len(raw) // 2] ^= 0x01
                tmp_zip.write_bytes(bytes(raw))
                note = "Simulated Attack: Flipped 1 bit (byte ^ 0x01) inside the .zip binary."
            elif mode == "sig":
                manifest = json.loads(tmp_sig.read_text(encoding="utf-8"))
                sig_bytes = bytearray(b64_decode(manifest["signature_b64"]))
                sig_bytes[len(sig_bytes) // 2] ^= 0xFF
                manifest["signature_b64"] = b64_encode(bytes(sig_bytes))
                tmp_sig.write_text(json.dumps(manifest), encoding="utf-8")
                note = "Simulated Attack: Flipped 1 byte inside the ML-DSA signature payload."
            elif mode == "meta":
                manifest = json.loads(tmp_sig.read_text(encoding="utf-8"))
                manifest["signed_metadata"]["timestamp"] = "2099-12-31T23:59:59Z"
                tmp_sig.write_text(json.dumps(manifest), encoding="utf-8")
                note = "Simulated Attack: Altered signed_metadata.timestamp without re-signing."

            res = verify_package(tmp_zip, tmp_sig, DEMO_PUB, REVOCATION_FILE)
            self._display_verification_result(res, prefix=note)

    # ── Tab 3: Batch Verification ─────────────────────────────────────────────
    def _build_batch_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="3. Batch Verification")

        ctrl = ttk.LabelFrame(tab, text="Batch Verify Directory", style="Section.TLabelframe", padding=10)
        ctrl.pack(fill="x", pady=(0, 10))
        ctrl.columnconfigure(1, weight=1)

        self.batch_dir_var = tk.StringVar(value=str(WORKSPACE_DIR))
        self.batch_pub_var = tk.StringVar(value=str(DEMO_PUB))

        ttk.Label(ctrl, text="Target Directory:").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(ctrl, textvariable=self.batch_dir_var).grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(ctrl, text="Browse...", command=self._pick_dir).grid(row=0, column=2)

        ttk.Label(ctrl, text="Public Key JSON:").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(ctrl, textvariable=self.batch_pub_var).grid(row=1, column=1, sticky="ew", padx=6)
        ttk.Button(
            ctrl,
            text="Browse...",
            command=lambda: self._pick_file(self.batch_pub_var, [("JSON files", "*.json"), ("All files", "*.*")]),
        ).grid(row=1, column=2)

        ttk.Button(ctrl, text="Run Batch Verification", command=self._run_batch).grid(
            row=2, column=1, sticky="w", pady=(8, 2), padx=6
        )

        cols = ("Package", "Status", "Algorithm", "Key ID", "Details")
        self.batch_tree = ttk.Treeview(tab, columns=cols, show="headings")
        for col, width in [("Package", 190), ("Status", 140), ("Algorithm", 100), ("Key ID", 140), ("Details", 380)]:
            self.batch_tree.heading(col, text=col)
            self.batch_tree.column(col, width=width, anchor="w")
        self.batch_tree.pack(fill="both", expand=True)

    def _run_batch(self) -> None:
        for item in self.batch_tree.get_children():
            self.batch_tree.delete(item)
        target_dir = Path(self.batch_dir_var.get().strip())
        pub_path = Path(self.batch_pub_var.get().strip())
        if not target_dir.is_dir():
            messagebox.showerror("Invalid Directory", f"Directory not found: {target_dir}")
            return
        sig_files = sorted(target_dir.glob("*.pqsig.json"))
        if not sig_files:
            messagebox.showinfo("No Manifests", f"No *.pqsig.json files found in {target_dir}")
            return
        for sig_path in sig_files:
            pkg_name = sig_path.name[: -len(".pqsig.json")]
            res = verify_package(target_dir / pkg_name, sig_path, pub_path, REVOCATION_FILE)
            self.batch_tree.insert(
                "", "end", values=(pkg_name, res.status, res.algorithm or "-", res.key_id or "-", res.details)
            )

    # ── Tab 4: Benchmarks ─────────────────────────────────────────────────────
    def _build_benchmark_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="4. PQC vs. Classical Benchmarks")

        top = ttk.Frame(tab)
        top.pack(fill="x", pady=(0, 8))
        self.bench_btn = ttk.Button(top, text="Run Live Benchmarks (N=5)", command=self._start_benchmarks)
        self.bench_btn.pack(side="left")
        self.bench_status = tk.StringVar(value="Click to benchmark Ed25519, RSA-2048, ML-DSA-44/65/87.")
        ttk.Label(top, textvariable=self.bench_status, style="Sub.TLabel").pack(side="left", padx=12)

        cols = (
            "Algorithm",
            "Type",
            "KeyGen (ms)",
            "Sign (ms)",
            "Verify (ms)",
            "Public Key (Bytes)",
            "Private Key (Bytes)",
            "Signature (Bytes)",
        )
        self.bench_tree = ttk.Treeview(tab, columns=cols, show="headings", height=6)
        for col in cols:
            self.bench_tree.heading(col, text=col)
            self.bench_tree.column(col, width=115, anchor="center")
        self.bench_tree.pack(fill="x", pady=(0, 10))

        charts = ttk.Frame(tab)
        charts.pack(fill="both", expand=True)
        self.size_canvas = tk.Canvas(charts, bg="#ffffff", highlightthickness=1, highlightbackground="#cbd5e1")
        self.size_canvas.pack(side="left", fill="both", expand=True, padx=(0, 6))
        self.lat_canvas = tk.Canvas(charts, bg="#ffffff", highlightthickness=1, highlightbackground="#cbd5e1")
        self.lat_canvas.pack(side="left", fill="both", expand=True, padx=(6, 0))

    def _start_benchmarks(self) -> None:
        self.bench_btn.configure(state="disabled")
        self.bench_status.set("Running benchmarks (N=5 iterations)...")

        def worker() -> None:
            try:
                rows = run_benchmarks(iterations=5)
                self.after(0, lambda: self._render_benchmarks(rows))
            except Exception as exc:
                self.after(0, lambda: self._benchmark_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _benchmark_error(self, msg: str) -> None:
        self.bench_btn.configure(state="normal")
        self.bench_status.set("Benchmark failed.")
        messagebox.showerror("Benchmark Error", msg)

    def _render_benchmarks(self, rows: list[dict[str, Any]]) -> None:
        self.bench_btn.configure(state="normal")
        self.bench_status.set("Completed N=5 iterations across 5 signature schemes.")
        for item in self.bench_tree.get_children():
            self.bench_tree.delete(item)
        for r in rows:
            self.bench_tree.insert(
                "",
                "end",
                values=(
                    r["Algorithm"],
                    r["Type"],
                    r["KeyGen (ms)"],
                    r["Sign (ms)"],
                    r["Verify (ms)"],
                    r["Public Key (Bytes)"],
                    r["Private Key (Bytes)"],
                    r["Signature (Bytes)"],
                ),
            )
        self._draw_grouped_bars(
            self.size_canvas,
            "Public Key vs. Signature Size (Bytes)",
            rows,
            ("Public Key (Bytes)", "#2563eb", "Public Key"),
            ("Signature (Bytes)", "#7c3aed", "Signature"),
        )
        self._draw_grouped_bars(
            self.lat_canvas,
            "Sign vs. Verify Latency (ms)",
            rows,
            ("Sign (ms)", "#059669", "Sign (ms)"),
            ("Verify (ms)", "#d97706", "Verify (ms)"),
        )

    def _draw_grouped_bars(
        self,
        canvas: tk.Canvas,
        title: str,
        rows: list[dict[str, Any]],
        series_a: tuple[str, str, str],
        series_b: tuple[str, str, str],
    ) -> None:
        canvas.update_idletasks()
        canvas.delete("all")
        w = max(canvas.winfo_width(), 420)
        h = max(canvas.winfo_height(), 260)

        canvas.create_text(14, 14, text=title, anchor="nw", font=("Segoe UI", 10, "bold"), fill="#0f172a")
        canvas.create_rectangle(w - 190, 14, w - 178, 26, fill=series_a[1], outline="")
        canvas.create_text(w - 173, 20, text=series_a[2], anchor="w", font=("Segoe UI", 8), fill="#334155")
        canvas.create_rectangle(w - 95, 14, w - 83, 26, fill=series_b[1], outline="")
        canvas.create_text(w - 78, 20, text=series_b[2], anchor="w", font=("Segoe UI", 8), fill="#334155")

        max_val = max(max(float(r[series_a[0]]), float(r[series_b[0]])) for r in rows) or 1.0
        left_pad = 92
        right_pad = 62
        top_pad = 46
        row_h = max((h - top_pad - 16) / max(len(rows), 1), 34)
        bar_area = max(w - left_pad - right_pad, 80)

        for idx, row in enumerate(rows):
            y0 = top_pad + idx * row_h
            canvas.create_text(12, y0 + row_h * 0.4, text=row["Algorithm"], anchor="w", font=("Segoe UI", 9, "bold"), fill="#1e293b")
            for offset, (key, color, _) in enumerate((series_a, series_b)):
                val = float(row[key])
                bar_w = max((val / max_val) * bar_area, 2) if val > 0 else 0
                by0 = y0 + 4 + offset * 14
                canvas.create_rectangle(left_pad, by0, left_pad + bar_w, by0 + 11, fill=color, outline="")
                label = f"{val:.2f}" if isinstance(row[key], float) else f"{int(val)}"
                canvas.create_text(left_pad + bar_w + 5, by0 + 5, text=label, anchor="w", font=("Segoe UI", 8), fill="#334155")

    # ── Tab 5: Key Revocation ─────────────────────────────────────────────────
    def _build_revocation_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="5. Key Revocation")

        ctrl = ttk.LabelFrame(tab, text="Manage Revoked Keys (keys/revoked_keys.json)", style="Section.TLabelframe", padding=10)
        ctrl.pack(fill="x", pady=(0, 10))
        ctrl.columnconfigure(1, weight=1)

        pub = _read_json_safe(DEMO_PUB)
        self.rev_key_var = tk.StringVar(value=pub.get("key_id", ""))
        self.rev_reason_var = tk.StringVar(value="Build server key compromised")

        ttk.Label(ctrl, text="Key ID:").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(ctrl, textvariable=self.rev_key_var).grid(row=0, column=1, sticky="ew", padx=6)

        ttk.Label(ctrl, text="Reason:").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(ctrl, textvariable=self.rev_reason_var).grid(row=1, column=1, sticky="ew", padx=6)

        btns = ttk.Frame(ctrl)
        btns.grid(row=2, column=1, sticky="w", pady=(8, 2), padx=6)
        ttk.Button(btns, text="Revoke Key ID", command=self._revoke_key).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Restore Key ID", command=self._restore_key).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Test Demo Package Status", command=self._test_demo_revocation).pack(side="left")

        self.rev_tree = ttk.Treeview(tab, columns=("Key ID", "Reason", "Revoked At"), show="headings")
        for col, width in [("Key ID", 180), ("Reason", 460), ("Revoked At", 220)]:
            self.rev_tree.heading(col, text=col)
            self.rev_tree.column(col, width=width, anchor="w")
        self.rev_tree.pack(fill="both", expand=True)

    def _refresh_revocation_table(self) -> None:
        for item in self.rev_tree.get_children():
            self.rev_tree.delete(item)
        for entry in list_revoked(REVOCATION_FILE):
            self.rev_tree.insert("", "end", values=(entry.get("key_id"), entry.get("reason"), entry.get("revoked_at")))

    def _revoke_key(self) -> None:
        try:
            entry = revoke_key(self.rev_key_var.get(), self.rev_reason_var.get(), REVOCATION_FILE)
        except ValueError as exc:
            messagebox.showerror("Invalid Key ID", str(exc))
            return
        self.refresh_status()
        messagebox.showwarning("Key Revoked", f"Revoked key {entry['key_id']}.")

    def _restore_key(self) -> None:
        key_id = self.rev_key_var.get().strip()
        if restore_key(key_id, REVOCATION_FILE):
            self.refresh_status()
            messagebox.showinfo("Key Restored", f"Restored key {key_id}.")
        else:
            messagebox.showinfo("Not Found", f"Key {key_id} was not in the revocation registry.")

    def _test_demo_revocation(self) -> None:
        res = verify_package(DEMO_ZIP, DEMO_SIG, DEMO_PUB, REVOCATION_FILE)
        messagebox.showinfo("Demo Verification Status", f"{res.status} — {res.title}\n\n{res.details}")

    # ── Shared file/dir pickers ───────────────────────────────────────────────
    @staticmethod
    def _pick_file(target_var: tk.StringVar, filetypes: list[tuple[str, str]] | None = None) -> None:
        path = filedialog.askopenfilename(
            initialdir=str(WORKSPACE_DIR),
            filetypes=filetypes or [("All files", "*.*")],
        )
        if path:
            target_var.set(path)

    def _pick_dir(self) -> None:
        path = filedialog.askdirectory(initialdir=str(WORKSPACE_DIR))
        if path:
            self.batch_dir_var.set(path)


def main() -> None:
    app = PQVerifyDesktopApp()
    app.mainloop()


if __name__ == "__main__":
    main()
