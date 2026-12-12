"""PQVerify — Interactive Streamlit Dashboard for Post-Quantum Software Package Verification."""

from __future__ import annotations

import json
import sys
import tempfile
import zipfile
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from core.archive_inspector import (
    compare_archives,
    evaluate_deployment_policy,
    generate_audit_certificate_html,
    inspect_archive,
)
from core.benchmarks import run_benchmarks
from core.crypto_engine import ALGORITHMS, b64_decode, b64_encode, generate_keypair
from core.package_signer import (
    VerificationResult,
    bootstrap_workspace as _bootstrap_core,
    sign_package,
    verify_package,
)
from core.revocation import list_revoked, restore_key, revoke_key
from core.transparency_log import append_log_entry, verify_ledger_integrity

BASE_DIR = (
    Path(sys.executable).resolve().parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent
)
WORKSPACE_DIR = BASE_DIR / "workspace"
REVOCATION_FILE = BASE_DIR / "keys" / "revoked_keys.json"
DEMO_ZIP = WORKSPACE_DIR / "sample_app_v1.0.zip"
DEMO_SIG = WORKSPACE_DIR / "sample_app_v1.0.zip.pqsig.json"
TROJAN_ZIP = WORKSPACE_DIR / "sample_app_v1.1_trojan.zip"
TRANSPARENCY_LOG = WORKSPACE_DIR / "transparency_log.jsonl"
DEMO_PRIV = WORKSPACE_DIR / "publisher_private.key.json"
DEMO_PUB = WORKSPACE_DIR / "publisher_public.key.json"


def bootstrap_workspace(force: bool = False) -> None:
    """Auto-create demo keys, sample package, and signature if missing (or on reset)."""
    _bootstrap_core(WORKSPACE_DIR, REVOCATION_FILE, force=force)


def _read_json_safe(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _render_result(res: VerificationResult) -> None:
    if res.status == "AUTHENTIC":
        st.success(f"**{res.status} — {res.title}**\n\n{res.details}")
    elif res.status == "REVOKED_KEY":
        st.warning(f"**{res.status} — {res.title}**\n\n{res.details}")
    else:
        st.error(f"**{res.status} — {res.title}**\n\n{res.details}")

    c1, c2 = st.columns(2)
    c1.metric("Algorithm", res.algorithm or "N/A")
    c2.metric("Key ID", res.key_id or "N/A")
    st.code(
        f"Expected SHA-256: {res.expected_hash or '-'}\n"
        f"Actual SHA-256:   {res.actual_hash or '-'}",
        language="text",
    )


def main() -> None:
    st.set_page_config(page_title="PQVerify — Post-Quantum Package Verification", page_icon="🔐", layout="wide")
    bootstrap_workspace(force=False)

    pub_info = _read_json_safe(DEMO_PUB)
    revoked_entries = list_revoked(REVOCATION_FILE)

    with st.sidebar:
        st.title("🔐 PQVerify")
        st.caption("NIST FIPS 204 (ML-DSA) Package Verification")
        st.divider()
        st.metric("Active Demo Key ID", pub_info.get("key_id", "N/A"))
        st.caption(f"Algorithm: `{pub_info.get('algorithm', 'N/A')}`")
        st.metric("Revoked Keys", len(revoked_entries))
        st.divider()
        if st.button("🔄 Reset Demo Workspace"):
            bootstrap_workspace(force=True)
            st.toast("Demo workspace regenerated and revocation registry cleared.")
            st.rerun()

    st.title("PQVerify — Post-Quantum Software Package Verification")
    st.markdown(
        "Sign and verify software release artifacts using quantum-resistant **ML-DSA (FIPS 204)** signatures."
    )

    tab_pub, tab_ver, tab_batch, tab_bench, tab_rev, tab_forensics = st.tabs(
        [
            "1. Publisher (KeyGen & Sign)",
            "2. Verifier & Tamper Lab",
            "3. Batch Verification",
            "4. PQC vs. Classical Benchmarks",
            "5. Key Revocation",
            "🔍 Archive Forensics & Audit",
        ]
    )

    # Tab 1: Publisher
    with tab_pub:
        st.subheader("Generate ML-DSA Keypair")
        col_algo, col_btn = st.columns([2, 1])
        algo_choice = col_algo.selectbox("ML-DSA Security Level", list(ALGORITHMS.keys()), index=1)
        if col_btn.button("Generate New Workspace Keypair"):
            _, pub, _, _ = generate_keypair(algorithm=algo_choice, out_dir=WORKSPACE_DIR)
            if DEMO_ZIP.exists():
                sign_package(DEMO_ZIP, DEMO_PRIV, DEMO_SIG)
            st.success(f"Generated {algo_choice} keypair (`{pub['key_id']}`) and re-signed demo package.")
            st.rerun()

        pub_info = _read_json_safe(DEMO_PUB)
        with st.expander("Current Workspace Public Key (`publisher_public.key.json`)", expanded=False):
            st.json(pub_info)
            st.download_button(
                "Download Public Key JSON",
                data=DEMO_PUB.read_bytes(),
                file_name="publisher_public.key.json",
                mime="application/json",
            )

        st.divider()
        st.subheader("Sign a Software Package")
        uploaded_pkg = st.file_uploader("Upload package file (.zip, .tar.gz, .whl, .exe, or any binary)", key="sign_pkg")
        uploaded_priv = st.file_uploader(
            "Optional custom private key (*.key.json) — defaults to workspace key",
            type=["json"],
            key="sign_priv",
        )

        if uploaded_pkg and st.button("Sign Uploaded Package"):
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                pkg_path = tmp / uploaded_pkg.name
                pkg_path.write_bytes(uploaded_pkg.getvalue())
                key_path = DEMO_PRIV
                if uploaded_priv is not None:
                    key_path = tmp / uploaded_priv.name
                    key_path.write_bytes(uploaded_priv.getvalue())
                try:
                    manifest, sig_path = sign_package(pkg_path, key_path)
                    sig_bytes = sig_path.read_bytes()
                    st.success(f"Signed `{uploaded_pkg.name}` with `{manifest['signed_metadata']['algorithm']}`.")
                    st.json(manifest)
                    st.download_button(
                        f"Download {uploaded_pkg.name}.pqsig.json",
                        data=sig_bytes,
                        file_name=f"{uploaded_pkg.name}.pqsig.json",
                        mime="application/json",
                    )
                except Exception as exc:
                    st.error(f"Signing failed: {exc}")

    # Tab 2: Verifier & Tamper Lab
    with tab_ver:
        st.subheader("Verify Uploaded Package")
        v_col1, v_col2, v_col3 = st.columns(3)
        v_pkg = v_col1.file_uploader("Package File", key="ver_pkg")
        v_sig = v_col2.file_uploader("Manifest (.pqsig.json)", type=["json"], key="ver_sig")
        v_pub = v_col3.file_uploader("Public Key (defaults to workspace key)", type=["json"], key="ver_pub")

        if v_pkg and v_sig and st.button("Verify Uploaded Package"):
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                p_path = tmp / v_pkg.name
                s_path = tmp / v_sig.name
                p_path.write_bytes(v_pkg.getvalue())
                s_path.write_bytes(v_sig.getvalue())
                pub_path = DEMO_PUB
                if v_pub is not None:
                    pub_path = tmp / v_pub.name
                    pub_path.write_bytes(v_pub.getvalue())
                res = verify_package(p_path, s_path, pub_path, REVOCATION_FILE)
                _render_result(res)

        st.divider()
        st.subheader("Interactive Tamper Attack Lab (Demo Package)")
        st.caption(
            f"Runs on temporary copies of `{DEMO_ZIP.name}` so your original workspace demo files stay intact."
        )

        b1, b2, b3, b4 = st.columns(4)
        attack_mode = None
        if b1.button("✅ Verify Clean Demo"):
            attack_mode = "clean"
        if b2.button("💣 Binary Tamper (1-bit flip)"):
            attack_mode = "binary"
        if b3.button("✍️ Signature Forgery (1-byte flip)"):
            attack_mode = "sig"
        if b4.button("📝 Metadata Spoofing"):
            attack_mode = "meta"

        if attack_mode:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                tmp_zip = tmp / DEMO_ZIP.name
                tmp_sig = tmp / DEMO_SIG.name
                tmp_zip.write_bytes(DEMO_ZIP.read_bytes())
                tmp_sig.write_bytes(DEMO_SIG.read_bytes())

                if attack_mode == "binary":
                    raw = bytearray(tmp_zip.read_bytes())
                    raw[len(raw) // 2] ^= 0x01
                    tmp_zip.write_bytes(bytes(raw))
                    st.info("Simulated Attack: Flipped 1 bit (`byte ^ 0x01`) in the middle of the `.zip` binary.")
                elif attack_mode == "sig":
                    manifest = json.loads(tmp_sig.read_text(encoding="utf-8"))
                    sig_bytes = bytearray(b64_decode(manifest["signature_b64"]))
                    sig_bytes[len(sig_bytes) // 2] ^= 0xFF
                    manifest["signature_b64"] = b64_encode(bytes(sig_bytes))
                    tmp_sig.write_text(json.dumps(manifest), encoding="utf-8")
                    st.info("Simulated Attack: Flipped 1 byte inside the ML-DSA signature payload.")
                elif attack_mode == "meta":
                    manifest = json.loads(tmp_sig.read_text(encoding="utf-8"))
                    manifest["signed_metadata"]["timestamp"] = "2099-12-31T23:59:59Z"
                    tmp_sig.write_text(json.dumps(manifest), encoding="utf-8")
                    st.info("Simulated Attack: Altered `signed_metadata.timestamp` without re-signing.")

                res = verify_package(tmp_zip, tmp_sig, DEMO_PUB, REVOCATION_FILE)
                _render_result(res)

    # Tab 3: Batch Verification
    with tab_batch:
        st.subheader("Batch Package Verification")
        batch_pkgs = st.file_uploader("Upload package files", accept_multiple_files=True, key="batch_pkgs")
        batch_sigs = st.file_uploader(
            "Upload corresponding .pqsig.json manifests",
            type=["json"],
            accept_multiple_files=True,
            key="batch_sigs",
        )
        batch_pub = st.file_uploader(
            "Public Key (defaults to workspace key)", type=["json"], key="batch_pub"
        )

        if batch_pkgs and batch_sigs and st.button("Run Batch Verification"):
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                pkg_map = {}
                for f in batch_pkgs:
                    p = tmp / f.name
                    p.write_bytes(f.getvalue())
                    pkg_map[f.name] = p

                pub_path = DEMO_PUB
                if batch_pub is not None:
                    pub_path = tmp / batch_pub.name
                    pub_path.write_bytes(batch_pub.getvalue())

                rows = []
                for sf in batch_sigs:
                    s_path = tmp / sf.name
                    s_path.write_bytes(sf.getvalue())
                    target_name = sf.name[: -len(".pqsig.json")] if sf.name.endswith(".pqsig.json") else sf.name
                    p_path = pkg_map.get(target_name, tmp / target_name)
                    res = verify_package(p_path, s_path, pub_path, REVOCATION_FILE)
                    rows.append(
                        {
                            "Package": target_name,
                            "Manifest": sf.name,
                            "Status": res.status,
                            "Algorithm": res.algorithm or "-",
                            "Key ID": res.key_id or "-",
                            "Details": res.details,
                        }
                    )
                df_batch = pd.DataFrame(rows)
                st.dataframe(df_batch, hide_index=True)

    # Tab 4: Benchmarks
    with tab_bench:
        st.subheader("Post-Quantum vs. Classical Signature Benchmarks")
        st.caption("Measures in-memory KeyGen, Sign, Verify latency (N=5 iterations) and artifact sizes.")
        if st.button("⚡ Run Live Benchmarks (N=5)"):
            with st.spinner("Benchmarking Ed25519, RSA-2048, ML-DSA-44, ML-DSA-65, and ML-DSA-87..."):
                bench_rows = run_benchmarks(iterations=5)
            st.session_state["bench_df"] = pd.DataFrame(bench_rows)

        if "bench_df" in st.session_state:
            df = st.session_state["bench_df"]
            st.dataframe(df, hide_index=True)

            size_df = df.melt(
                id_vars=["Algorithm", "Type"],
                value_vars=["Public Key (Bytes)", "Signature (Bytes)"],
                var_name="Metric",
                value_name="Bytes",
            )
            fig_sizes = px.bar(
                size_df,
                x="Algorithm",
                y="Bytes",
                color="Metric",
                barmode="group",
                title="Public Key & Signature Size Comparison (Bytes)",
                text_auto=True,
            )
            st.plotly_chart(fig_sizes)

            lat_df = df.melt(
                id_vars=["Algorithm", "Type"],
                value_vars=["Sign (ms)", "Verify (ms)"],
                var_name="Operation",
                value_name="Latency (ms)",
            )
            fig_lat = px.bar(
                lat_df,
                x="Algorithm",
                y="Latency (ms)",
                color="Operation",
                barmode="group",
                title="Sign & Verify Latency Comparison (ms)",
                text_auto=True,
            )
            st.plotly_chart(fig_lat)

    # Tab 5: Key Revocation
    with tab_rev:
        st.subheader("Key Revocation Registry (`keys/revoked_keys.json`)")
        default_id = pub_info.get("key_id", "")
        r_col1, r_col2 = st.columns([1, 2])
        target_key_id = r_col1.text_input("Key ID to Revoke / Restore", value=default_id)
        revoke_reason = r_col2.text_input("Revocation Reason", value="Build server key compromised")

        act1, act2, act3 = st.columns(3)
        if act1.button("🚫 Revoke Key ID"):
            try:
                entry = revoke_key(target_key_id, revoke_reason, REVOCATION_FILE)
                st.warning(f"Revoked key `{entry['key_id']}`.")
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))

        if act2.button("✅ Restore Key ID"):
            if restore_key(target_key_id, REVOCATION_FILE):
                st.success(f"Restored key `{target_key_id}`.")
                st.rerun()
            else:
                st.info(f"Key `{target_key_id}` was not in the revocation registry.")

        if act3.button("🔍 Test Demo Package Status"):
            res = verify_package(DEMO_ZIP, DEMO_SIG, DEMO_PUB, REVOCATION_FILE)
            _render_result(res)

        current_revoked = list_revoked(REVOCATION_FILE)
        if current_revoked:
            st.dataframe(pd.DataFrame(current_revoked), hide_index=True)
        else:
            st.info("No keys are currently revoked.")

    # Tab 6: Archive Forensics & Audit
    with tab_forensics:
        st.subheader("Package Deep Inspection & Audit Certificate")

        if st.button("Generate Trojanized Sample Archive", key="generate_trojan_archive"):
            WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(TROJAN_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(
                    "app.py",
                    'def main():\n    print("Modified sample application v1.1")\n',
                )
                archive.writestr(
                    "payload.sh",
                    "# Harmless forensic demonstration payload\n"
                    "echo 'PQVerify test payload; no system changes are made.'\n",
                )
                archive.writestr("../evil.txt", "Traversal test marker only.\n")
            st.session_state["forensics_source"] = "Trojanized sample archive"
            st.success(f"Created `{TROJAN_ZIP}` for safe policy-gate demonstration.")

        source_options = ["Demo package", "Upload a package"]
        if TROJAN_ZIP.is_file():
            source_options.insert(1, "Trojanized sample archive")
        source = st.selectbox(
            "Package to inspect",
            source_options,
            key="forensics_source",
        )
        uploaded_audit_pkg = None
        if source == "Upload a package":
            uploaded_audit_pkg = st.file_uploader(
                "Package file",
                type=["zip", "gz", "tar", "tgz"],
                key="forensics_pkg",
            )

        policy_col1, policy_col2 = st.columns(2)
        require_level_3 = policy_col1.checkbox(
            "Require NIST Level 3+ (ML-DSA-65/87)",
            value=True,
            key="policy_level_3",
        )
        block_executables = policy_col2.checkbox(
            "Block Executable/Script Payloads",
            value=True,
            key="policy_block_executables",
        )
        block_traversal = st.checkbox(
            "Block Zip-Slip Path Traversal",
            value=True,
            key="policy_block_traversal",
        )
        min_nist_level = 3 if require_level_3 else 2

        audit_sig = st.file_uploader(
            "Optional signature manifest (required for uploaded/trojanized packages)",
            type=["json"],
            key="forensics_sig",
        )
        audit_pub = st.file_uploader(
            "Optional public key (defaults to workspace key)",
            type=["json"],
            key="forensics_pub",
        )

        if source != "Upload a package" or uploaded_audit_pkg is not None:
            with tempfile.TemporaryDirectory() as audit_tmp:
                tmp = Path(audit_tmp)
                if source == "Demo package":
                    audit_path = DEMO_ZIP
                    audit_label = DEMO_ZIP.name
                    sig_path = DEMO_SIG
                    pub_path = DEMO_PUB
                elif source == "Trojanized sample archive":
                    audit_path = TROJAN_ZIP
                    audit_label = TROJAN_ZIP.name
                    sig_path = None
                    pub_path = DEMO_PUB
                else:
                    audit_label = uploaded_audit_pkg.name
                    audit_path = tmp / audit_label
                    audit_path.write_bytes(uploaded_audit_pkg.getvalue())
                    sig_path = None
                    pub_path = DEMO_PUB

                if audit_sig is not None:
                    sig_path = tmp / audit_sig.name
                    sig_path.write_bytes(audit_sig.getvalue())
                if audit_pub is not None:
                    pub_path = tmp / audit_pub.name
                    pub_path.write_bytes(audit_pub.getvalue())

                report = inspect_archive(audit_path)
                st.caption(f"Package: `{audit_label}`")
                a1, a2, a3 = st.columns(3)
                a1.metric("Package SHA-256", (report["package_sha256"] or "-")[:12])
                a2.metric("Internal Merkle Root", report["merkle_root"][:12])
                a3.metric("Internal Files", len(report["files"]))

                if report["corrupted"]:
                    st.error("The archive appears corrupted or truncated.")
                if report["alerts"]:
                    st.subheader("Security Alerts")
                    for alert in report["alerts"]:
                        st.warning(alert)
                else:
                    st.success("No supply-chain path or executable alerts detected.")

                st.subheader("Internal File Manifest")
                st.dataframe(pd.DataFrame(report["files"]), hide_index=True)

                if sig_path is not None and pub_path.is_file():
                    verification_result = verify_package(
                        audit_path, sig_path, pub_path, REVOCATION_FILE
                    )
                    _render_result(verification_result)
                else:
                    verification_result = VerificationResult(
                        status="INVALID_SIGNATURE",
                        title="Verification Not Run",
                        details="Signature manifest or public key unavailable.",
                        expected_hash=None,
                        actual_hash=report["package_sha256"],
                        algorithm=None,
                        key_id=None,
                    )
                    st.info("Upload a signature manifest to run cryptographic verification.")

                policy_passed, policy_violations = evaluate_deployment_policy(
                    verification_result,
                    report,
                    min_nist_level=min_nist_level,
                    block_executables=block_executables,
                    block_traversal=block_traversal,
                )
                if policy_passed:
                    st.success("✅ DEPLOYMENT APPROVED")
                else:
                    st.error("⛔ POLICY BLOCKED")
                    for violation in policy_violations:
                        st.write(f"- {violation}")

                audit_status = "DEPLOYMENT_APPROVED" if policy_passed else "POLICY_BLOCKED"
                audit_fingerprint = json.dumps(
                    {
                        "package_sha256": report["package_sha256"],
                        "status": verification_result.status,
                        "algorithm": verification_result.algorithm,
                        "policy_status": audit_status,
                        "violations": policy_violations,
                    },
                    sort_keys=True,
                )
                logged_audits = st.session_state.setdefault("forensic_audit_fingerprints", set())
                if audit_fingerprint not in logged_audits:
                    try:
                        append_log_entry(
                            TRANSPARENCY_LOG,
                            "FORENSIC_AUDIT",
                            audit_label,
                            report["package_sha256"] or "",
                            verification_result.key_id or "",
                            verification_result.algorithm or "",
                            audit_status,
                        )
                        logged_audits.add(audit_fingerprint)
                    except (OSError, ValueError) as exc:
                        st.error(f"Could not append audit event to transparency ledger: {exc}")

                certificate = generate_audit_certificate_html(
                    verification_result, report
                )
                st.download_button(
                    "Download HTML Audit Certificate",
                    data=certificate,
                    file_name=f"{Path(audit_label).name}.audit-certificate.html",
                    mime="text/html",
                    key="download_audit_certificate",
                )

        st.divider()
        st.subheader("File-Level Tamper Pinpointer")
        b_col1, b_col2 = st.columns(2)
        baseline_upload = b_col1.file_uploader(
            "Baseline clean archive",
            type=["zip", "gz", "tar", "tgz"],
            key="baseline_forensics",
        )
        suspect_upload = b_col2.file_uploader(
            "Suspect/tampered archive",
            type=["zip", "gz", "tar", "tgz"],
            key="suspect_forensics",
        )

        if b_col1.button("Simulate Inner-File Tamper"):
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                baseline_path = tmp / "baseline.zip"
                suspect_path = tmp / "suspect.zip"
                baseline_path.write_bytes(DEMO_ZIP.read_bytes())
                with zipfile.ZipFile(baseline_path, "r") as src:
                    with zipfile.ZipFile(suspect_path, "w", compression=zipfile.ZIP_DEFLATED) as dst:
                        modified = False
                        for info in src.infolist():
                            data = src.read(info)
                            if info.filename == "app.py" and not modified:
                                data = b'def main():\n    print("TAMPERED INSIDE ARCHIVE")\n'
                                modified = True
                            dst.writestr(info, data)
                        dst.writestr("injected_backdoor.sh", "echo harmless forensic test\n")
                differences = compare_archives(baseline_path, suspect_path)
                st.dataframe(pd.DataFrame(differences), hide_index=True)

        if baseline_upload is not None and suspect_upload is not None:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                baseline_path = tmp / f"baseline_{Path(baseline_upload.name).name}"
                suspect_path = tmp / f"suspect_{Path(suspect_upload.name).name}"
                baseline_path.write_bytes(baseline_upload.getvalue())
                suspect_path.write_bytes(suspect_upload.getvalue())
                differences = compare_archives(baseline_path, suspect_path)
                if differences:
                    st.dataframe(pd.DataFrame(differences), hide_index=True)
                else:
                    st.success("No internal file differences detected.")

        st.divider()
        st.subheader("Transparency Ledger")
        ledger_valid, ledger_entries, ledger_error = verify_ledger_integrity(TRANSPARENCY_LOG)
        if st.button("Verify Ledger Hash Chain"):
            if ledger_valid:
                st.success(f"Ledger hash chain valid ({ledger_entries} entries).")
            else:
                st.error(f"Ledger hash chain invalid: {ledger_error}")

        if TRANSPARENCY_LOG.is_file():
            try:
                ledger_rows = [
                    json.loads(line)
                    for line in TRANSPARENCY_LOG.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                st.dataframe(pd.DataFrame(ledger_rows), hide_index=True)
            except (OSError, json.JSONDecodeError) as exc:
                st.error(f"Could not display transparency ledger: {exc}")
        else:
            st.info("No forensic audit events have been logged yet.")


if __name__ == "__main__":
    main()
