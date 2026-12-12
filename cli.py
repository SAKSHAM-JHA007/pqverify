"""Typer CLI for PQVerify — Post-Quantum Software Package Verification."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from core.crypto_engine import ALGORITHMS, DEFAULT_ALGORITHM, generate_keypair
from core.package_signer import sign_package, verify_package
from core.revocation import DEFAULT_REVOCATION_PATH, restore_key, revoke_key

app = typer.Typer(
    name="pqverify",
    help="PQVerify — NIST ML-DSA (FIPS 204) Post-Quantum Software Package Signing & Verification.",
    no_args_is_help=True,
)
console = Console()

STATUS_COLORS = {
    "AUTHENTIC": "green",
    "TAMPERED": "red",
    "REVOKED_KEY": "yellow",
    "INVALID_SIGNATURE": "red",
}


@app.command()
def keygen(
    algo: str = typer.Option(DEFAULT_ALGORITHM, "--algo", help="ML-DSA-44, ML-DSA-65, or ML-DSA-87"),
    out_dir: Path = typer.Option(Path("./workspace"), "--out-dir", help="Output directory for key JSON files"),
) -> None:
    """Generate a post-quantum ML-DSA keypair."""
    if algo not in ALGORITHMS:
        console.print(f"[red]Unsupported algorithm:[/red] {algo}. Choose from {', '.join(ALGORITHMS)}.")
        raise typer.Exit(code=1)

    _, pub, priv_path, pub_path = generate_keypair(algorithm=algo, out_dir=out_dir)
    console.print(
        Panel.fit(
            f"[bold green]Generated {algo} Keypair[/bold green]\n"
            f"Key ID:      [cyan]{pub['key_id']}[/cyan]\n"
            f"Private Key: {priv_path}\n"
            f"Public Key:  {pub_path}",
            title="PQVerify KeyGen",
        )
    )


@app.command()
def sign(
    file: Path = typer.Option(..., "--file", exists=True, file_okay=True, dir_okay=False, help="Package file to sign"),
    key: Path = typer.Option(..., "--key", exists=True, file_okay=True, dir_okay=False, help="Publisher private key JSON"),
    out: Optional[Path] = typer.Option(None, "--out", help="Output signature manifest path"),
) -> None:
    """Sign a software package and produce a detached .pqsig.json manifest."""
    try:
        manifest, sig_path = sign_package(file, key, out)
    except Exception as exc:
        console.print(f"[red]Signing failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    meta = manifest["signed_metadata"]
    console.print(
        Panel.fit(
            f"[bold green]Package Signed[/bold green]\n"
            f"Package:   {meta['package_name']} ({meta['file_size_bytes']} bytes)\n"
            f"Algorithm: {meta['algorithm']}\n"
            f"Key ID:    [cyan]{meta['key_id']}[/cyan]\n"
            f"SHA-256:   {meta['sha256_digest']}\n"
            f"Manifest:  {sig_path}",
            title="PQVerify Sign",
        )
    )


@app.command()
def verify(
    file: Path = typer.Option(..., "--file", help="Package file to verify"),
    sig: Path = typer.Option(..., "--sig", help="Detached .pqsig.json manifest"),
    pub: Path = typer.Option(..., "--pub", help="Publisher public key JSON"),
    revocation_file: Path = typer.Option(
        DEFAULT_REVOCATION_PATH, "--revocation-file", help="Revoked keys registry JSON"
    ),
) -> None:
    """Verify a software package against its .pqsig.json manifest and public key."""
    res = verify_package(file, sig, pub, revocation_path=revocation_file)
    color = STATUS_COLORS.get(res.status, "red")
    console.print(
        Panel.fit(
            f"[bold {color}]{res.status} — {res.title}[/bold {color}]\n"
            f"Details:       {res.details}\n"
            f"Algorithm:     {res.algorithm or '-'}\n"
            f"Key ID:        {res.key_id or '-'}\n"
            f"Expected Hash: {res.expected_hash or '-'}\n"
            f"Actual Hash:   {res.actual_hash or '-'}",
            title="PQVerify Verification Result",
        )
    )
    if res.status != "AUTHENTIC":
        raise typer.Exit(code=1)


@app.command("batch-verify")
def batch_verify(
    directory: Path = typer.Option(..., "--dir", exists=True, file_okay=False, dir_okay=True, help="Directory with packages and .pqsig.json files"),
    pub: Path = typer.Option(..., "--pub", exists=True, file_okay=True, dir_okay=False, help="Publisher public key JSON"),
    revocation_file: Path = typer.Option(
        DEFAULT_REVOCATION_PATH, "--revocation-file", help="Revoked keys registry JSON"
    ),
) -> None:
    """Verify all *.pqsig.json manifests in a directory."""
    sig_files = sorted(directory.glob("*.pqsig.json"))
    if not sig_files:
        console.print(f"[yellow]No .pqsig.json manifests found in {directory}[/yellow]")
        raise typer.Exit(code=1)

    table = Table(title=f"Batch Verification ({directory})")
    table.add_column("Package", style="bold")
    table.add_column("Status")
    table.add_column("Algorithm")
    table.add_column("Key ID")
    table.add_column("Details")

    all_ok = True
    for sig_path in sig_files:
        pkg_name = sig_path.name[: -len(".pqsig.json")]
        pkg_path = directory / pkg_name
        res = verify_package(pkg_path, sig_path, pub, revocation_path=revocation_file)
        color = STATUS_COLORS.get(res.status, "red")
        table.add_row(
            pkg_name,
            f"[{color}]{res.status}[/{color}]",
            res.algorithm or "-",
            res.key_id or "-",
            res.details,
        )
        if res.status != "AUTHENTIC":
            all_ok = False

    console.print(table)
    if not all_ok:
        raise typer.Exit(code=1)


@app.command("revoke-key")
def revoke_key_cmd(
    key_id: str = typer.Option(..., "--key-id", help="16-char hex key_id to revoke"),
    reason: str = typer.Option("Compromised key", "--reason", help="Reason for revocation"),
    revocation_file: Path = typer.Option(
        DEFAULT_REVOCATION_PATH, "--revocation-file", help="Revoked keys registry JSON"
    ),
) -> None:
    """Add a key_id to the revocation registry."""
    entry = revoke_key(key_id=key_id, reason=reason, registry_path=revocation_file)
    console.print(
        f"[yellow]Revoked key[/yellow] [cyan]{entry['key_id']}[/cyan] "
        f"({entry['reason']}) in {revocation_file}"
    )


@app.command("restore-key")
def restore_key_cmd(
    key_id: str = typer.Option(..., "--key-id", help="16-char hex key_id to restore"),
    revocation_file: Path = typer.Option(
        DEFAULT_REVOCATION_PATH, "--revocation-file", help="Revoked keys registry JSON"
    ),
) -> None:
    """Remove a key_id from the revocation registry."""
    removed = restore_key(key_id=key_id, registry_path=revocation_file)
    if removed:
        console.print(f"[green]Restored key[/green] [cyan]{key_id}[/cyan] in {revocation_file}")
    else:
        console.print(f"[yellow]Key {key_id} was not in {revocation_file}[/yellow]")


if __name__ == "__main__":
    app()
