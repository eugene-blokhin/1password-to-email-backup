#!/usr/bin/env python3
"""1Password -> encrypted email backup.

Exports every item (and attached file / document) from every vault a 1Password
service account can read, packs it into a tar.gz, encrypts it with AES-256-CBC
(PBKDF2-HMAC-SHA256) and emails the encrypted archive through an SMTP server,
together with instructions on how to decrypt it.

Uses the official 1Password Python SDK (in-process, batched) instead of shelling
out to the `op` CLI. Everything is configured through environment variables.
See README.md.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import os
import re
import smtplib
import ssl
import subprocess
import sys
import tarfile
import tempfile
from email.message import EmailMessage
from pathlib import Path

from onepassword import Client

# ------------------------------------------------------------------ config --

PBKDF2_ITERATIONS = int(os.environ.get("PBKDF2_ITERATIONS", "600000"))
MAX_ATTACHMENT_BYTES = int(os.environ.get("MAX_ATTACHMENT_BYTES", str(15 * 1024 * 1024)))
EXPORT_CONCURRENCY = int(os.environ.get("EXPORT_CONCURRENCY", "8"))
GET_ALL_CHUNK = int(os.environ.get("GET_ALL_CHUNK", "50"))

RUN_STAMP = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
ARCHIVE_NAME = f"1password-backup-{RUN_STAMP}.tar.gz.enc"
SOURCE = "1password-backup-job"
INTEGRATION_VERSION = "v1.0.0"


# ----------------------------------------------------------------- helpers --

def log(message: str) -> None:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"[{stamp}] {message}", file=sys.stderr, flush=True)


def die(message: str, code: int = 1) -> None:
    log(f"ERROR: {message}")
    sys.exit(code)


def require(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        die(f"missing required environment variable: {name}")
    return value


def safe_name(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value)).strip("._")
    return (cleaned or "unnamed")[:120]


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def to_jsonable(model) -> dict:
    return model.model_dump(by_alias=True, mode="json")


# ----------------------------------------------------- 1Password exporting --

async def _get_items(client: Client, vault_id: str, item_ids: list[str]) -> list:
    """Fetch full items in batches, falling back to individual gets on failure."""
    items: list = []
    for start in range(0, len(item_ids), GET_ALL_CHUNK):
        chunk = item_ids[start:start + GET_ALL_CHUNK]
        try:
            response = await client.items.get_all(vault_id, chunk)
        except Exception as exc:  # noqa: BLE001
            log(f"WARN: batch fetch failed ({exc}); retrying one by one")
            for item_id in chunk:
                try:
                    items.append(await client.items.get(vault_id, item_id))
                except Exception as inner:  # noqa: BLE001
                    log(f"WARN: could not fetch item {item_id}: {inner}")
            continue
        for result in response.individual_responses:
            if result.content is not None:
                items.append(result.content)
            else:
                log(f"WARN: item fetch returned an error: {result.error}")
    return items


async def _dump_item(client, semaphore, items_dir, docs_dir, item) -> int:
    (items_dir / f"{item.id}.json").write_text(
        json.dumps(to_jsonable(item), indent=2) + "\n"
    )

    handles = []
    if getattr(item, "document", None) is not None:
        handles.append(item.document)
    for file_field in getattr(item, "files", []) or []:
        handles.append(file_field.attributes)

    saved = 0
    for attr in handles:
        target = docs_dir / f"{attr.id}-{safe_name(attr.name)}"
        async with semaphore:
            try:
                content = await client.items.files.read(item.vault_id, item.id, attr)
                target.write_bytes(content)
                saved += 1
            except Exception as exc:  # noqa: BLE001
                log(f"WARN: could not read file '{attr.name}' on item {item.id}: {exc}")
                target.unlink(missing_ok=True)
    return saved


async def export(client: Client, op_root: Path) -> dict:
    vaults = await client.vaults.list()
    summary: dict = {"vaults": [], "item_count": 0, "document_count": 0}
    semaphore = asyncio.Semaphore(EXPORT_CONCURRENCY)

    for vault in vaults:
        vault_dir = op_root / "vaults" / f"{safe_name(vault.title)}-{vault.id}"
        items_dir = vault_dir / "items"
        docs_dir = vault_dir / "documents"
        items_dir.mkdir(parents=True, exist_ok=True)
        docs_dir.mkdir(parents=True, exist_ok=True)

        overviews = await client.items.list(vault.id)
        (vault_dir / "items.json").write_text(
            json.dumps([to_jsonable(o) for o in overviews], indent=2) + "\n"
        )
        log(f"vault '{vault.title}': {len(overviews)} item(s)")

        items = await _get_items(client, vault.id, [o.id for o in overviews])
        saved = await asyncio.gather(
            *(_dump_item(client, semaphore, items_dir, docs_dir, item) for item in items)
        )

        summary["item_count"] += len(items)
        summary["document_count"] += sum(saved)
        summary["vaults"].append(
            {"id": vault.id, "title": vault.title, "items": len(overviews)}
        )

    return summary


# ------------------------------------------------------------------ crypto --

def encrypt(source: Path, target: Path) -> None:
    # Passphrase is read from the BACKUP_PASSPHRASE environment variable so it
    # never shows up in the process arguments.
    proc = subprocess.run(
        [
            "openssl", "enc", "-aes-256-cbc", "-salt",
            "-pbkdf2", "-md", "sha256", "-iter", str(PBKDF2_ITERATIONS),
            "-in", str(source), "-out", str(target),
            "-pass", "env:BACKUP_PASSPHRASE",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        die(f"encryption failed: {proc.stderr.strip()}")


# ------------------------------------------------------------------- email --

def decrypt_instructions(iterations: int, filename: str) -> str:
    return f"""How to decrypt this 1Password backup
====================================

The attached file is a complete 1Password export, packed as a tar.gz archive and
encrypted with AES-256-CBC (PBKDF2-HMAC-SHA256, {iterations} iterations).

The passphrase is *not* included in this email on purpose - ask the person who
sent it, or look it up in your shared password manager.

1) (Only if this backup arrived as several parts) Save every part into one
   folder and join them back into a single file:

       cat {filename}.part-* > {filename}

2) Decrypt. OpenSSL is preinstalled on macOS and on most Linux systems, so no
   extra software is needed:

       openssl enc -d -aes-256-cbc -pbkdf2 -md sha256 -iter {iterations} \\
           -in {filename} -out backup.tar.gz

   You will be prompted for the passphrase. To supply it inline instead:

       openssl enc -d -aes-256-cbc -pbkdf2 -md sha256 -iter {iterations} \\
           -pass pass:'YOUR-PASSPHRASE' -in {filename} -out backup.tar.gz

3) Unpack the archive:

       tar -xzf backup.tar.gz

   The archive contains, per vault:

       vaults/<vault>/items.json         list of items in the vault
       vaults/<vault>/items/<id>.json    full JSON of every item
       vaults/<vault>/documents/<id>...  documents and attached files
       manifest.json                     what was exported and when
       HOW-TO-DECRYPT.txt                this text

   Read any field with a text editor or `jq`, e.g.:

       jq '.fields[] | select(.id=="password")' vaults/*/items/*.json
"""


def email_body(filename: str, digest: str, total_bytes: int, part_count: int) -> str:
    parts_note = ""
    if part_count > 1:
        parts_note = (
            f"This backup exceeded the email size limit and was split into "
            f"{part_count} parts. Save all parts into one folder and join them "
            f"before decrypting (see step 1 below).\n\n"
        )
    return f"""Your encrypted 1Password backup is attached.

Archive:    {filename}
Size:       {total_bytes / 1024 / 1024:.2f} MiB
Parts:      {part_count}
SHA-256:    {digest}

{parts_note}{decrypt_instructions(PBKDF2_ITERATIONS, filename)}
"""


def split_file(path: Path, chunk_size: int) -> list[bytes]:
    parts: list[bytes] = []
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            parts.append(chunk)
    return parts or [b""]


def deliver(host: str, port: int, user: str, password: str, message: EmailMessage) -> None:
    context = ssl.create_default_context()
    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, context=context, timeout=120) as server:
                server.login(user, password)
                server.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=120) as server:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()
                server.login(user, password)
                server.send_message(message)
    except Exception as exc:  # noqa: BLE001
        die(f"failed to send email via {host}:{port}: {exc}")


def send_emails(settings: dict, filename: str, digest: str, total: int, parts: list[bytes]) -> None:
    part_count = len(parts)
    for index, part in enumerate(parts):
        if part_count > 1:
            attachment = f"{filename}.part-{index + 1:02d}-of-{part_count:02d}"
            subject = f"{settings['subject']} [{index + 1}/{part_count}]"
        else:
            attachment = filename
            subject = settings["subject"]

        message = EmailMessage()
        message["From"] = settings["sender"]
        message["To"] = ", ".join(settings["recipients"])
        message["Subject"] = subject
        message.set_content(email_body(filename, digest, total, part_count))
        message.add_attachment(
            part, maintype="application", subtype="octet-stream", filename=attachment
        )

        log(f"sending part {index + 1}/{part_count} to {len(settings['recipients'])} recipient(s) ...")
        deliver(
            settings["host"], settings["port"],
            settings["user"], settings["password"], message,
        )


# -------------------------------------------------------------------- main --

def load_settings() -> dict:
    require("OP_SERVICE_ACCOUNT_TOKEN")
    require("BACKUP_PASSPHRASE")
    gmail_user = require("GMAIL_USER")
    gmail_password = require("GMAIL_APP_PASSWORD")

    recipients = [addr.strip() for addr in require("MAIL_TO").split(",") if addr.strip()]
    if not recipients:
        die("MAIL_TO did not contain any addresses")

    return {
        "host": os.environ.get("SMTP_HOST", "smtp.gmail.com").strip(),
        "port": int(os.environ.get("SMTP_PORT", "587")),
        "user": gmail_user,
        "password": gmail_password,
        "sender": (os.environ.get("MAIL_FROM") or gmail_user).strip(),
        "recipients": recipients,
        "subject": os.environ.get("MAIL_SUBJECT", "1Password encrypted backup").strip(),
    }


async def run() -> None:
    settings = load_settings()

    log("connecting to 1Password ...")
    try:
        client = await Client.authenticate(
            auth=os.environ["OP_SERVICE_ACCOUNT_TOKEN"],
            integration_name=SOURCE,
            integration_version=INTEGRATION_VERSION,
        )
    except Exception as exc:  # noqa: BLE001
        die(f"could not authenticate with 1Password: {exc}")

    with tempfile.TemporaryDirectory(prefix="op-backup-") as tmp:
        tmp_path = Path(tmp)
        export_dir = tmp_path / "export"
        export_dir.mkdir()

        log("exporting 1Password data ...")
        summary = await export(client, export_dir)

        manifest = {
            "source": SOURCE,
            "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "vaults": summary["vaults"],
            "item_count": summary["item_count"],
            "document_count": summary["document_count"],
            "encryption": {
                "cipher": "AES-256-CBC",
                "kdf": "PBKDF2-HMAC-SHA256",
                "iterations": PBKDF2_ITERATIONS,
            },
        }
        (export_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        (export_dir / "HOW-TO-DECRYPT.txt").write_text(
            decrypt_instructions(PBKDF2_ITERATIONS, ARCHIVE_NAME)
        )

        tarball = tmp_path / "backup.tar.gz"
        log("creating archive ...")
        with tarfile.open(tarball, "w:gz") as tar:
            tar.add(export_dir, arcname=".")

        encrypted = tmp_path / ARCHIVE_NAME
        log(f"encrypting with AES-256-CBC (PBKDF2, {PBKDF2_ITERATIONS} iterations) ...")
        encrypt(tarball, encrypted)
        tarball.unlink()

        digest = sha256_of(encrypted)
        total = encrypted.stat().st_size
        parts = split_file(encrypted, MAX_ATTACHMENT_BYTES)
        log(f"encrypted archive: {total} bytes in {len(parts)} part(s), sha256={digest}")

        send_emails(settings, ARCHIVE_NAME, digest, total, parts)

    log(f"done: exported {summary['item_count']} item(s) from "
        f"{len(summary['vaults'])} vault(s) to {', '.join(settings['recipients'])}")


def main() -> None:
    asyncio.run(run())


if __name__ == "__main__":
    main()
