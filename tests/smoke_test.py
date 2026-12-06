#!/usr/bin/env python3
"""End-to-end smoke test that runs without network or a real 1Password account.

It stubs the `op` CLI and the SMTP layer, then checks that backup.py
exports items + documents, builds a tarball, encrypts it (and that the
decrypt command from the email restores it), splits large archives and
composes the notification emails.

Run with:  python3 tests/smoke_test.py
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import types
from email.message import EmailMessage
from pathlib import Path

HERE = Path(__file__).resolve().parent
BACKUP_PY = HERE.parent / "backup.py"

FAKE_OP = """#!/usr/bin/env python3
import json, sys, os

def out(payload):
    sys.stdout.write(json.dumps(payload))
    sys.exit(0)

args = sys.argv[1:]

if args[:2] == ["vault", "list"]:
    out([{"id": "V1", "name": "Personal"}, {"id": "V2", "name": "Work Stuff"}])

if args[:2] == ["item", "list"]:
    vault = args[args.index("--vault") + 1]
    if vault == "V1":
        out([
            {"id": "I1", "category": "LOGIN", "title": "Example login"},
            {"id": "I2", "category": "DOCUMENT", "title": "My document"},
        ])
    out([])

if args[:2] == ["item", "get"]:
    item_id = args[2]
    if item_id == "I1":
        out({"id": "I1", "category": "LOGIN", "title": "Example login",
             "files": [{"id": "F1", "name": "attachment.pdf"}]})
    out({"id": "I2", "category": "DOCUMENT", "title": "My document", "files": []})

if args[:2] == ["document", "get"]:
    path = args[args.index("--out-file") + 1]
    with open(path, "wb") as fh:
        fh.write(b"%PDF-1.4 fake document for " + args[2].encode())
    sys.exit(0)

sys.stderr.write("fake op: unhandled args %r" % (args,))
sys.exit(1)
"""


def load_backup():
    spec = importlib.util.spec_from_file_location("backup", BACKUP_PY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="op-backup-test-"))
    fakebin = tmp / "bin"
    fakebin.mkdir()
    fake = fakebin / "op"
    fake.write_text(FAKE_OP)
    fake.chmod(0o755)
    os.environ["PATH"] = f"{fakebin}{os.pathsep}{os.environ['PATH']}"
    os.environ["BACKUP_PASSPHRASE"] = "smoke-test-passphrase"

    backup = load_backup()

    # --- export ------------------------------------------------------------
    export_dir = tmp / "export"
    export_dir.mkdir()
    summary = backup.export(export_dir)
    assert summary["item_count"] == 2, summary
    assert summary["document_count"] == 2, summary
    assert (export_dir / "vaults" / "Personal-V1" / "items" / "I1.json").is_file()
    docs = list((export_dir / "vaults" / "Personal-V1" / "documents").iterdir())
    assert {"F1-attachment.pdf", "I2-My_document"} <= {p.name for p in docs}, docs
    print("export: OK (%d items, %d docs)" % (summary["item_count"], summary["document_count"]))

    # --- tar + encrypt + decrypt round trip --------------------------------
    import tarfile

    tarball = tmp / "backup.tar.gz"
    with tarfile.open(tarball, "w:gz") as tar:
        tar.add(export_dir, arcname=".")
    encrypted = tmp / "backup.tar.gz.enc"
    backup.encrypt(tarball, encrypted)
    assert encrypted.read_bytes()[:8] == b"Salted__", "openssl salt header missing"

    restored = tmp / "restored.tar.gz"
    subprocess.run(
        ["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-md", "sha256",
         "-iter", str(backup.PBKDF2_ITERATIONS), "-in", str(encrypted),
         "-out", str(restored), "-pass", "pass:smoke-test-passphrase"],
        check=True,
    )
    with tarfile.open(restored) as tar:
        names = tar.getnames()
    assert "./vaults/Personal-V1/items/I1.json" in names, names
    print("encrypt/decrypt: OK (%d files in archive)" % len(names))

    # --- email composition + splitting -------------------------------------
    captured: list[EmailMessage] = []

    class FakeSMTP:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def ehlo(self): pass
        def starttls(self, **k): pass
        def login(self, *a): pass
        def send_message(self, msg): captured.append(msg)

    real = backup.smtplib
    backup.smtplib = types.SimpleNamespace(SMTP_SSL=FakeSMTP, SMTP=FakeSMTP,
                                           SMTPException=real.SMTPException)
    try:
        digest = backup.sha256_of(encrypted)
        total = encrypted.stat().st_size
        parts = backup.split_file(encrypted, -(-total // 3))  # ceil -> exactly 3 parts
        assert len(parts) == 3, len(parts)
        settings = {
            "host": "smtp.example", "port": 587, "user": "u", "password": "p",
            "sender": "u@example.com", "recipients": ["a@example.com", "b@example.com"],
            "subject": "1Password encrypted backup",
        }
        backup.send_emails(settings, backup.ARCHIVE_NAME, digest, total, parts)
    finally:
        backup.smtplib = real

    assert len(captured) == 3, len(captured)
    for i, msg in enumerate(captured, start=1):
        assert msg["Subject"].endswith(f"[{i}/3]"), msg["Subject"]
        body = msg.get_body(preferencelist=("plain",)).get_content()
        assert digest in body
        assert "openssl enc -d -aes-256-cbc -pbkdf2" in body
        attachments = [p.get_filename() for p in msg.iter_attachments()]
        assert len(attachments) == 1 and "part-%02d-of-03" % i in attachments[0], attachments
    print("email: OK (3 parts, instructions + digest present)")

    print("\nALL SMOKE TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
