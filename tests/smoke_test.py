#!/usr/bin/env python3
"""End-to-end smoke test that runs without network, a 1Password account, or the
real SDK installed.

It stubs the 1Password SDK and the SMTP layer, then checks that backup.py
exports items + documents, builds a tarball, encrypts it (and that the decrypt
command from the email restores it), splits large archives and composes the
notification emails.

Run with:  python3 tests/smoke_test.py
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import types
from email.message import EmailMessage
from pathlib import Path

HERE = Path(__file__).resolve().parent
BACKUP_PY = HERE.parent / "backup.py"


# --------------------------------------------------------------- fake SDK ----

class FakeOverview:
    def __init__(self, item_id: str, title: str):
        self.id = item_id
        self._data = {"id": item_id, "title": title, "category": "Login"}

    def model_dump(self, by_alias=True, mode="json"):
        return self._data


class FakeFileAttr:
    def __init__(self, file_id: str, name: str, size: int):
        self.id = file_id
        self.name = name
        self.size = size


class FakeItemFile:
    def __init__(self, attr: FakeFileAttr):
        self.attributes = attr


class FakeItem:
    def __init__(self, data, vault_id, document=None, files=None):
        self._data = data
        self.id = data["id"]
        self.title = data["title"]
        self.vault_id = vault_id
        self.document = document
        self.files = files or []

    def model_dump(self, by_alias=True, mode="json"):
        return self._data


class FakeVault:
    def __init__(self, vault_id: str, title: str):
        self.id = vault_id
        self.title = title


class FakeResponse:
    def __init__(self, content=None, error=None):
        self.content = content
        self.error = error


class FakeFiles:
    async def read(self, vault_id, item_id, attr):
        return b"%PDF-1.4 fake document for " + attr.id.encode()


class FakeItems:
    def __init__(self, vaults):
        self._vaults = vaults
        self.files = FakeFiles()

    async def list(self, vault_id):
        return [FakeOverview(i["id"], i["title"])
                for i in self._vaults.get(vault_id, {}).get("overviews", [])]

    async def get_all(self, vault_id, item_ids):
        by_id = self._vaults.get(vault_id, {}).get("items", {})
        return types.SimpleNamespace(
            individual_responses=[FakeResponse(content=by_id[i]) for i in item_ids if i in by_id]
        )

    async def get(self, vault_id, item_id):
        return self._vaults[vault_id]["items"][item_id]


class FakeVaults:
    def __init__(self, vaults):
        self._vaults = vaults

    async def list(self):
        return self._vaults


def build_fake_sdk():
    vault1, vault2 = "V1", "V2"
    item1 = FakeItem(
        {"id": "I1", "title": "Example login", "vaultId": vault1,
         "category": "Login", "fields": [], "sections": []},
        vault1,
        files=[FakeItemFile(FakeFileAttr("F1", "attachment.pdf", 10))],
    )
    item2 = FakeItem(
        {"id": "I2", "title": "My document", "vaultId": vault1,
         "category": "Document", "fields": [], "sections": []},
        vault1,
        document=FakeFileAttr("D1", "My document", 20),
    )

    class FakeClient:
        def __init__(self):
            self.vaults = FakeVaults([FakeVault(vault1, "Personal"), FakeVault(vault2, "Work Stuff")])
            self.items = FakeItems({
                vault1: {"overviews": [
                    {"id": "I1", "title": "Example login"},
                    {"id": "I2", "title": "My document"},
                ], "items": {"I1": item1, "I2": item2}},
                vault2: {"overviews": [], "items": {}},
            })

        @staticmethod
        async def authenticate(auth, integration_name, integration_version):
            return FakeClient()

    module = types.ModuleType("onepassword")
    module.Client = FakeClient
    return module


def load_backup():
    sys.modules["onepassword"] = build_fake_sdk()
    spec = importlib.util.spec_from_file_location("backup", BACKUP_PY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="op-backup-test-"))
    os.environ["BACKUP_PASSPHRASE"] = "smoke-test-passphrase"

    backup = load_backup()

    # --- export ------------------------------------------------------------
    export_dir = tmp / "export"
    export_dir.mkdir()
    import onepassword
    client = asyncio.run(
        onepassword.Client.authenticate(auth="x", integration_name="t", integration_version="v")
    )
    summary = asyncio.run(backup.export(client, export_dir))

    assert summary["item_count"] == 2, summary
    assert summary["document_count"] == 2, summary
    assert (export_dir / "vaults" / "Personal-V1" / "items" / "I1.json").is_file()
    docs = {p.name for p in (export_dir / "vaults" / "Personal-V1" / "documents").iterdir()}
    assert {"F1-attachment.pdf", "D1-My_document"} <= docs, docs
    assert json.loads((export_dir / "vaults" / "Personal-V1" / "items" / "I1.json").read_text())["id"] == "I1"
    print("export: OK (%d items, %d docs)" % (summary["item_count"], summary["document_count"]))

    # --- tar + encrypt + decrypt round trip --------------------------------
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
