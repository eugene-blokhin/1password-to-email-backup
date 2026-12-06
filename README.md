# 1password-backup-job

A small container that:

1. exports every item (and attached file/document) from all 1Password vaults a
   service account can read,
2. packs them into a `tar.gz`, encrypts it with **AES-256-CBC (PBKDF2-HMAC-SHA256)**,
3. emails the encrypted archive over **Gmail SMTP**, together with decryption
   instructions.

It is meant to be run on a schedule (cron, Kubernetes `CronJob`, …). It performs
one run and exits.

It uses the [official 1Password **Python SDK**](https://www.1password.dev/sdks/languages/python.md)
in-process (batched `items.get_all` + concurrent calls) rather than spawning the
`op` CLI once per item, so it scales to large vaults. The SDK needs glibc, so the
image is based on `python:3.12-slim` (~200 MB) instead of Alpine.

## How it works

```
1Password Python SDK (service account)  ->  export/*.json + documents  ->  backup.tar.gz
   ->  openssl enc -aes-256-cbc -pbkdf2  ->  1password-backup-<ts>.tar.gz.enc
   ->  Gmail SMTP (one email per part)
```

The archive is split into several emails automatically if it exceeds the
attachment size limit (default 15 MiB per part), so large vaults still work.

## Limitations

- **Service accounts can't read the built-in Personal / Private / Employee or
  default Shared vault** — that is a 1Password restriction, not a bug. Move the
  items you care about into a regular (user-created) vault the service account
  can read.
- The SDK can't read a single file larger than **50 MB**; such files are skipped
  with a warning (the item metadata is still captured).
- The export is 1Password's own item JSON. It is not a `.1pux` file — the CLI
  and SDK cannot produce `.1pux` (only the desktop app can).

## Configuration

All configuration is via environment variables.

| Variable                  | Required | Default                    | Description                                                       |
| ------------------------- | :------: | -------------------------- | ----------------------------------------------------------------- |
| `OP_SERVICE_ACCOUNT_TOKEN`|    yes   | –                          | 1Password service account token (read access to the vaults).      |
| `BACKUP_PASSPHRASE`       |    yes   | –                          | Passphrase for the symmetric encryption. Never emailed.           |
| `GMAIL_USER`              |    yes   | –                          | Gmail address used to authenticate and send.                      |
| `GMAIL_APP_PASSWORD`      |    yes   | –                          | Google **app password** (not your normal password).               |
| `MAIL_TO`                 |    yes   | –                          | Comma-separated recipient list.                                   |
| `MAIL_FROM`               |    no    | `GMAIL_USER`               | `From:` address.                                                  |
| `MAIL_SUBJECT`            |    no    | `1Password encrypted backup` | Subject prefix.                                                 |
| `SMTP_HOST`               |    no    | `smtp.gmail.com`           | SMTP server.                                                      |
| `SMTP_PORT`               |    no    | `587`                      | `587` = STARTTLS, `465` = implicit TLS.                           |
| `PBKDF2_ITERATIONS`       |    no    | `600000`                   | PBKDF2 iteration count.                                           |
| `MAX_ATTACHMENT_BYTES`    |    no    | `15728640`                 | Max size of each email attachment before splitting.               |
| `EXPORT_CONCURRENCY`      |    no    | `8`                        | Parallel item/file fetches from 1Password.                        |
| `GET_ALL_CHUNK`           |    no    | `50`                       | How many item IDs to fetch per batched call.                      |

## Setup

### 1. 1Password service account

Create a **service account** at
<https://my.1password.com> → *Developer* → *Service Accounts* and grant it read
access to every vault you want to include. Copy the token into
`OP_SERVICE_ACCOUNT_TOKEN`.

> The token is scoped to specific vaults — the backup can only contain what the
> service account can read.

### 2. Gmail app password

Google requires an **app password** for SMTP logins:

1. Turn on 2-Step Verification for the account.
2. Create an app password at <https://myaccount.google.com/apppasswords>.
3. Put it in `GMAIL_APP_PASSWORD` (spaces are fine).

### 3. Encryption passphrase

Pick a long, random passphrase for `BACKUP_PASSPHRASE` and store it somewhere
you will still have it after losing 1Password (a printed copy, another password
manager, etc.). **Without it the backup is unrecoverable** — it is deliberately
not included in the emails.

## Run it

```sh
cp .env.example .env      # then edit .env
docker compose run --rm backup
```

or without Compose:

```sh
docker build -t 1password-backup-job .
docker run --rm --env-file .env 1password-backup-job
```

To pin the 1Password SDK version at build time:

```sh
docker build --build-arg ONEPASSWORD_SDK_VERSION=0.4.0 -t 1password-backup-job .
```

## Schedule it

**cron** (daily at 03:00):

```cron
0 3 * * * cd /opt/1password-backup-job && /usr/bin/docker compose run --rm backup >>/var/log/1password-backup.log 2>&1
```

**Kubernetes CronJob**:

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: 1password-backup
spec:
  schedule: "0 3 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: Never
          containers:
            - name: backup
              image: ghcr.io/your-org/1password-backup-job:latest
              envFrom:
                - secretRef:
                    name: 1password-backup
```

## Restoring

Decryption instructions are included in every email and inside the archive. In
short (OpenSSL ships with macOS and most Linux systems):

```sh
# if the backup arrived in several parts, join them first:
cat 1password-backup-*.tar.gz.enc.part-* > backup.tar.gz.enc

openssl enc -d -aes-256-cbc -pbkdf2 -md sha256 -iter 600000 \
    -in backup.tar.gz.enc -out backup.tar.gz

tar -xzf backup.tar.gz
```

## Security notes

- Use a **secret manager** for `.env` where possible; the file holds the
  service account token, the app password and the encryption passphrase.
- The encryption passphrase and the service account token are never placed on
  the command line, so they do not leak into process listings.
- The passphrase is intentionally **not** emailed. Distribution is your
  responsibility — otherwise the emails themselves become the single point of
  failure.
- Run as a non-root user inside the container (it does).
