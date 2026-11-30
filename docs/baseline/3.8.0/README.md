# DVWA baseline — Gaara 3.8.0

Reports produced by the released **3.8.0** code, before the intra-file taint pass was added. They are the "before" side of the comparison in [`docs/taint-analysis.md`](../../taint-analysis.md).

## Target

- **Repository:** `https://github.com/digininja/DVWA`
- **Commit:** `502ac150ce37c20ca6e04cab7c5ca959f315f2d0` (2026-11-17)
- **Local path used:** `/tmp/gaara-baseline/DVWA`
- **Gaara:** 3.8.0, commit `54c73b3`
- **Analysis date:** 2026-11-30T12:00:00Z (fixed `--now` for reproducibility)
- **Host label:** `dvwa-baseline` (`--host`, so no machine name is recorded)

## Reports

| File | Scope | Findings |
|---|---|---|
| `dvwa-upload.md` / `.json` | `vulnerabilities/upload/source/low.php` | 1 high |
| `dvwa-full.md` / `.json` | whole repository (169 PHP files, 2 configuration files) | critical 0 · high 5 · medium 14 · low 0 |

Both files pass `validate_report.py`:

```bash
python3 scripts/validate_report.py \
  docs/baseline/3.8.0/dvwa-upload.json \
  docs/baseline/3.8.0/dvwa-full.json
```

## Commands

```bash
git clone https://github.com/digininja/DVWA.git /tmp/gaara-baseline/DVWA
git -C /tmp/gaara-baseline/DVWA checkout 502ac150ce37c20ca6e04cab7c5ca959f315f2d0

D=/tmp/gaara-baseline/DVWA
python3 scripts/php_audit.py "$D/vulnerabilities/upload/source/low.php" \
  --format json --host dvwa-baseline --now 2026-11-30T12:00:00Z \
  --scan-id gaara-20261130-b001 --output docs/baseline/3.8.0/dvwa-upload.json

python3 scripts/php_audit.py "$D" \
  --format json --host dvwa-baseline --now 2026-11-30T12:00:00Z \
  --scan-id gaara-20261130-b002 --output docs/baseline/3.8.0/dvwa-full.json
```

The Markdown files were produced from the same inputs with `--format md`.

## What this baseline contains, and what it does not

- It contains only output from a public, deliberately vulnerable project. No client data, no real log, no credential.
- The `low` line is not part of the security counts; it is reported separately by the tool.
- It contains **no screenshots**. Captures for a post must be taken from a fresh run of the commands above; a stored image is not evidence that the tool still behaves the way the image shows.
- `docs/baseline/3.8.0` is historical. It is not regenerated when the tool changes, because its purpose is to preserve what 3.8.0 produced.

## Delta after the taint pass

| Run | critical | high | medium | low |
|---|---|---|---|---|
| this baseline | 0 | 5 | 14 | 0 |
| with intra-file taint | 5 | 15 | 14 | 0 |

The 15 added findings are listed with their verdict in `docs/taint-analysis.md`.
