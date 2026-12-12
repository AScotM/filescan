# filescan 2.0

Read-only Linux file structure and integrity analysis. Python 3.10+; standard library only. GPL-3.0-only.

```bash
python3 main.py /usr/bin/bash
python3 main.py scan /usr/bin/bash --show-chunks
python3 main.py audit /usr/bin/bash
python3 main.py compare file1 file2
python3 main.py inventory /etc --max-files 1000
python3 main.py --self-test
```

All primary content analysis uses bounded streaming. Audit, compare and inventory produce JSON. Scan supports `--json`. The legacy `--stream-threshold` option is accepted but no longer changes scanning behavior. UTF-8 text metrics count LF/CRLF lines. Entropy is not evidence of encryption or malware. MD5 and CRC32 are legacy fingerprints, not security guarantees. Extended attribute values are hashed rather than displayed. Audit uses Linux procfs descriptor paths for format and sparse inspection. ZIP inspection reads central-directory metadata and may require additional memory. Reading may change access timestamps. Metadata checks detect ordinary concurrent changes, not all adversarial modifications; use a read-only snapshot for evidentiary work. MIME detection is not included in this release.
