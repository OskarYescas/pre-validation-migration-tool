"""Incremental JSONL checkpointing and resume for large validation runs."""

from __future__ import annotations

import hashlib
import json
import os
from contextlib import suppress
from pathlib import Path
from typing import IO, Any

from validator.core.models import Finding, IssueCode, RowResult, Severity, Side


def compute_file_sha256(path: str | Path) -> str:
    """Computes a streaming SHA-256 hex digest for a CSV file."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _finding_from_dict(item: dict[str, Any]) -> Finding:
    return Finding(
        code=IssueCode(str(item["code"])),
        severity=Severity(str(item["severity"])),
        side=Side(str(item["side"])),
        message=str(item.get("message", "")),
        remediation=str(item.get("remediation", "")),
        row_number=item.get("row_number"),
        source=str(item.get("source", "")),
        target=str(item.get("target", "")),
        service=str(item.get("service", "")),
        details=dict(item.get("details") or {}),
    )


def load_checkpoint(
    path: str | Path,
    *,
    expected_workload: str,
    expected_csv_sha256: str = "",
) -> dict[int, RowResult]:
    """Loads previously completed rows from a JSONL checkpoint file.

    Gracefully tolerates a missing file or a truncated trailing line from an abrupt crash.
    Raises ValueError if the checkpoint header belongs to a different workload or CSV file.
    """
    ckpt_path = Path(path)
    if not ckpt_path.exists():
        return {}

    completed: dict[int, RowResult] = {}
    with ckpt_path.open("r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                # Tolerate partial trailing line if the previous process terminated mid-write.
                continue
            if not isinstance(record, dict):
                continue

            kind = record.get("type")
            if kind == "meta":
                wk = str(record.get("workload", ""))
                if wk and wk != expected_workload:
                    raise ValueError(
                        f"Checkpoint '{ckpt_path}' is for workload '{wk}', "
                        f"cannot resume into '{expected_workload}'."
                    )
                saved_hash = str(record.get("csv_sha256", ""))
                if expected_csv_sha256 and saved_hash and saved_hash != expected_csv_sha256:
                    raise ValueError(
                        f"Checkpoint '{ckpt_path}' belongs to a different or modified CSV file. "
                        "Use a fresh --checkpoint filename for a new CSV."
                    )
                continue

            if kind != "row":
                continue
            try:
                row_num = int(record["row_number"])
                findings = [
                    _finding_from_dict(f)
                    for f in (record.get("findings") or [])
                    if isinstance(f, dict)
                ]
            except (KeyError, ValueError, TypeError):
                continue

            completed[row_num] = RowResult(
                row_number=row_num,
                source=str(record.get("source", "")),
                target=str(record.get("target", "")),
                raw_row=dict(record.get("raw_row") or {}),
                findings=findings,
            )
    return completed


CHECKPOINT_FLUSH_INTERVAL = 50


class CheckpointWriter:
    """Append-only JSONL checkpoint writer flushed every 50 rows and on exit."""

    def __init__(
        self,
        path: str | Path,
        *,
        workload: str,
        csv_path: str,
        csv_sha256: str = "",
        flush_every: int = CHECKPOINT_FLUSH_INTERVAL,
    ) -> None:
        self._path = Path(path)
        self._workload = workload
        self._csv_path = csv_path
        self._csv_sha256 = csv_sha256
        self._flush_every = max(1, int(flush_every))
        self._unflushed = 0
        self._fh: IO[str] | None = None

    def __enter__(self) -> CheckpointWriter:  # noqa: PYI034
        self._path.parent.mkdir(parents=True, exist_ok=True)
        is_new = not self._path.exists() or self._path.stat().st_size == 0
        self._fh = self._path.open("a", encoding="utf-8")
        self._unflushed = 0
        if os.name == "posix":
            with suppress(OSError):
                os.chmod(self._path, 0o600)
        if is_new:
            meta = {
                "type": "meta",
                "version": 1,
                "workload": self._workload,
                "csv_path": self._csv_path,
                "csv_sha256": self._csv_sha256,
            }
            self._fh.write(json.dumps(meta, separators=(",", ":")) + "\n")
            self._fh.flush()
        return self

    def record_row(self, rr: RowResult) -> None:
        if self._fh is None:
            return
        record = {
            "type": "row",
            "row_number": rr.row_number,
            "source": rr.source,
            "target": rr.target,
            "findings": [f.to_dict() for f in rr.findings],
        }
        self._fh.write(json.dumps(record, separators=(",", ":")) + "\n")
        self._unflushed += 1
        if self._unflushed >= self._flush_every:
            self._fh.flush()
            self._unflushed = 0

    def __exit__(self, *_: object) -> None:
        if self._fh is not None:
            if self._unflushed > 0:
                self._fh.flush()
                self._unflushed = 0
            self._fh.close()
            self._fh = None
