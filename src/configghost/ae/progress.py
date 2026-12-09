"""Colored per-firmware progress lines for the AE commands."""

from __future__ import annotations

from . import style


class Progress:
    def __init__(self, step: str) -> None:
        self.step = step

    def update(
        self,
        *,
        completed: int,
        total: int,
        label: str,
        detail: str = "",
        status: str = "running",
    ) -> None:
        total = max(int(total or 0), 1)
        if status == "running":
            index = min(int(completed) + 1, total)
        else:
            index = min(max(int(completed), 0), total)
        width = 24
        filled = int(width * index / total)
        low = (status or "").strip().lower()
        if low in {"done", "ok"}:
            tag = style.tag_ok()
        elif low in {"warn", "skip", "skipped"}:
            tag = style.tag_warn()
        elif low in {"error", "fail", "failed"}:
            tag = style.tag_err()
        else:
            tag = style.tag_info()

        digits = len(str(total))
        counter = f"{index:>{digits}}/{total}"
        bar = style.format_bar(filled, width, status=status)
        status_text = style.format_status(status, width=7)
        step_text = style.bold(self.step)
        suffix = f"  {style.dim(detail)}" if detail else ""
        print(
            f"{tag} {step_text}  {bar} {counter}  {status_text}  {label}{suffix}",
            flush=True,
        )
