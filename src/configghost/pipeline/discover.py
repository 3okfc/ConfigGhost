"""Discovers firmware images, unpacked filesystems, and dataset layouts."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import List

from ..firmware.unpack import _rootfs_score

FIRMWARE_SUFFIXES = {
    ".bin",
    ".img",
    ".chk",
    ".trx",
    ".ubi",
    ".fw",
    ".web",
    ".pkg",
    ".flash",
    ".rom",
    ".dlf",
    ".seama",
    ".tar",
    ".gz",
    ".zip",
    ".rar",
    ".lzma",
    ".squashfs",
}

SKIP_NAMES = {
    "extracted",
    "fblg",
    "work",
    "__pycache__",
    ".git",
}

DATASET_DIR_ALIASES = {
    "satc": "SaTC",
    "satc-dataset": "SaTC",
    "satc_dataset": "SaTC",
    "satcdataset": "SaTC",
    "satc-data": "SaTC",
    "satc_data": "SaTC",
    "xdataset": "Cross-vendor",
    "x-dataset": "Cross-vendor",
    "x_dataset": "Cross-vendor",
    "xdata": "Cross-vendor",
    "x-data": "Cross-vendor",
    "x_data": "Cross-vendor",
    "cross-vendor": "Cross-vendor",
    "cross_vendor": "Cross-vendor",
    "crossvendor": "Cross-vendor",
}

SKIP_FILE_SUFFIXES = {
    ".xlsx",
    ".json",
    ".py",
    ".md",
    ".txt",
    ".yaml",
    ".yml",
    ".log",
    ".i64",
    ".id0",
    ".id1",
    ".nam",
    ".til",
}


@dataclass(frozen=True)
class FirmwareJob:
    input_path: Path
    dataset: str
    device_model: str


def _is_firmware_file(path: Path) -> bool:
    suffix = path.suffix.lower()
    if suffix in SKIP_FILE_SUFFIXES:
        return False
    return suffix in FIRMWARE_SUFFIXES


def _visible_children(path: Path) -> List[Path]:
    children: List[Path] = []
    for child in sorted(path.iterdir()):
        if child.name.startswith("."):
            continue
        if child.name in SKIP_NAMES:
            continue
        children.append(child)
    return children


def _pick_dir_target(directory: Path) -> Path:
    images = [child for child in _visible_children(directory) if child.is_file() and _is_firmware_file(child)]
    if len(images) == 1:
        return images[0]
    if len(images) > 1:
        return images[0]
    return directory


def _is_extracted_dir(path: Path) -> bool:
    low = path.name.lower()
    return (
        low.endswith(".extracted")
        or low.startswith("squashfs-root")
        or low.startswith("cpio-root")
        or low.startswith("jffs2-root")
        or low.startswith("ubifs-root")
        or low in {"rootfs", "root", "extracted"}
    )


def _is_device_dir(path: Path) -> bool:
    children = _visible_children(path)
    if any(child.is_file() and _is_firmware_file(child) for child in children):
        return True
    if _rootfs_score(path) >= 2:
        return True
    for child in children:
        if child.is_dir() and (_rootfs_score(child) >= 2 or _is_extracted_dir(child)):
            return True
    return False


def _dataset_alias(name: str) -> str | None:
    key = name.strip().lower()
    if key in DATASET_DIR_ALIASES:
        return DATASET_DIR_ALIASES[key]
    compact = key.replace("-", "").replace("_", "")
    if compact.startswith("satc"):
        return "SaTC"
    if compact.startswith("xdataset") or compact.startswith("crossvendor"):
        return "Cross-vendor"
    return None


def _has_device_children(path: Path) -> bool:
    for child in _visible_children(path):
        if (child.is_file() and _is_firmware_file(child)) or (child.is_dir() and _is_device_dir(child)):
            return True
    return False


def _is_dataset_container(path: Path) -> bool:
    if _dataset_alias(path.name) is None:
        return False
    if _has_device_children(path):
        return True
    return any(child.is_dir() and _has_device_children(child) for child in _visible_children(path))


def discover_jobs(input_path: str | Path, dataset: str | None = None) -> List[FirmwareJob]:
    source = Path(input_path).resolve()
    if not source.exists():
        raise FileNotFoundError(f"input not found: {source}")

    if source.is_file():
        return [
            FirmwareJob(
                input_path=source,
                dataset=(dataset or source.parent.name or "firmware"),
                device_model=source.stem,
            )
        ]

    children = _visible_children(source)
    dataset_dirs = [child for child in children if child.is_dir() and _is_dataset_container(child)]
    if dataset_dirs and dataset is None:
        combined: List[FirmwareJob] = []
        for ds_dir in dataset_dirs:
            ds_label = _dataset_alias(ds_dir.name) or ds_dir.name
            combined.extend(discover_jobs(ds_dir, dataset=ds_label))
        if combined:
            return combined

    files = [child for child in children if child.is_file() and _is_firmware_file(child)]
    device_dirs = [child for child in children if child.is_dir() and _is_device_dir(child)]
    default_dataset = dataset or _dataset_alias(source.name) or source.name or "firmware"

    if len(files) + len(device_dirs) >= 2:
        jobs = [
            FirmwareJob(input_path=item, dataset=default_dataset, device_model=item.stem)
            for item in files
        ]
        jobs.extend(
            FirmwareJob(
                input_path=_pick_dir_target(item),
                dataset=default_dataset,
                device_model=item.name,
            )
            for item in device_dirs
        )
        return jobs

    if len(files) == 1 and not device_dirs:
        return [
            FirmwareJob(
                input_path=files[0],
                dataset=default_dataset,
                device_model=files[0].stem,
            )
        ]
    if len(device_dirs) == 1 and not files:
        target = device_dirs[0]
        return [
            FirmwareJob(
                input_path=_pick_dir_target(target),
                dataset=default_dataset,
                device_model=target.name,
            )
        ]

    if _rootfs_score(source) < 2:
        nested_jobs: List[FirmwareJob] = []
        prefix_vendor = default_dataset.lower() == "satc"
        for sub in children:
            if not sub.is_dir():
                continue
            sub_children = _visible_children(sub)
            sub_files = [c for c in sub_children if c.is_file() and _is_firmware_file(c)]
            sub_devs = [c for c in sub_children if c.is_dir() and _is_device_dir(c)]
            if not sub_files and not sub_devs:
                continue
            vendor_prefix = sub.name
            for f in sub_files:
                if prefix_vendor and not f.stem.lower().startswith(vendor_prefix.lower()):
                    model = f"{vendor_prefix}_{f.stem}"
                else:
                    model = f.stem
                nested_jobs.append(FirmwareJob(input_path=f, dataset=default_dataset, device_model=model))
            for d in sub_devs:
                if prefix_vendor and not d.name.lower().startswith(vendor_prefix.lower()):
                    model = f"{vendor_prefix}_{d.name}"
                else:
                    model = d.name
                nested_jobs.append(
                    FirmwareJob(input_path=_pick_dir_target(d), dataset=default_dataset, device_model=model)
                )
        if nested_jobs:
            return nested_jobs

    return [
        FirmwareJob(
            input_path=source,
            dataset=(dataset or _dataset_alias(source.parent.name) or source.parent.name or "firmware"),
            device_model=source.name,
        )
    ]
