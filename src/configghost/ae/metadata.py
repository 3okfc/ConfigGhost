"""Canonical SaTC (37 images) and Cross-vendor (20 models) dataset metadata (Section IV-A)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Sequence, Tuple

CROSS_VENDOR_LABEL = "Cross-vendor"
SATC_LABEL = "SaTC"

_CROSS_VENDOR_DATASET_KEYS = frozenset(
    {
        "xdataset",
        "x-dataset",
        "x_dataset",
        "xdata",
        "x-data",
        "x_data",
        "crossvendor",
        "cross-vendor",
        "cross_vendor",
    }
)

_SATC_DATASET_KEYS = frozenset({"satc", "satcdataset", "satcdata"})

CROSS_VENDOR_MODELS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("D-link", "DI-7100G", ("di7100g", "di-7100g", "di_7100g")),
    ("Asus", "RT-AC1900", ("rtac1900", "rt-ac1900", "rt_ac1900")),
    ("Iptime", "NAS1dual", ("nas1dual", "nas2dual")),
    ("Iptime", "C200", ("c200",)),
    ("Netgear", "RBR350", ("rbr350", "rbs350")),
    ("Wayos", "FBM220G", ("fbm220g", "fbm220gs", "fbm_220g", "fbm_220gs")),
    ("Wd", "My Cloud OS 5", ("mycloudos5", "mycloud-os5", "wdmycloud", "wdmycloudmirror")),
    ("Edimax", "BR-6473AX", ("br6473ax", "br-6473ax", "edimaxbr6473ax")),
    ("Tenda", "HG10", ("hg10", "tendahg10")),
    ("Wavlink", "WL-NU516U1-A", ("wlnu516u1a", "nu516u1a", "wavlink")),
    ("Linksys", "WHW03", ("whw03", "linksyswhw03")),
    ("Blink", "WR9000", ("wr9000",)),
    ("Intelbras", "AX1800V", ("ax1800v", "intelbrasax1800", "ax1800")),
    ("Ip-com", "W30AP", ("w30ap", "ipcom", "ip-com", "ipcomw30ap")),
    ("Planet", "ICG-2510", ("icg2510", "icg-2510", "icg2510w")),
    ("Cisco", "RV110W", ("rv110w",)),
    ("Qnap", "TS-451", ("ts451", "ts-451", "qnapts451", "qnap")),
    ("Totolink", "A7000R", ("a7000r",)),
    ("H3c", "R365", ("r365",)),
    ("Trendnet", "TEW-635BRM", ("tew635brm", "tew-635brm")),
)

EXTRA_CROSS_VENDOR_MODELS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("Belkin", "F5D8232-4", ("f5d82324", "f5d8232-4")),
    ("Cudy", "AP1200S1", ("ap1200s1",)),
    ("Linksys", "WRT1900AC", ("wrt1900ac", "wrt1900acsv2")),
    ("Edimax", "RE11S", ("re11s",)),
)

SATC_VENDORS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        "Netgear",
        "R/RV/WNR/XR",
        (
            "netgear",
            "r6200",
            "r6300",
            "r6350",
            "r6400",
            "r6700",
            "r6800",
            "r7000",
            "r7500",
            "r7800",
            "r8000",
            "r8500",
            "r9000",
            "rv6400",
            "wnr2000",
            "wnr3500",
            "xr300",
            "xr500",
        ),
    ),
    (
        "D-link",
        "823/878/882/859",
        ("dlink", "d-link", "dir823", "dir859", "dir878", "dir882", "823g", "859", "878", "882"),
    ),
    ("Totolink", "A/T", ("totolink", "a950rg", "t10")),
    (
        "Tenda",
        "AC/G/W",
        ("tenda", "ac6", "ac9", "ac12", "ac15", "ac18", "g0", "g1", "g3", "w20e"),
    ),
    ("Motorola", "C1/M2", ("motorola", "c1", "m2")),
)


@dataclass(frozen=True)
class FirmwareMeta:
    dataset_raw: str
    dataset: str
    is_satc: bool
    device_raw: str
    vendor: str
    model: str
    series: str
    sort_key: Tuple[int, int, str]


def _compact(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(text or "").strip().lower())


def is_satc_dataset(dataset: str) -> bool:
    key = _compact(dataset)
    return key in _SATC_DATASET_KEYS or key.startswith("satc")


def is_cross_vendor_dataset(dataset: str) -> bool:
    key = _compact(dataset)
    return key in _CROSS_VENDOR_DATASET_KEYS or key.startswith("xdataset") or key.startswith("crossvendor")


def canonical_dataset_label(dataset: str) -> str:
    raw = str(dataset or "").strip()
    if not raw:
        return CROSS_VENDOR_LABEL
    if is_satc_dataset(raw):
        return SATC_LABEL
    if is_cross_vendor_dataset(raw):
        return CROSS_VENDOR_LABEL
    return raw


def _match_cross_vendor(device_model: str) -> Tuple[str, str, int] | None:
    compact = _compact(device_model)
    lower = str(device_model or "").strip().lower()
    if not compact:
        return None

    all_entries = list(enumerate(CROSS_VENDOR_MODELS)) + [
        (100 + idx, item) for idx, item in enumerate(EXTRA_CROSS_VENDOR_MODELS)
    ]

    for order, (vendor, model, aliases) in all_entries:
        tokens = {_compact(model), *(_compact(a) for a in aliases)}
        if compact in tokens:
            return vendor, model, order

    for order, (vendor, model, aliases) in all_entries:
        tokens = [_compact(model), *(_compact(a) for a in aliases)]
        for token in tokens:
            if not token:
                continue
            if len(token) >= 4 and (compact.startswith(token) or token in compact):
                return vendor, model, order
            if len(token) == 4 and lower.startswith(token):
                return vendor, model, order
    return None


def _match_satc_vendor(device_model: str) -> Tuple[str, str, int]:
    raw = str(device_model or "").strip()
    compact = _compact(raw)
    prefix = raw.split("_", 1)[0].split("-", 1)[0]
    prefix_compact = _compact(prefix)

    for order, (vendor, series, aliases) in enumerate(SATC_VENDORS):
        vendor_key = _compact(vendor)
        if compact.startswith(vendor_key) or prefix_compact == vendor_key:
            return vendor, series, order

    for order, (vendor, series, aliases) in enumerate(SATC_VENDORS):
        for alias in aliases:
            token = _compact(alias)
            if not token:
                continue
            if compact == token or (len(token) >= 3 and compact.startswith(token)):
                return vendor, series, order

    inferred = prefix if ("_" in raw and prefix) else (raw or "Unknown")
    return inferred, raw or inferred, 99


def _infer_generic_vendor_model(device_model: str) -> Tuple[str, str]:
    raw = str(device_model or "").strip()
    if "_" in raw:
        left, right = raw.split("_", 1)
        if left and right and not left.lower().startswith("sub"):
            return left, right
    return "-", raw or "unknown"


def resolve_firmware_meta(dataset: str, device_model: str) -> FirmwareMeta:
    ds_label = canonical_dataset_label(dataset)
    satc = is_satc_dataset(ds_label)
    ds_rank = 0 if ds_label == CROSS_VENDOR_LABEL else (1 if satc else 2)

    if satc:
        vendor, series, order = _match_satc_vendor(device_model)
        return FirmwareMeta(
            dataset_raw=str(dataset or ""),
            dataset=SATC_LABEL,
            is_satc=True,
            device_raw=str(device_model or ""),
            vendor=vendor,
            model=str(device_model or ""),
            series=series,
            sort_key=(ds_rank, order, str(device_model or "").lower()),
        )

    matched = _match_cross_vendor(device_model)
    if matched is not None:
        vendor, model, order = matched
        return FirmwareMeta(
            dataset_raw=str(dataset or ""),
            dataset=ds_label,
            is_satc=False,
            device_raw=str(device_model or ""),
            vendor=vendor,
            model=model,
            series=model,
            sort_key=(ds_rank, order, model.lower()),
        )

    vendor, model = _infer_generic_vendor_model(device_model)
    return FirmwareMeta(
        dataset_raw=str(dataset or ""),
        dataset=ds_label,
        is_satc=False,
        device_raw=str(device_model or ""),
        vendor=vendor,
        model=model,
        series=model,
        sort_key=(ds_rank, 999, model.lower()),
    )


def dataset_order_key(dataset: str) -> Tuple[int, str]:
    label = canonical_dataset_label(dataset)
    if label == CROSS_VENDOR_LABEL:
        return (0, label)
    if label == SATC_LABEL:
        return (1, label)
    return (2, label.lower())


def group_key_for_summary(meta: FirmwareMeta) -> Tuple[str, str, str]:
    if meta.is_satc:
        return (meta.dataset, meta.vendor, meta.series)
    return (meta.dataset, meta.vendor, meta.model)


def summary_group_sort_key(meta: FirmwareMeta) -> Tuple[int, int, str]:
    if meta.is_satc:
        return (1, meta.sort_key[1], meta.vendor.lower())
    return (meta.sort_key[0], meta.sort_key[1], meta.model.lower())


def ordered_datasets(metas: Iterable[FirmwareMeta]) -> List[str]:
    seen: Dict[str, Tuple[int, str]] = {}
    for meta in metas:
        seen.setdefault(meta.dataset, dataset_order_key(meta.dataset))
    return [ds for ds, _ in sorted(seen.items(), key=lambda item: item[1])]


def satc_series_for_vendor(vendor: str, models: Sequence[str]) -> str:
    for canonical_vendor, series, _ in SATC_VENDORS:
        if canonical_vendor.lower() == vendor.lower():
            return series
    unique = sorted({str(m) for m in models if m})
    return "/".join(unique) if unique else "-"
