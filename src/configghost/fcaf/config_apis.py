"""CAF Identifier Stage 2/3: registry of confirmed shared-library CAF exports used as cross-binary boundaries."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from ..fblg.import_boundary import canonical_name
from ..ida.constants import NVRAM_GET_FUNCS, NVRAM_SET_FUNCS

DEFAULT_IMPORT_BUDGET = 16

NON_BOUNDARY_APIS = {
    "getenv",
    "setenv",
    "putenv",
    "ioctl",
    "read",
    "write",
    "fopen",
    "open",
}


@dataclass(frozen=True)
class ConfigApi:
    name: str
    operation: str
    key_param: int = 1
    value_param: int = 0
    result_channel: str = ""
    out_param: int = 0
    budget: int = 0
    provider: str = ""
    origin: str = "builtin"
    is_boundary: bool = True
    exported: bool = True

    @property
    def canonical(self) -> str:
        return canonical_name(self.name)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "name": self.canonical,
            "operation": self.operation,
            "key_param": self.key_param,
            "value_param": self.value_param,
            "result_channel": self.result_channel,
            "out_param": self.out_param,
            "budget": self.budget,
            "provider": self.provider,
            "origin": self.origin,
            "is_boundary": self.is_boundary,
            "exported": self.exported,
        }


def _api(
    name: str,
    operation: str,
    *,
    key_param: int = 1,
    value_param: int = 0,
    result_channel: str = "",
    out_param: int = 0,
    is_boundary: bool = True,
) -> ConfigApi:
    if operation == "set" and not value_param:
        value_param = 2
    if operation == "get" and not result_channel:
        result_channel = "return"
    return ConfigApi(
        name=canonical_name(name),
        operation=operation,
        key_param=key_param,
        value_param=value_param,
        result_channel=result_channel,
        out_param=out_param,
        is_boundary=is_boundary and canonical_name(name).lower() not in NON_BOUNDARY_APIS,
        origin="builtin",
    )


def builtin_config_apis() -> List[ConfigApi]:
    apis: List[ConfigApi] = []
    extra_gets = {
        "nvram_get_",
        "nvram_get_int",
        "nvram_get_file",
        "nvram_get_salt",
        "nvram_get_value",
        "dev_nvram_get",
        "jffs_nvram_get",
        "jhl_nv_get_def",
        "jhl_parm_get",
        "jhl_parm_get_def",
        "flash_param_read",
        "flash_config_read",
        "general_flash_read",
        "flash_read_mac",
        "sw_getvaluebyname",
        "cwmp_getvaluebyname",
        "iconfig_get",
        "cfg_get",
        "mib_get",
        "uci_get",
    }
    extra_sets = {
        "nvram_set_file",
        "jhl_nv_set_def",
        "jhl_parm_set",
        "jhl_parm_set_def",
        "flash_param_write",
        "flash_config_write",
        "general_flash_write",
        "sw_setvaluebyname",
        "cwmp_setvaluebyname",
        "iconfig_set",
        "cfg_set",
        "mib_set",
    }
    seen: set[str] = set()

    def add(item: ConfigApi) -> None:
        key = f"{item.canonical}|{item.operation}"
        if key in seen:
            return
        seen.add(key)
        apis.append(item)

    for name in sorted(NVRAM_GET_FUNCS | extra_gets):
        add(
            _api(
                name,
                "get",
                is_boundary=canonical_name(name).lower() not in NON_BOUNDARY_APIS,
            )
        )
    for name in sorted(NVRAM_SET_FUNCS | extra_sets):
        add(
            _api(
                name,
                "set",
                is_boundary=canonical_name(name).lower() not in NON_BOUNDARY_APIS,
            )
        )
    return apis


class ConfigApiRegistry:

    def __init__(self, apis: Optional[Iterable[ConfigApi]] = None):
        self._apis: Dict[str, ConfigApi] = {}
        for api in apis or builtin_config_apis():
            self.publish(api, overwrite=False)

    @classmethod
    def builtins(cls) -> "ConfigApiRegistry":
        return cls()

    def publish(self, api: ConfigApi, *, overwrite: bool = True) -> None:
        key = f"{api.canonical.lower()}|{api.operation}"
        current = self._apis.get(key)
        if current is None or overwrite:
            self._apis[key] = api
            return
        if api.budget and api.budget > current.budget:
            self._apis[key] = replace(current, budget=api.budget, provider=api.provider or current.provider)

    def publish_from_tree(
        self,
        *,
        name: str,
        operation: str,
        role: Mapping[str, Any] | None = None,
        budget: int = 0,
        provider: str = "",
        exported: bool = True,
    ) -> None:
        if not exported or not name or is_stripped_export(name):
            return
        role = role or {}
        operation = "get" if operation == "get" else "set"
        api = ConfigApi(
            name=canonical_name(name),
            operation=operation,
            key_param=int(role.get("key_param") or 1),
            value_param=int(role.get("value_param") or (2 if operation == "set" else 0)),
            result_channel=str(role.get("result_channel") or ("return" if operation == "get" else "")),
            out_param=int(role.get("out_param") or 0),
            budget=max(0, int(budget or 0)),
            provider=provider,
            origin="confirmed_export",
            is_boundary=True,
            exported=True,
        )
        self.publish(api, overwrite=True)

    def lookup(self, name: str, operation: str = "") -> Optional[ConfigApi]:
        cleaned = canonical_name(name).lower()
        if operation in {"get", "set"}:
            return self._apis.get(f"{cleaned}|{operation}")
        return self._apis.get(f"{cleaned}|get") or self._apis.get(f"{cleaned}|set")

    def operations(self, name: str) -> List[str]:
        cleaned = canonical_name(name).lower()
        found = []
        for operation in ("get", "set"):
            if f"{cleaned}|{operation}" in self._apis:
                found.append(operation)
        return found

    def is_boundary(self, name: str) -> bool:
        api = self.lookup(name)
        return bool(api and api.is_boundary)

    def budget_for(self, name: str, operation: str = "") -> int:
        api = self.lookup(name, operation)
        if api and api.budget > 0:
            return api.budget
        return DEFAULT_IMPORT_BUDGET if self.is_boundary(name) else 0

    def match_imported(self, names: Iterable[str]) -> List[ConfigApi]:
        found: List[ConfigApi] = []
        seen: set[str] = set()
        for name in names:
            for operation in self.operations(name) or []:
                api = self.lookup(name, operation)
                if api is None or not api.is_boundary:
                    continue
                key = f"{api.canonical}|{api.operation}"
                if key in seen:
                    continue
                seen.add(key)
                found.append(api)
        return found

    def as_dicts(self) -> List[Dict[str, Any]]:
        return [api.as_dict() for api in self._apis.values()]


def is_stripped_export(name: str) -> bool:
    cleaned = canonical_name(name).lower()
    return cleaned.startswith("sub_") or cleaned.startswith("fun_")


def imported_config_apis(
    symbols: Sequence[Mapping[str, Any]],
    registry: Optional[ConfigApiRegistry] = None,
) -> List[Dict[str, Any]]:
    registry = registry or ConfigApiRegistry.builtins()
    imported = [
        str(item.get("name") or "")
        for item in symbols
        if item.get("imported") or item.get("defined") is False
    ]
    return [api.as_dict() for api in registry.match_imported(imported)]
