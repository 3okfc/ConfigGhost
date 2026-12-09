"""CAF Identifier Stage 1 (CCL): management-facing binary names, startup entries, and system-library whitelist."""

from __future__ import annotations

from pathlib import Path

HTTP_SERVICE_NAMES = frozenset(
    {
        "httpd",
        "boa",
        "goahead",
        "lighttpd",
        "nginx",
        "apache",
        "uhttpd",
        "web",
        "webs",
        "mini_httpd",
        "minihttpd",
        "fw-upgrade",
        "fw_upgrade",
        "upgrade",
        "control-fw",
        "netctrl",
        "wwan",
        "timelycheck",
        "sysconf",
    }
)

CGI_EXACT_NAMES = frozenset({"cgi", "cgibin", "prog-cgi"})


def is_cgi_script(path: str | Path) -> bool:
    name = Path(path).name.lower()
    return name.endswith(".cgi") or name in CGI_EXACT_NAMES


STARTUP_ELF_NAMES = frozenset({"rc", "rcs", "init", "preinit"})

NAMED_STARTUP_ENTRY_NAMES = frozenset({"init", "preinit", "rc", "rcs"})
NAMED_HTTP_SERVICE_NAMES = frozenset(
    {
        "httpd",
        "uhttpd",
        "lighttpd",
        "nginx",
        "boa",
        "goahead",
        "mini_httpd",
        "dhttpd",
        "web",
        "fw-upgrade",
        "control-fw",
    }
)
NAMED_STARTUP_SERVICE_NAMES = frozenset(
    {
        "nvram_daemon",
        "init_system",
        "cfmd",
        "tendaupload",
        "rc_apps",
    }
)
BUSYBOX_NAMES = frozenset({"busybox"})


def is_busybox_name(name: str | Path) -> bool:
    return Path(str(name or "")).name.lower() in BUSYBOX_NAMES


def is_startup_elf_name(name: str | Path) -> bool:
    if is_busybox_name(name):
        return False
    return Path(str(name or "")).name.lower() in STARTUP_ELF_NAMES


def is_named_startup_service(name: str | Path) -> bool:
    if is_busybox_name(name):
        return False
    return Path(str(name or "")).name.lower() in NAMED_STARTUP_SERVICE_NAMES


CONFIG_CONSUMER_NAMES = frozenset(
    {
        "upsutil",
        "hal_util",
        "hal_daemon",
    }
)

LIBRARY_SUFFIXES = (".so",)

NON_CONFIG_LIBRARY_STEMS = frozenset(
    {
        "librtk",
        "libnetsnmpmibs",
        "liblua",
        "libsmbconf",
        "libutils",
        "libnat",
        "libfcgi",
        "libjson-c",
        "libsmbclient",
        "libbdbroker",
        "libnetconf",
    }
)

SYSTEM_LIBRARY_PREFIXES = (
    "libc.so",
    "libc-",
    "ld-",
    "ld-uclibc",
    "ld-musl",
    "libuclibc",
    "libpthread.so",
    "libdl.so",
    "libm.so",
    "librt.so",
    "libresolv.so",
    "libnsl.so",
    "libutil.so",
    "libgcc_s.so",
    "libstdc++.so",
    "libgomp.so",
    "libatomic.so",
    "libcrypto.so",
    "libssl.so",
    "libcrypt.so",
    "libgcrypt.so",
    "libgpg-error.so",
    "libz.so",
    "libsqlite3.so",
)

CONFIG_LIBRARY_KEYWORDS = (
    "config",
    "nvram",
    "setting",
    "cfg",
    "conf",
    "param",
    "mib",
    "apmib",
    "flash",
    "uci",
    "usi",
    "wificonf",
)

CONFIG_LIBRARY_EXACT = frozenset({"libnv.so", "libnv.so.0"})


def library_stem(name: str) -> str:
    base = Path(str(name or "")).name.lower()
    if ".so" in base:
        return base.split(".so", 1)[0]
    return base


def is_non_config_library(name: str) -> bool:
    return library_stem(name) in NON_CONFIG_LIBRARY_STEMS


LIBRARY_SEARCH_DIRS = (
    "lib",
    "usr/lib",
    "lib64",
    "usr/lib64",
    "usr/local/lib",
    "lib/private",
    "usr/lib/private",
    "opt/lib",
    "var/lib",
)

LIBRARY_PATH_HINTS = ("/lib/", "/usr/lib/")

ROOTFS_MARKERS = ("bin", "sbin", "etc", "usr", "lib")

ROOTFS_DIR_PREFIXES = (
    "squashfs-root",
    "cpio-root",
    "jffs2-root",
    "ubifs-root",
    "ubi-root",
    "cramfs-root",
    "romfs-root",
    "yaffs-root",
    "ext-root",
    "rootfs",
)
MIN_NAMED_ROOTFS_SCORE = 3
SKIP_DIRS = frozenset({"proc", "sys", "dev", "tmp", ".git"})
