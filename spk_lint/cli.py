#!/usr/bin/env python3
"""Zero-dependency Synology DSM 7 .spk package, directory, and Package Source feed linter."""

from __future__ import annotations

import argparse
import io
import json
import re
import struct
import sys
import tarfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from . import __version__

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
REQUIRED_INFO_KEYS = ("package", "version", "arch", "description", "os_min_ver")
LIFECYCLE_SCRIPTS = (
    "preinst",
    "postinst",
    "preuninst",
    "postuninst",
    "preupgrade",
    "postupgrade",
    "start-stop-status",
)
PRIVATE_HOST_RE = re.compile(
    r"https?://(?:localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)(?::\d+)?",
    re.IGNORECASE,
)
VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9A-Za-z]+)*-[0-9]+$")
DSM_BUILD_RE = re.compile(r"^(\d+)\.(\d+)-(\d+)")


@dataclass
class Finding:
    code: str
    severity: str  # "error" | "warning"
    path: str
    message: str


def parse_png_dimensions(data: bytes) -> tuple[int, int] | None:
    """Return (width, height) from PNG IHDR chunk without external image libraries."""
    if len(data) < 24 or data[:8] != PNG_MAGIC or data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", data[16:24])
    return int(width), int(height)


def parse_info_text(text: str) -> dict[str, str]:
    """Parse Synology INFO key="value" lines."""
    info: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        info[key] = val
    return info


def lint_info(info: dict[str, str], findings: list[Finding], path_label: str = "INFO") -> None:
    for key in REQUIRED_INFO_KEYS:
        if not info.get(key, "").strip():
            findings.append(Finding("SPK010", "error", path_label, f"Missing required INFO field '{key}'."))

    ver = info.get("version", "").strip()
    if ver and not VERSION_RE.match(ver):
        findings.append(
            Finding(
                "SPK011",
                "warning",
                path_label,
                f"Version '{ver}' does not match standard Synology '<upstream>-<rev>' format (e.g. '1.2.0-1').",
            )
        )

    os_min = info.get("os_min_ver", "").strip()
    if os_min:
        m = DSM_BUILD_RE.match(os_min)
        if not m:
            findings.append(Finding("SPK012", "error", path_label, f"Invalid os_min_ver format '{os_min}'."))
        elif int(m.group(1)) < 7:
            findings.append(
                Finding(
                    "SPK013",
                    "warning",
                    path_label,
                    f"os_min_ver '{os_min}' targets pre-DSM 7; DSM 7 packages should declare >= '7.0-40000'.",
                )
            )

    for bool_key in ("silent_install", "silent_upgrade", "silent_uninstall"):
        if bool_key in info and info[bool_key] not in ("yes", "no"):
            findings.append(
                Finding("SPK014", "error", path_label, f"INFO field '{bool_key}' must be 'yes' or 'no' (got '{info[bool_key]}').")
            )

    for url_key in ("maintainer_url", "distributor_url", "support_url"):
        val = info.get(url_key, "")
        if val and PRIVATE_HOST_RE.search(val):
            findings.append(
                Finding("SPK015", "error", path_label, f"INFO field '{url_key}' points to a private/localhost address: '{val}'.")
            )


def lint_privilege(raw: bytes, findings: list[Finding]) -> None:
    try:
        priv = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        findings.append(Finding("SPK020", "error", "conf/privilege", f"Invalid JSON in conf/privilege: {exc}"))
        return

    if not isinstance(priv, dict):
        findings.append(Finding("SPK020", "error", "conf/privilege", "conf/privilege root must be a JSON object."))
        return

    defaults = priv.get("defaults")
    if not isinstance(defaults, dict) or "run-as" not in defaults:
        findings.append(Finding("SPK021", "error", "conf/privilege", "Missing 'defaults.run-as' in conf/privilege."))
    else:
        run_as = defaults.get("run-as")
        if run_as == "root":
            findings.append(
                Finding(
                    "SPK022",
                    "error",
                    "conf/privilege",
                    "DSM 7 rejects third-party packages with defaults.run-as='root'; use 'package' instead.",
                )
            )
        elif run_as not in ("package", "system"):
            findings.append(
                Finding("SPK023", "warning", "conf/privilege", f"Unexpected defaults.run-as='{run_as}' (expected 'package').")
            )

    for entry in priv.get("ctrl-script") or []:
        if isinstance(entry, dict) and entry.get("run-as") == "root":
            findings.append(
                Finding(
                    "SPK024",
                    "error",
                    "conf/privilege",
                    f"ctrl-script action '{entry.get('action', '?')}' requests run-as='root', which DSM 7 blocks for unsigned packages.",
                )
            )


def lint_resource(raw: bytes, findings: list[Finding]) -> None:
    try:
        res = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        findings.append(Finding("SPK025", "error", "conf/resource", f"Invalid JSON in conf/resource: {exc}"))
        return
    if not isinstance(res, dict):
        findings.append(Finding("SPK025", "error", "conf/resource", "conf/resource root must be a JSON object."))


def lint_icon(raw: bytes, path_label: str, expected_size: int, findings: list[Finding]) -> None:
    dims = parse_png_dimensions(raw)
    if dims is None:
        findings.append(Finding("SPK003", "error", path_label, f"{path_label} is not a valid PNG image."))
        return
    if dims != (expected_size, expected_size):
        findings.append(
            Finding(
                "SPK004",
                "warning",
                path_label,
                f"{path_label} dimensions are {dims[0]}x{dims[1]} (recommended {expected_size}x{expected_size}).",
            )
        )


def lint_script(name: str, raw: bytes, mode: int | None, silent_upgrade: bool, findings: list[Finding]) -> None:
    rel = f"scripts/{name}"
    is_entrypoint = name in LIFECYCLE_SCRIPTS
    if is_entrypoint and mode is not None and (mode & 0o111) == 0:
        findings.append(Finding("SPK030", "error", rel, f"Lifecycle script '{rel}' is missing executable permission bits."))

    text = raw.decode("utf-8", errors="replace")
    first_line = text.splitlines()[0] if text.splitlines() else ""
    if is_entrypoint and not first_line.startswith("#!"):
        findings.append(Finding("SPK031", "error", rel, f"Lifecycle script '{rel}' is missing a '#!' shebang line."))

    if re.search(r"(?m)^\s*sudo\s+", text):
        findings.append(
            Finding("SPK032", "error", rel, f"Lifecycle script '{rel}' invokes 'sudo', which fails under DSM confined package user.")
        )

    if silent_upgrade and name in ("preupgrade", "postupgrade", "preinst", "postinst"):
        if re.search(r"(?m)^\s*read\s+-[rp]", text):
            findings.append(
                Finding(
                    "SPK033",
                    "warning",
                    rel,
                    f"Lifecycle script '{rel}' contains interactive 'read' while silent_upgrade='yes'.",
                )
            )


def lint_wizard(name: str, raw: bytes, findings: list[Finding]) -> None:
    rel = f"WIZARD_UIFILES/{name}"
    if name.endswith(".sh"):
        text = raw.decode("utf-8", errors="replace")
        if not text.startswith("#!"):
            findings.append(Finding("SPK035", "warning", rel, f"Dynamic wizard script '{rel}' has no '#!' shebang."))
        return
    try:
        steps = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        findings.append(Finding("SPK034", "error", rel, f"Invalid wizard JSON in '{rel}': {exc}"))
        return
    if not isinstance(steps, list) or not steps:
        findings.append(Finding("SPK034", "error", rel, f"Wizard '{rel}' must be a non-empty JSON array of steps."))
        return
    for idx, step in enumerate(steps):
        if not isinstance(step, dict) or "step_title" not in step or "items" not in step:
            findings.append(
                Finding("SPK036", "error", rel, f"Wizard '{rel}' step #{idx + 1} must contain 'step_title' and 'items'.")
            )


def lint_spk_archive(spk_path: Path) -> list[Finding]:
    findings: list[Finding] = []
    if not spk_path.is_file():
        return [Finding("SPK001", "error", str(spk_path), "SPK file does not exist.")]

    try:
        tf = tarfile.open(spk_path, mode="r:*")
    except Exception as exc:
        return [Finding("SPK001", "error", str(spk_path), f"Cannot open .spk as tar archive: {exc}")]

    with tf:
        members = {m.name.lstrip("./"): m for m in tf.getmembers() if m.isfile()}
        if "INFO" not in members:
            findings.append(Finding("SPK002", "error", "INFO", "Archive is missing required top-level 'INFO' file."))
            info: dict[str, str] = {}
        else:
            raw_info = tf.extractfile(members["INFO"]).read()  # type: ignore[union-attr]
            info = parse_info_text(raw_info.decode("utf-8", errors="replace"))
            lint_info(info, findings, "INFO")

        if not any(p in members for p in ("package.tgz", "package.txz")):
            findings.append(Finding("SPK002", "error", "package.tgz", "Archive is missing 'package.tgz' (or 'package.txz')."))

        if "PACKAGE_ICON.PNG" not in members:
            findings.append(Finding("SPK002", "error", "PACKAGE_ICON.PNG", "Archive is missing 'PACKAGE_ICON.PNG'."))
        else:
            lint_icon(tf.extractfile(members["PACKAGE_ICON.PNG"]).read(), "PACKAGE_ICON.PNG", 72, findings)  # type: ignore[union-attr]

        if "PACKAGE_ICON_256.PNG" in members:
            lint_icon(tf.extractfile(members["PACKAGE_ICON_256.PNG"]).read(), "PACKAGE_ICON_256.PNG", 256, findings)  # type: ignore[union-attr]
        else:
            findings.append(
                Finding("SPK005", "warning", "PACKAGE_ICON_256.PNG", "Missing high-DPI 'PACKAGE_ICON_256.PNG' (256x256).")
            )

        if "conf/privilege" not in members:
            findings.append(Finding("SPK002", "error", "conf/privilege", "DSM 7 packages require 'conf/privilege'."))
        else:
            lint_privilege(tf.extractfile(members["conf/privilege"]).read(), findings)  # type: ignore[union-attr]

        if "conf/resource" in members:
            lint_resource(tf.extractfile(members["conf/resource"]).read(), findings)  # type: ignore[union-attr]

        silent_up = info.get("silent_upgrade") == "yes"
        has_sss = False
        for rel_name, member in sorted(members.items()):
            if rel_name.startswith("scripts/"):
                sname = rel_name.split("/", 1)[1]
                if "/" not in sname:
                    if sname == "start-stop-status":
                        has_sss = True
                    lint_script(sname, tf.extractfile(member).read(), member.mode, silent_up, findings)  # type: ignore[union-attr]
            elif rel_name.startswith("WIZARD_UIFILES/"):
                wname = rel_name.split("/", 1)[1]
                if "/" not in wname:
                    lint_wizard(wname, tf.extractfile(member).read(), findings)  # type: ignore[union-attr]

        if not has_sss:
            findings.append(
                Finding("SPK030", "error", "scripts/start-stop-status", "Missing required 'scripts/start-stop-status' script.")
            )

    return findings


def lint_package_directory(pkg_dir: Path) -> list[Finding]:
    """Lint an unpacked Synology package source directory (supports INFO or INFO.sh)."""
    findings: list[Finding] = []
    if not pkg_dir.is_dir():
        return [Finding("SPK001", "error", str(pkg_dir), "Package directory does not exist.")]

    info: dict[str, str] = {}
    if (pkg_dir / "INFO").is_file():
        info = parse_info_text((pkg_dir / "INFO").read_text(encoding="utf-8", errors="replace"))
        lint_info(info, findings, "INFO")
    elif not (pkg_dir / "INFO.sh").is_file():
        findings.append(Finding("SPK002", "error", "INFO", "Directory contains neither 'INFO' nor 'INFO.sh'."))

    icon72 = pkg_dir / "PACKAGE_ICON.PNG"
    if icon72.is_file():
        lint_icon(icon72.read_bytes(), "PACKAGE_ICON.PNG", 72, findings)
    else:
        findings.append(Finding("SPK002", "error", "PACKAGE_ICON.PNG", "Missing 'PACKAGE_ICON.PNG'."))

    icon256 = pkg_dir / "PACKAGE_ICON_256.PNG"
    if icon256.is_file():
        lint_icon(icon256.read_bytes(), "PACKAGE_ICON_256.PNG", 256, findings)
    else:
        findings.append(Finding("SPK005", "warning", "PACKAGE_ICON_256.PNG", "Missing 'PACKAGE_ICON_256.PNG' (256x256)."))

    priv = pkg_dir / "conf" / "privilege"
    if priv.is_file():
        lint_privilege(priv.read_bytes(), findings)
    else:
        findings.append(Finding("SPK002", "error", "conf/privilege", "Missing 'conf/privilege'."))

    res = pkg_dir / "conf" / "resource"
    if res.is_file():
        lint_resource(res.read_bytes(), findings)

    scripts_dir = pkg_dir / "scripts"
    silent_up = info.get("silent_upgrade") == "yes"
    if not (scripts_dir / "start-stop-status").is_file():
        findings.append(Finding("SPK030", "error", "scripts/start-stop-status", "Missing 'scripts/start-stop-status'."))
    if scripts_dir.is_dir():
        for sp in sorted(scripts_dir.iterdir()):
            if sp.is_file():
                lint_script(sp.name, sp.read_bytes(), sp.stat().st_mode, silent_up, findings)

    wiz_dir = pkg_dir / "WIZARD_UIFILES"
    if wiz_dir.is_dir():
        for wp in sorted(wiz_dir.iterdir()):
            if wp.is_file():
                lint_wizard(wp.name, wp.read_bytes(), findings)

    return findings


def lint_feed_file(feed_path: Path) -> list[Finding]:
    """Validate a Synology Package Center repository JSON feed (e.g. packages-dsm7.json)."""
    findings: list[Finding] = []
    if not feed_path.is_file():
        return [Finding("FEED001", "error", str(feed_path), "Feed JSON file does not exist.")]

    try:
        data = json.loads(feed_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [Finding("FEED001", "error", str(feed_path), f"Invalid JSON in feed: {exc}")]

    pkgs = data.get("packages") if isinstance(data, dict) else data
    if not isinstance(pkgs, list) or not pkgs:
        return [Finding("FEED002", "error", str(feed_path), "Feed must contain a non-empty 'packages' array.")]

    for idx, entry in enumerate(pkgs):
        loc = f"packages[{idx}]"
        if not isinstance(entry, dict):
            findings.append(Finding("FEED002", "error", loc, "Package entry must be a JSON object."))
            continue
        for req in ("package", "version", "dname", "desc", "link"):
            if not str(entry.get(req, "")).strip():
                findings.append(Finding("FEED003", "error", loc, f"Missing required feed field '{req}'."))
        link = str(entry.get("link", ""))
        if link and not link.startswith("https://"):
            findings.append(Finding("FEED004", "error", loc, f"Package download link must use HTTPS (got '{link}')."))
        if link and PRIVATE_HOST_RE.search(link):
            findings.append(Finding("FEED005", "error", loc, f"Package download link points to private/localhost host: '{link}'."))
        md5_val = str(entry.get("md5", ""))
        if md5_val and not re.fullmatch(r"[0-9a-fA-F]{32}", md5_val):
            findings.append(Finding("FEED006", "error", loc, f"Invalid 32-hex MD5 digest: '{md5_val}'."))

    return findings


def build_sample_png(width: int, height: int) -> bytes:
    """Construct a minimal valid PNG header+IHDR+IEND for testing (stdlib only)."""
    import zlib

    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    ihdr_crc = zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF
    ihdr_chunk = struct.pack(">I", 13) + b"IHDR" + ihdr_data + struct.pack(">I", ihdr_crc)
    iend_crc = zlib.crc32(b"IEND") & 0xFFFFFFFF
    iend_chunk = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", iend_crc)
    return PNG_MAGIC + ihdr_chunk + iend_chunk


def format_human(target: str, findings: list[Finding]) -> str:
    errors = [f for f in findings if f.severity == "error"]
    warnings = [f for f in findings if f.severity == "warning"]
    lines = [f"spk-lint v{__version__} — {target}"]
    if not findings:
        lines.append("  PASS  0 errors, 0 warnings")
        return "\n".join(lines)
    for f in findings:
        tag = "ERROR" if f.severity == "error" else "WARN "
        lines.append(f"  [{tag}] {f.code} ({f.path}): {f.message}")
    lines.append(f"  Summary: {len(errors)} error(s), {len(warnings)} warning(s)")
    return "\n".join(lines)


def run_cli(argv: list[str] | None = None, out: io.TextIOBase | None = None) -> int:
    stream = out or sys.stdout
    parser = argparse.ArgumentParser(
        prog="spk-lint",
        description="Zero-dependency static analyzer & security linter for Synology DSM 7 .spk packages and Package Source feeds.",
    )
    parser.add_argument("--version", action="version", version=f"spk-lint {__version__}")
    parser.add_argument("target", help="Path to a .spk archive, unpacked package directory, or Package Source .json feed")
    parser.add_argument("--mode", choices=("auto", "spk", "dir", "feed"), default="auto", help="Target inspection mode")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    parser.add_argument("--strict", action="store_true", help="Treat warnings as non-zero exit errors")
    args = parser.parse_args(argv)

    p = Path(args.target)
    mode = args.mode
    if mode == "auto":
        if p.is_dir():
            mode = "dir"
        elif p.suffix.lower() == ".json":
            mode = "feed"
        else:
            mode = "spk"

    if mode == "dir":
        findings = lint_package_directory(p)
    elif mode == "feed":
        findings = lint_feed_file(p)
    else:
        findings = lint_spk_archive(p)

    errors = [f for f in findings if f.severity == "error"]
    warnings = [f for f in findings if f.severity == "warning"]
    ok = len(errors) == 0 and (not args.strict or len(warnings) == 0)

    if args.format == "json":
        payload: dict[str, Any] = {
            "target": str(p),
            "mode": mode,
            "ok": ok,
            "error_count": len(errors),
            "warning_count": len(warnings),
            "findings": [asdict(f) for f in findings],
        }
        stream.write(json.dumps(payload, indent=2) + "\n")
    else:
        stream.write(format_human(str(p), findings) + "\n")

    return 0 if ok else 1


def main() -> None:
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
