#!/usr/bin/env python3
"""Safely list or update the hardened install's root-owned read allowlist."""

from __future__ import annotations

import argparse
import os
import pwd
import re
import stat
import subprocess
import sys
from pathlib import Path


PRODUCT_ROOT = Path("/Library/Application Support/GrokBotIMessage")
ROOT_UID = 0
HEADER = "# Root-owned read allowlist. Managed by configure_allowlist.py.\n"
PHONE_RE = re.compile(r"^[ (]*(?:\+[ (]*)?[0-9][0-9().\- ]*$")
EMAIL_ATOM = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
EMAIL_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
EMAIL_RE = re.compile(
    rf"^{EMAIL_ATOM}(?:\.{EMAIL_ATOM})*@{EMAIL_LABEL}(?:\.{EMAIL_LABEL})+$"
)
CHAT_RE = re.compile(r"^chat[A-Za-z0-9;_+.-]+$")


def _normalize_macos_firmlinks(path: str) -> str:
    """Normalize macOS firmlinks without following user symlinks.
    
    On macOS, /var and /tmp are firmlinks to /private/var and /private/tmp.
    This function normalizes these OS-managed paths without resolving user symlinks.
    Only applies normalization if the firmlink actually exists on the system.
    """
    # Check /var firmlink
    if (path.startswith("/var/") or path == "/var") and os.path.exists("/private/var"):
        # Only normalize if /var actually resolves to /private/var on this system
        if os.path.realpath("/var") == "/private/var":
            return ("/private" + path) if path.startswith("/var/") else "/private/var"
    
    # Check /tmp firmlink  
    if (path.startswith("/tmp/") or path == "/tmp") and os.path.exists("/private/tmp"):
        # Only normalize if /tmp actually resolves to /private/tmp on this system
        if os.path.realpath("/tmp") == "/private/tmp":
            return ("/private" + path) if path.startswith("/tmp/") else "/private/tmp"
    
    return path


def allowlist_path() -> Path:
    return PRODUCT_ROOT / "users" / str(os.getuid()) / "config" / "allowed_chats.txt"


def validate_entry(value: str) -> str:
    entry = value.strip()
    if not entry or len(entry) > 200 or any(ord(char) < 32 for char in entry):
        raise ValueError("entry must be 1..200 characters with no control characters")
    if PHONE_RE.fullmatch(entry):
        if _phone_has_country(entry):
            return entry
        raise ValueError(
            "phone numbers outside the US/Canada need a country code, e.g. +44 7700 900123"
        )
    if EMAIL_RE.fullmatch(entry) or CHAT_RE.fullmatch(entry):
        return entry
    raise ValueError("entry must be a phone number, email address, or chat identifier")


def _phone_has_country(entry: str) -> bool:
    """Mirror helper._phone_e164: +CC/00CC, or an unambiguous bare NANP number."""
    digits = re.sub(r"[^0-9]", "", entry)
    if entry.lstrip("( ").startswith("+"):
        return len(digits) >= 7
    if digits.startswith("00"):
        return len(digits) - 2 >= 7
    if len(digits) == 10:
        return digits[0] in "23456789" and digits[3] in "23456789"
    return (
        len(digits) == 11
        and digits[0] == "1"
        and digits[1] in "23456789"
        and digits[4] in "23456789"
    )


def read_entries(path: Path) -> list[str]:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        raise RuntimeError(f"hardened allowlist missing: {path}")
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != 0
        or metadata.st_mode & (stat.S_IRWXG | stat.S_IRWXO)
    ):
        raise RuntimeError(f"hardened allowlist missing or invalid: {path}")
    return sorted(
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )


def install_entries(path: Path, entries: list[str]) -> None:
    expected_path = allowlist_path()
    if path != expected_path:
        raise RuntimeError("refusing an unexpected policy destination")
    
    # Reject if PRODUCT_ROOT itself is a symlink
    if PRODUCT_ROOT.exists() and PRODUCT_ROOT.is_symlink():
        raise RuntimeError("PRODUCT_ROOT must not be a symlink")
    
    # Compute unresolved absolute expected paths with firmlink-only normalization.
    # Uses abspath (not realpath) to avoid following user symlinks in PRODUCT_ROOT,
    # then normalizes only OS-managed firmlinks (/var ↔ /private/var, /tmp ↔ /private/tmp).
    # This catches attacks where PRODUCT_ROOT or subdirs are symlinked.
    expected_abs = _normalize_macos_firmlinks(os.path.abspath(str(expected_path)))
    expected_parent_abs = _normalize_macos_firmlinks(os.path.abspath(str(expected_path.parent)))
    
    # Pre-install symlink check: reject if path exists and is a symlink
    if path.exists():
        if path.is_symlink():
            raise RuntimeError("allowlist path must not be a symlink")
        # Compare abspath vs realpath on the pre-resolve path
        if os.path.abspath(str(path)) != os.path.realpath(str(path)):
            raise RuntimeError("allowlist path must not be a symlink")
    else:
        # Path doesn't exist yet - verify parent is what we expect.
        # Use O_NOFOLLOW + O_CLOEXEC to validate parent components securely.
        try:
            parent_fd = os.open(
                str(path.parent),
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            )
            try:
                parent_stat = os.fstat(parent_fd)
                if not stat.S_ISDIR(parent_stat.st_mode):
                    raise RuntimeError("allowlist parent is not a directory")
            finally:
                os.close(parent_fd)
        except OSError as exc:
            raise RuntimeError(f"allowlist parent validation failed: {exc}")
        
        # Compare resolved actual parent against firmlink-normalized expected parent.
        # Security: expected_parent_abs is computed from the PRODUCT_ROOT constant with
        # only firmlink normalization (realpath on the unresolved abspath). If PRODUCT_ROOT
        # or its subdirs are symlinked, the resolved actual won't match the expected structure.
        parent_canonical = os.path.realpath(str(path.parent))
        if parent_canonical != expected_parent_abs:
            raise RuntimeError("allowlist parent directory mismatch")
    
    _require_root_owned_dirs(path.parent)
    # mv would drop the staged file inside a directory instead of replacing it.
    if os.path.lexists(path) and not stat.S_ISREG(path.lstat().st_mode):
        raise RuntimeError("allowlist path must be a regular file")
    content = HEADER + "".join(f"{e}\n" for e in sorted(set(entries), key=str.casefold))
    content_bytes = content.encode("utf-8")
    # Root stages a root-owned file in the root-owned config dir from stdin, so
    # no root command ever opens a path the user can write or swap.
    staged = subprocess.run(
        ["/usr/bin/sudo", "/usr/bin/mktemp", str(path.parent / ".allowed_chats.XXXXXX")],
        stdout=subprocess.PIPE,
        check=True,
    ).stdout.decode("utf-8").strip()
    if Path(staged).parent != path.parent or not Path(staged).name.startswith(".allowed_chats."):
        raise RuntimeError("unexpected staging path from mktemp")
    installed = False
    try:
        subprocess.run(
            ["/usr/bin/sudo", "/usr/bin/tee", staged],
            input=content_bytes,
            stdout=subprocess.DEVNULL,
            check=True,
        )
        _require_root_content(staged, content_bytes)
        subprocess.run(["/usr/bin/sudo", "/bin/chmod", "-N", staged], check=True)
        subprocess.run(
            [
                "/usr/bin/sudo",
                "/bin/chmod",
                "+a",
                f"user:{pwd.getpwuid(os.getuid()).pw_name} allow read",
                staged,
            ],
            check=True,
        )
        subprocess.run(["/usr/bin/sudo", "/bin/mv", "-f", staged, str(path)], check=True)
        installed = True

        # Post-install verification with lstat: must not be a symlink
        try:
            metadata = path.lstat()
            if not stat.S_ISREG(metadata.st_mode):
                raise RuntimeError("installed allowlist is not a regular file")
            if os.path.abspath(str(path)) != os.path.realpath(str(path)):
                raise RuntimeError("installed allowlist is a symlink")
            # Compare resolved actual path against firmlink-normalized expected path.
            # Security maintained: expected_abs is from PRODUCT_ROOT constant + firmlink normalize.
            post_install_canonical = os.path.realpath(str(path.resolve(strict=True)))
            if post_install_canonical != expected_abs:
                raise RuntimeError("allowlist was not created at expected location")
        except OSError as e:
            raise RuntimeError(f"allowlist verification failed: {e}")
        # The staged bytes were verified where only root can write; a mismatch
        # here means a concurrent root writer, so report it rather than delete.
        _require_root_content(str(path), content_bytes)
    finally:
        if not installed:
            subprocess.run(["/usr/bin/sudo", "/bin/rm", "-f", staged], check=False)


def _require_root_content(path: str, expected: bytes) -> None:
    actual = subprocess.run(
        ["/usr/bin/sudo", "/bin/cat", path], stdout=subprocess.PIPE, check=True
    ).stdout
    if actual != expected:
        raise RuntimeError("allowlist content does not match the requested entries")


def _has_acl_allow(path: Path) -> bool:
    """Fail closed on any macOS ACL allow entry; mode bits do not show ACL grants."""
    if sys.platform != "darwin":
        return False
    listing = subprocess.run(
        ["/bin/ls", "-lde", str(path)], stdout=subprocess.PIPE, check=True, text=True
    ).stdout
    return any(" allow " in line for line in listing.splitlines()[1:])


def _require_root_owned_dirs(config_dir: Path) -> None:
    """Every directory from the config dir up to / must be unwritable by the user;
    above PRODUCT_ROOT, sticky directories are allowed."""
    chain = (config_dir, *config_dir.parents)
    if PRODUCT_ROOT not in chain:
        raise RuntimeError("allowlist directory is outside the product root")
    above_product_root = False
    for current in chain:
        metadata = current.lstat()
        writable = metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid not in ((ROOT_UID, 0) if above_product_root else (ROOT_UID,))
            or (writable and not (above_product_root and metadata.st_mode & stat.S_ISVTX))
            or _has_acl_allow(current)
        ):
            raise RuntimeError(f"{current} must be a root-owned, non-writable directory")
        above_product_root = above_product_root or current == PRODUCT_ROOT


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("add", "remove", "list"))
    parser.add_argument("entry", nargs="?")
    args = parser.parse_args()
    path = allowlist_path()
    entries = read_entries(path)

    if args.action == "list":
        if args.entry is not None:
            parser.error("list does not accept an entry")
        print("\n".join(entries))
        return 0
    if args.entry is None:
        parser.error(f"{args.action} requires an entry")

    # Remove matches stored text as-is so entries that no longer validate can be removed.
    entry = validate_entry(args.entry) if args.action == "add" else args.entry.strip()
    if args.action == "add":
        entries.append(entry)
    else:
        entries = [existing for existing in entries if existing.casefold() != entry.casefold()]
    install_entries(path, entries)
    print(f"{args.action} complete: {entry}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
