from __future__ import annotations

import argparse
import base64
import getpass
import secrets as secrets_module
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


SECRETS_DIR = Path("secrets")
MANIFEST_NAME = "secret.manifest.toml"
GITIGNORE_NAME = ".gitignore"
MANIFEST_VERSION = 1
GITIGNORE_CONTENT = "*\n!.gitignore\n!secret.manifest.toml\n"
VALID_TYPES = {"manual", "generated"}


class SecretCtlError(Exception):
    pass


@dataclass(frozen=True)
class SecretEntry:
    name: str
    type: str
    file: str
    bytes: int | None = None


@dataclass
class Manifest:
    version: int
    secrets: dict[str, SecretEntry]


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        args.func(args)
    except SecretCtlError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretctl",
        description="Manage local Docker secret files from a tracked TOML manifest.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="create secrets directory and manifest")
    init_parser.set_defaults(func=cmd_init)

    add_parser = subparsers.add_parser("add", help="add a manual or generated secret")
    add_parser.add_argument("name")
    mode = add_parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--manual", action="store_true", help="create a manually managed secret")
    mode.add_argument("--generate", action="store_true", help="create a generated secret")
    add_parser.add_argument("--bytes", type=int, dest="byte_count", help="entropy bytes for generated secret")
    add_parser.set_defaults(func=cmd_add)

    set_parser = subparsers.add_parser("set", help="set a secret value interactively")
    set_parser.add_argument("name")
    set_parser.set_defaults(func=cmd_set)

    rotate_parser = subparsers.add_parser("rotate", help="regenerate a generated secret")
    rotate_parser.add_argument("name")
    rotate_parser.set_defaults(func=cmd_rotate)

    list_parser = subparsers.add_parser("list", help="list secrets without values")
    list_parser.set_defaults(func=cmd_list)

    remove_parser = subparsers.add_parser("remove", help="remove a secret from manifest and disk")
    remove_parser.add_argument("name")
    remove_parser.set_defaults(func=cmd_remove)

    check_parser = subparsers.add_parser("check", help="check manifest and local files")
    check_parser.set_defaults(func=cmd_check)

    apply_parser = subparsers.add_parser("apply", help="create missing secret files from manifest")
    apply_parser.set_defaults(func=cmd_apply)

    return parser


def cmd_init(_args: argparse.Namespace) -> None:
    SECRETS_DIR.mkdir(exist_ok=True)

    gitignore_path = SECRETS_DIR / GITIGNORE_NAME
    manifest_path = SECRETS_DIR / MANIFEST_NAME

    if gitignore_path.exists():
        print(f"unchanged: {gitignore_path}")
    else:
        gitignore_path.write_text(GITIGNORE_CONTENT, encoding="utf-8")
        print(f"created: {gitignore_path}")

    if manifest_path.exists():
        print(f"unchanged: {manifest_path}")
    else:
        save_manifest(Manifest(version=MANIFEST_VERSION, secrets={}))
        print(f"created: {manifest_path}")


def cmd_add(args: argparse.Namespace) -> None:
    validate_secret_name(args.name)
    manifest = load_manifest()

    if args.name in manifest.secrets:
        raise SecretCtlError(f'secret "{args.name}" already exists in manifest')

    target = secret_path(args.name)
    if target.exists():
        raise SecretCtlError(f'file "{target}" already exists; refusing to overwrite')

    if args.generate:
        if args.byte_count is None:
            raise SecretCtlError("--bytes is required with --generate")
        byte_count = validate_byte_count(args.byte_count)
        entry = SecretEntry(name=args.name, type="generated", file=args.name, bytes=byte_count)
        manifest.secrets[args.name] = entry
        save_manifest(manifest)
        write_secret_file(target, generate_secret_value(byte_count), overwrite=False)
        print(f"created generated secret: {args.name}")
        return

    if args.byte_count is not None:
        raise SecretCtlError("--bytes is only valid with --generate")

    entry = SecretEntry(name=args.name, type="manual", file=args.name)
    manifest.secrets[args.name] = entry
    save_manifest(manifest)
    write_secret_file(target, "", overwrite=False)
    print(f"created empty manual secret: {args.name}")
    print(f"set value with:\n  secretctl set {args.name}")


def cmd_set(args: argparse.Namespace) -> None:
    validate_secret_name(args.name)
    manifest = load_manifest()
    entry = require_entry(manifest, args.name)
    value = prompt_secret_value(args.name)
    write_secret_file(secret_path(entry.file), value, overwrite=True)
    print(f"set secret: {args.name}")


def cmd_rotate(args: argparse.Namespace) -> None:
    validate_secret_name(args.name)
    manifest = load_manifest()
    entry = require_entry(manifest, args.name)

    if entry.type == "manual":
        raise SecretCtlError(
            f'secret "{args.name}" is manual; use:\n  secretctl set {args.name}'
        )

    if entry.bytes is None:
        raise SecretCtlError(f'generated secret "{args.name}" has no bytes value')

    write_secret_file(secret_path(entry.file), generate_secret_value(entry.bytes), overwrite=True)
    print(f"rotated generated secret: {args.name}")


def cmd_list(_args: argparse.Namespace) -> None:
    manifest = load_manifest()
    rows = []
    for name in sorted(manifest.secrets):
        entry = manifest.secrets[name]
        path = secret_path(entry.file)
        rows.append((name, entry.type, str(entry.bytes) if entry.bytes is not None else "-", file_status(path)))

    print_table(("NAME", "TYPE", "BYTES", "STATUS"), rows)


def cmd_remove(args: argparse.Namespace) -> None:
    validate_secret_name(args.name)
    manifest = load_manifest()
    entry = require_entry(manifest, args.name)
    path = secret_path(entry.file)

    del manifest.secrets[args.name]
    save_manifest(manifest)

    if path.exists():
        path.unlink()
        print(f"removed file: {path}")
    else:
        print(f"missing file: {path}")
    print(f"removed manifest entry: {args.name}")


def cmd_check(_args: argparse.Namespace) -> None:
    problems = check_state()
    if problems:
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        raise SecretCtlError("check failed")
    print("ok")


def cmd_apply(_args: argparse.Namespace) -> None:
    manifest = load_manifest()
    SECRETS_DIR.mkdir(exist_ok=True)
    ensure_gitignore()

    created_manual = False
    for name in sorted(manifest.secrets):
        entry = manifest.secrets[name]
        path = secret_path(entry.file)
        if path.exists():
            print(f"unchanged: {name}")
            continue

        if entry.type == "generated":
            if entry.bytes is None:
                raise SecretCtlError(f'generated secret "{name}" has no bytes value')
            write_secret_file(path, generate_secret_value(entry.bytes), overwrite=False)
            print(f"created generated secret: {name}")
            continue

        write_secret_file(path, "", overwrite=False)
        created_manual = True
        print(f"created empty manual secret: {name}")
        print(f"set value with:\n  secretctl set {name}")

    if created_manual:
        raise SecretCtlError("manual secret values are missing")


def load_manifest() -> Manifest:
    path = manifest_path()
    if not path.exists():
        raise SecretCtlError(f'manifest "{path}" not found; run "secretctl init" first')

    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise SecretCtlError(f'invalid manifest TOML: {exc}') from exc

    return parse_manifest(raw)


def save_manifest(manifest: Manifest) -> None:
    SECRETS_DIR.mkdir(exist_ok=True)
    manifest_path().write_text(format_manifest(manifest), encoding="utf-8")


def parse_manifest(raw: dict[str, Any]) -> Manifest:
    version = raw.get("version")
    if version != MANIFEST_VERSION:
        raise SecretCtlError(f"unsupported manifest version: {version!r}")

    raw_secrets = raw.get("secrets", {})
    if not isinstance(raw_secrets, dict):
        raise SecretCtlError("manifest field 'secrets' must be a table")

    entries: dict[str, SecretEntry] = {}
    for name, value in raw_secrets.items():
        validate_secret_name(name)
        if not isinstance(value, dict):
            raise SecretCtlError(f'secret "{name}" must be a table')

        secret_type = value.get("type")
        if secret_type not in VALID_TYPES:
            raise SecretCtlError(f'secret "{name}" has invalid type: {secret_type!r}')

        file_name = value.get("file")
        if not isinstance(file_name, str):
            raise SecretCtlError(f'secret "{name}" must define a file')
        validate_secret_name(file_name)

        byte_count = value.get("bytes")
        if secret_type == "generated":
            if not isinstance(byte_count, int):
                raise SecretCtlError(f'generated secret "{name}" must define integer bytes')
            byte_count = validate_byte_count(byte_count)
        elif byte_count is not None:
            raise SecretCtlError(f'manual secret "{name}" must not define bytes')

        entries[name] = SecretEntry(
            name=name,
            type=secret_type,
            file=file_name,
            bytes=byte_count,
        )

    return Manifest(version=version, secrets=entries)


def format_manifest(manifest: Manifest) -> str:
    lines = [f"version = {manifest.version}", ""]

    for name in sorted(manifest.secrets):
        entry = manifest.secrets[name]
        lines.append(f"[secrets.{quote_toml_key(name)}]")
        lines.append(f'type = "{entry.type}"')
        if entry.bytes is not None:
            lines.append(f"bytes = {entry.bytes}")
        lines.append(f'file = "{escape_toml_string(entry.file)}"')
        lines.append("")

    return "\n".join(lines)


def check_state() -> list[str]:
    problems: list[str] = []

    if not SECRETS_DIR.exists():
        problems.append(f'directory "{SECRETS_DIR}" is missing')
        return problems

    gitignore_path = SECRETS_DIR / GITIGNORE_NAME
    if not gitignore_path.exists():
        problems.append(f'file "{gitignore_path}" is missing')
    elif gitignore_path.read_text(encoding="utf-8") != GITIGNORE_CONTENT:
        problems.append(f'file "{gitignore_path}" does not match expected content')

    try:
        manifest = load_manifest()
    except SecretCtlError as exc:
        problems.append(str(exc))
        return problems

    manifest_files = {entry.file for entry in manifest.secrets.values()}
    reserved_files = {GITIGNORE_NAME, MANIFEST_NAME}

    for name, entry in sorted(manifest.secrets.items()):
        path = secret_path(entry.file)
        if not path.exists():
            problems.append(f'secret "{name}" is missing file "{path}"')
        elif entry.type == "manual" and path.read_text(encoding="utf-8") == "":
            problems.append(f'manual secret "{name}" is empty; use "secretctl set {name}"')

    for path in sorted(SECRETS_DIR.iterdir()):
        if not path.is_file():
            continue
        if path.name in reserved_files or path.name in manifest_files:
            continue
        problems.append(f'unknown secret file "{path}"')

    return problems


def ensure_gitignore() -> None:
    path = SECRETS_DIR / GITIGNORE_NAME
    if path.exists():
        return
    path.write_text(GITIGNORE_CONTENT, encoding="utf-8")
    print(f"created: {path}")


def require_entry(manifest: Manifest, name: str) -> SecretEntry:
    try:
        return manifest.secrets[name]
    except KeyError as exc:
        raise SecretCtlError(f'secret "{name}" is not in manifest') from exc


def validate_secret_name(name: str) -> None:
    if not name:
        raise SecretCtlError("secret name must not be empty")
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
    if any(char not in allowed for char in name):
        raise SecretCtlError(
            f'invalid secret name "{name}"; use only letters, numbers, dot, underscore, and dash'
        )
    if name in {".", ".."} or name.startswith("."):
        raise SecretCtlError(f'invalid secret name "{name}"')


def validate_byte_count(byte_count: int) -> int:
    if byte_count < 1:
        raise SecretCtlError("--bytes must be at least 1")
    if byte_count > 4096:
        raise SecretCtlError("--bytes must be at most 4096")
    return byte_count


def generate_secret_value(byte_count: int) -> str:
    raw = secrets_module.token_bytes(byte_count)
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def prompt_secret_value(name: str) -> str:
    if not sys.stdin.isatty():
        raise SecretCtlError("set requires an interactive terminal")

    value = getpass.getpass(f"New value for {name}: ")
    confirmation = getpass.getpass("Confirm value: ")
    if value != confirmation:
        raise SecretCtlError("values do not match")
    return value


def write_secret_file(path: Path, value: str, *, overwrite: bool) -> None:
    if path.exists() and not overwrite:
        raise SecretCtlError(f'file "{path}" already exists; refusing to overwrite')
    path.write_text(value + ("\n" if value else ""), encoding="utf-8")


def secret_path(file_name: str) -> Path:
    validate_secret_name(file_name)
    return SECRETS_DIR / file_name


def manifest_path() -> Path:
    return SECRETS_DIR / MANIFEST_NAME


def file_status(path: Path) -> str:
    if not path.exists():
        return "missing"
    if path.read_text(encoding="utf-8") == "":
        return "empty"
    return "present"


def print_table(headers: tuple[str, ...], rows: Iterable[tuple[str, ...]]) -> None:
    rows = list(rows)
    widths = [len(header) for header in headers]
    for row in rows:
        widths = [max(width, len(cell)) for width, cell in zip(widths, row)]

    print("  ".join(header.ljust(width) for header, width in zip(headers, widths)))
    for row in rows:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)))


def quote_toml_key(key: str) -> str:
    if key.replace("_", "").replace("-", "").isalnum():
        return key
    return f'"{escape_toml_string(key)}"'


def escape_toml_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


if __name__ == "__main__":
    raise SystemExit(main())
