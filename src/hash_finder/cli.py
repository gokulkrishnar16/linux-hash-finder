"""Headless CLI subcommands for SSH servers and shell automation (no Qt required)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core.gpg import verify_gpg_signature
from .core.hasher import (
    SUPPORTED_ALGORITHMS,
    compute_file_hashes,
    compute_file_hmacs,
    format_size,
    verify_checksum_manifest,
)
from .core.identifier import identify_hash
from .core.scanner import (
    DEFAULT_EXCLUDED_DIRS,
    ScanOptions,
    find_duplicates,
    find_files_by_hash,
    parse_exclude_dirs,
    parse_extensions,
)
from .core.updater import apply_in_app_update, check_for_updates

CLI_SUBCOMMANDS: frozenset[str] = frozenset(
    {"hash", "search", "duplicates", "verify", "identify", "gpg", "update"}
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hash-finder",
        description="Linux Hash Finder headless CLI mode.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # hash <file>
    p_hash = sub.add_parser("hash", help="Compute hashes (or HMACs) for a file")
    p_hash.add_argument("file", help="Path to the file to hash")
    p_hash.add_argument("--algo", default="all", help="Algorithm name or 'all' (default: all)")
    p_hash.add_argument("--hmac-key", default=None, help="Optional secret HMAC key")
    p_hash.add_argument("--json", action="store_true", help="Output JSON")

    # search <dir> <hash>...
    p_search = sub.add_parser("search", help="Find files matching target hash(es)")
    p_search.add_argument("directory", help="Directory to scan")
    p_search.add_argument("hashes", nargs="+", help="One or more target hashes")
    p_search.add_argument("--algo", default="Auto", help="Algorithm or Auto (default: Auto)")
    p_search.add_argument("--ext", default="", help="Comma-separated extensions (e.g. .iso,.deb)")
    p_search.add_argument(
        "--exclude",
        default=",".join(DEFAULT_EXCLUDED_DIRS),
        help="Comma-separated directory names to skip",
    )
    p_search.add_argument("--no-recursive", action="store_true", help="Do not recurse")
    p_search.add_argument("--hidden", action="store_true", help="Include hidden files")
    p_search.add_argument("--symlinks", action="store_true", help="Follow symlinks")
    p_search.add_argument("--json", action="store_true", help="Output JSON")

    # duplicates <dir>
    p_dup = sub.add_parser("duplicates", help="Find duplicate files via 3-stage pipeline")
    p_dup.add_argument("directory", help="Directory to scan")
    p_dup.add_argument("--algo", default="BLAKE2b", help="Verification hash algorithm")
    p_dup.add_argument("--empty", action="store_true", help="Include 0-byte files")
    p_dup.add_argument(
        "--exclude",
        default=",".join(DEFAULT_EXCLUDED_DIRS),
        help="Comma-separated directory names to skip",
    )
    p_dup.add_argument("--hidden", action="store_true", help="Include hidden files")
    p_dup.add_argument("--json", action="store_true", help="Output JSON")

    # verify <manifest> [dir]
    p_ver = sub.add_parser("verify", help="Verify a GNU/BSD checksum manifest against a folder")
    p_ver.add_argument("manifest", help="Path to SHA256SUMS / checksum file")
    p_ver.add_argument("directory", nargs="?", default=None, help="Base folder (default: manifest parent)")
    p_ver.add_argument("--algo", default="SHA-256", help="Fallback algorithm (default: SHA-256)")
    p_ver.add_argument("--json", action="store_true", help="Output JSON")

    # identify <hash>
    p_id = sub.add_parser("identify", help="Identify candidate algorithms for a hash string")
    p_id.add_argument("hash_string", help="Hash string to analyze")
    p_id.add_argument("--json", action="store_true", help="Output JSON")

    # gpg <signature> [file]
    p_gpg = sub.add_parser("gpg", help="Verify a PGP/GPG signature using local gpg")
    p_gpg.add_argument("signature", help="Path to .sig or .asc signature file")
    p_gpg.add_argument("file", nargs="?", default=None, help="Data file for detached signatures")
    p_gpg.add_argument("--json", action="store_true", help="Output JSON")

    # update
    p_upd = sub.add_parser("update", help="Check and apply verified updates in-place")
    p_upd.add_argument("--check", action="store_true", help="Only check for a newer release")
    p_upd.add_argument("--json", action="store_true", help="Output JSON")

    return parser


def run_cli(argv: list[str]) -> int:
    """Execute a headless CLI subcommand and return a POSIX exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "hash":
        target = Path(args.file)
        if not target.is_file():
            print(f"Error: file not found: {target}", file=sys.stderr)
            return 2
        algos = SUPPORTED_ALGORITHMS if args.algo.lower() == "all" else (args.algo,)
        if args.hmac_key is not None:
            digests = compute_file_hmacs(target, args.hmac_key, algorithms=algos)
        else:
            digests = compute_file_hashes(target, algorithms=algos)
        if args.json:
            print(json.dumps({"file": str(target), "version": __version__, "digests": digests}, indent=2))
        else:
            for algo, digest in digests.items():
                label = f"HMAC-{algo}" if args.hmac_key is not None else algo
                print(f"{label:14s}: {digest}")
        return 0

    if args.command == "search":
        opts = ScanOptions(
            recursive=not args.no_recursive,
            include_hidden=args.hidden,
            follow_symlinks=args.symlinks,
            extensions=parse_extensions(args.ext),
            exclude_dirs=parse_exclude_dirs(args.exclude),
        )
        res = find_files_by_hash(args.directory, args.hashes, algorithm=args.algo, options=opts)
        if args.json:
            print(
                json.dumps(
                    {
                        "files_scanned": res.files_scanned,
                        "bytes_scanned": res.bytes_scanned,
                        "hits": [
                            {
                                "path": str(h.path),
                                "size": h.size,
                                "algorithm": h.algorithm,
                                "digest": h.digest,
                            }
                            for h in res.hits
                        ],
                    },
                    indent=2,
                )
            )
        else:
            for h in res.hits:
                print(f"[{h.algorithm}] {h.digest}  {h.path} ({format_size(h.size)})")
            print(f"Found {len(res.hits)} match(es) across {res.files_scanned} files.")
        return 0 if res.hits else 1

    if args.command == "duplicates":
        opts = ScanOptions(
            recursive=True,
            include_hidden=args.hidden,
            exclude_dirs=parse_exclude_dirs(args.exclude),
        )
        res = find_duplicates(args.directory, algorithm=args.algo, include_empty=args.empty, options=opts)
        if args.json:
            print(
                json.dumps(
                    {
                        "files_scanned": res.files_scanned,
                        "total_wasted_bytes": res.total_wasted_bytes,
                        "groups": [
                            {
                                "algorithm": g.algorithm,
                                "digest": g.digest,
                                "size": g.size,
                                "paths": [str(p) for p in g.paths],
                            }
                            for g in res.groups
                        ],
                    },
                    indent=2,
                )
            )
        else:
            for idx, g in enumerate(res.groups, start=1):
                print(f"Group {idx} ({len(g.paths)} copies, {format_size(g.wasted_bytes)} wasted) [{g.digest[:16]}...]:")
                for p in g.paths:
                    print(f"  - {p}")
            print(f"Total reclaimable: {format_size(res.total_wasted_bytes)} across {len(res.groups)} group(s).")
        return 0

    if args.command == "verify":
        manifest_path = Path(args.manifest)
        if not manifest_path.is_file():
            print(f"Error: manifest not found: {manifest_path}", file=sys.stderr)
            return 2
        base_dir = Path(args.directory) if args.directory else manifest_path.parent
        text = manifest_path.read_text(encoding="utf-8", errors="ignore")
        entries = verify_checksum_manifest(base_dir, text, default_algorithm=args.algo)
        all_ok = bool(entries) and all(e.status == "MATCH" for e in entries)
        if args.json:
            print(
                json.dumps(
                    [
                        {
                            "filename": e.filename,
                            "algorithm": e.algorithm,
                            "status": e.status,
                            "expected": e.expected_digest,
                            "actual": e.actual_digest,
                            "detail": e.detail,
                        }
                        for e in entries
                    ],
                    indent=2,
                )
            )
        else:
            for e in entries:
                print(f"{e.status:11s} {e.algorithm:8s} {e.filename}")
        return 0 if all_ok else 1

    if args.command == "identify":
        matches = identify_hash(args.hash_string)
        if args.json:
            print(
                json.dumps(
                    [
                        {
                            "name": m.name,
                            "confidence": m.confidence,
                            "hashcat_mode": m.hashcat_mode,
                            "john_format": m.john_format,
                            "description": m.description,
                        }
                        for m in matches
                    ],
                    indent=2,
                )
            )
        else:
            if not matches:
                print("No matching hash format found.")
                return 1
            for m in matches:
                hc = f"hashcat:{m.hashcat_mode}" if m.hashcat_mode else "-"
                jn = f"john:{m.john_format}" if m.john_format else "-"
                print(f"{m.confidence:6s}  {m.name:28s}  {hc:14s}  {jn:14s}  {m.description}")
        return 0

    if args.command == "gpg":
        res = verify_gpg_signature(args.signature, args.file)
        if args.json:
            print(
                json.dumps(
                    {
                        "valid": res.valid,
                        "status": res.status,
                        "summary": res.summary,
                        "key_id": res.key_id,
                        "signer": res.signer,
                        "fingerprint": res.fingerprint,
                    },
                    indent=2,
                )
            )
        else:
            print(f"[{res.status}] {res.summary}")
        return 0 if res.valid else 1

    if args.command == "update":
        info = check_for_updates(__version__)
        if info.error:
            if args.json:
                print(json.dumps({"success": False, "error": info.error}, indent=2))
            else:
                print(f"Update check failed: {info.error}", file=sys.stderr)
            return 1

        if args.check or not info.update_available:
            if args.json:
                print(
                    json.dumps(
                        {
                            "current_version": info.current_version,
                            "latest_version": info.latest_version,
                            "update_available": info.update_available,
                            "assets": list(info.assets.keys()),
                        },
                        indent=2,
                    )
                )
            elif info.update_available:
                print(f"Update available: v{info.latest_version} (current: v{info.current_version})")
            else:
                print(f"Already up to date (v{info.current_version}).")
            return 0

        try:
            upd_res = apply_in_app_update(info, relaunch=False)
        except Exception as exc:
            if args.json:
                print(json.dumps({"success": False, "error": str(exc)}, indent=2))
            else:
                print(f"Update failed: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(
                json.dumps(
                    {
                        "success": upd_res.success,
                        "current_version": info.current_version,
                        "latest_version": info.latest_version,
                        "message": upd_res.message,
                    },
                    indent=2,
                )
            )
        else:
            print(upd_res.message)
        return 0 if upd_res.success else 1

    return 2
