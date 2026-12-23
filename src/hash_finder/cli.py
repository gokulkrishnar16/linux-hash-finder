"""Headless CLI subcommands for SSH servers and shell automation (no Qt required)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core.codec import SUPPORTED_CODECS, decode_to_bytes, encode_bytes, get_codec_spec, transform_text
from .core.gpg import verify_gpg_signature
from .core.hasher import (
    SUPPORTED_ALGORITHMS,
    compute_file_hashes,
    compute_file_hmacs,
    format_size,
    verify_checksum_manifest,
)
from .core.identifier import identify_hash
from .core.passwords import analyze_password, generate_passphrase, generate_password
from .core.scanner import (
    DEFAULT_EXCLUDED_DIRS,
    ScanOptions,
    find_duplicates,
    find_files_by_hash,
    parse_exclude_dirs,
    parse_extensions,
)
from .core.shell_menu import install_shell_menu, is_shell_menu_installed, remove_shell_menu
from .core.updater import apply_in_app_update, check_for_updates

CLI_SUBCOMMANDS: frozenset[str] = frozenset(
    {
        "hash",
        "search",
        "duplicates",
        "verify",
        "identify",
        "gpg",
        "update",
        "encode",
        "decode",
        "password",
        "shell-menu",
    }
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

    codec_choices = [spec.codec_id for spec in SUPPORTED_CODECS]

    # encode <codec>
    p_enc = sub.add_parser("encode", help="Encode text or a file (base64, hex, base32, url, etc.)")
    p_enc.add_argument("codec", choices=[s.codec_id for s in SUPPORTED_CODECS if s.supports_encode], help="Encoding format")
    p_enc.add_argument("--text", default=None, help="UTF-8 text to encode")
    p_enc.add_argument("--file", default=None, help="Path to file to encode")
    p_enc.add_argument("--json", action="store_true", help="Output JSON")

    # decode <codec>
    p_dec = sub.add_parser("decode", help="Decode or inspect encoded text/JWT/Base64/Hex")
    p_dec.add_argument("codec", choices=codec_choices, help="Decoding format")
    p_dec.add_argument("--text", default=None, help="Encoded string to decode")
    p_dec.add_argument("--file", default=None, help="Path to file containing encoded text")
    p_dec.add_argument("--out", default=None, help="Write decoded raw bytes to file")
    p_dec.add_argument("--json", action="store_true", help="Output JSON")

    # password (generate | check)
    p_pw = sub.add_parser("password", help="Offline CSPRNG password/passphrase & entropy check")
    pw_sub = p_pw.add_subparsers(dest="pw_action", required=True)
    p_pw_gen = pw_sub.add_parser("generate", help="Generate password or Diceware passphrase")
    p_pw_gen.add_argument("--length", type=int, default=20, help="Password length (default: 20)")
    p_pw_gen.add_argument("--passphrase", action="store_true", help="Generate a word passphrase")
    p_pw_gen.add_argument("--words", type=int, default=5, help="Passphrase word count (default: 5)")
    p_pw_gen.add_argument("--sep", default="-", help="Passphrase separator (default: -)")
    p_pw_gen.add_argument("--no-symbols", action="store_true", help="Exclude symbol characters")
    p_pw_gen.add_argument("--json", action="store_true", help="Output JSON")

    p_pw_chk = pw_sub.add_parser("check", help="Analyze offline password strength & entropy")
    p_pw_chk.add_argument("value", nargs="?", default=None, help="Password text (or pipe via stdin)")
    p_pw_chk.add_argument("--json", action="store_true", help="Output JSON")

    # shell-menu (status | install | remove)
    p_sm = sub.add_parser("shell-menu", help="Manage OS right-click file manager context menu")
    p_sm.add_argument("action", choices=("status", "install", "remove"), help="Action to run")
    p_sm.add_argument("--json", action="store_true", help="Output JSON")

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

    if args.command == "encode":
        if args.text is not None and args.file is not None:
            print("Error: specify either --text or --file, not both.", file=sys.stderr)
            return 2
        if args.file is not None:
            src_path = Path(args.file)
            if not src_path.is_file():
                print(f"Error: file not found: {src_path}", file=sys.stderr)
                return 2
            spec = get_codec_spec(args.codec)
            try:
                raw_data = src_path.read_bytes()
                if spec.supports_bytes:
                    output_text = encode_bytes(raw_data, args.codec)
                else:
                    output_text = transform_text(raw_data.decode("utf-8"), args.codec, "encode").output_text
            except (OSError, UnicodeDecodeError, ValueError) as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 1
        elif args.text is not None:
            try:
                output_text = transform_text(args.text, args.codec, "encode").output_text
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 1
        else:
            stdin_text = sys.stdin.read()
            try:
                output_text = transform_text(stdin_text, args.codec, "encode").output_text
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 1

        if args.json:
            print(json.dumps({"codec": args.codec, "direction": "encode", "output": output_text}, indent=2))
        else:
            print(output_text)
        return 0

    if args.command == "decode":
        if args.text is not None and args.file is not None:
            print("Error: specify either --text or --file, not both.", file=sys.stderr)
            return 2
        if args.file is not None:
            src_path = Path(args.file)
            if not src_path.is_file():
                print(f"Error: file not found: {src_path}", file=sys.stderr)
                return 2
            raw_text = src_path.read_text(encoding="utf-8")
        elif args.text is not None:
            raw_text = args.text
        else:
            raw_text = sys.stdin.read()

        try:
            spec = get_codec_spec(args.codec)
            if args.out:
                out_bytes = decode_to_bytes(raw_text, args.codec) if spec.supports_bytes else transform_text(raw_text, args.codec, "decode").raw_bytes
                Path(args.out).write_bytes(out_bytes)
            res = transform_text(raw_text, args.codec, "decode")
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(
                json.dumps(
                    {
                        "codec": args.codec,
                        "direction": "decode",
                        "is_binary": res.is_binary,
                        "byte_length": len(res.raw_bytes),
                        "output": res.output_text,
                    },
                    indent=2,
                )
            )
        else:
            print(res.output_text)
        return 0

    if args.command == "password":
        if args.pw_action == "generate":
            if args.passphrase:
                secret = generate_passphrase(word_count=args.words, separator=args.sep)
            else:
                secret = generate_password(length=args.length, use_symbols=not args.no_symbols)
            info = analyze_password(secret)
            if args.json:
                print(
                    json.dumps(
                        {
                            "value": secret,
                            "length": info.length,
                            "entropy_bits": info.entropy_bits,
                            "rating": info.rating,
                            "crack_time_estimate": info.crack_time_estimate,
                        },
                        indent=2,
                    )
                )
            else:
                print(f"{secret}  ({info.rating}, {info.entropy_bits:.1f} bits)")
            return 0

        candidate = args.value if args.value is not None else sys.stdin.read().rstrip("\r\n")
        info = analyze_password(candidate)
        if args.json:
            print(
                json.dumps(
                    {
                        "length": info.length,
                        "pool_size": info.pool_size,
                        "entropy_bits": info.entropy_bits,
                        "score": info.score,
                        "rating": info.rating,
                        "crack_time_estimate": info.crack_time_estimate,
                        "warnings": list(info.warnings),
                        "suggestions": list(info.suggestions),
                    },
                    indent=2,
                )
            )
        else:
            print(f"{info.rating} ({info.entropy_bits:.1f} bits) - {info.crack_time_estimate}")
        return 0

    if args.command == "shell-menu":
        if args.action == "status":
            installed = is_shell_menu_installed()
            msg = "Installed" if installed else "Not installed"
            if args.json:
                print(json.dumps({"installed": installed, "message": msg}, indent=2))
            else:
                print(msg)
            return 0
        res_sm = install_shell_menu() if args.action == "install" else remove_shell_menu()
        if args.json:
            print(
                json.dumps(
                    {
                        "installed": res_sm.installed,
                        "platform": res_sm.platform_name,
                        "targets": list(res_sm.targets),
                        "message": res_sm.message,
                    },
                    indent=2,
                )
            )
        else:
            print(res_sm.message)
        return 0

    return 2
