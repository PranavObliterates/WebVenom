"""Run the offline review with python -m webvenom.review. No target is loaded."""
import argparse
from base64 import b64decode
from io import BytesIO
import json
from pathlib import Path
import sys
import time

from . import (
    control_catalog,
    generate_html_report,
    generate_json_report,
    generate_sarif_report,
    review_plan,
    save_pdf_report,
    verify_suite,
)


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate field")
    return result


def _invalid_number(_):
    raise ValueError("Expected finite numbers")


def _read(path):
    if path is None:
        return {}
    obj = json.loads(path.read_text("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_number)
    if type(obj) is not dict:
        raise ValueError("Expected an object")
    return obj


def _load_reviews(path):
    reviews = _read(path)
    for row in reviews.values():
        if type(row) is not dict:
            raise ValueError("Expected a review record")
        for field in ("signature", "evidence"):
            if field in row:
                row[field] = b64decode(row[field], validate=True)
    return reviews


def _load_documents(path):
    if path is None:
        return None
    documents = _read(path)
    for roles in documents.values():
        if type(roles) is not dict:
            raise ValueError("Expected an object of document roles")
        for name, encoded in roles.items():
            roles[name] = b64decode(encoded, validate=True)
    return documents


def _observation_receipt(path):
    if path is None:
        return None
    record = _read(path)
    if "signature" in record:
        record["signature"] = b64decode(record["signature"], validate=True)
    return record


def _write_reports(args, result):
    # Check all destinations and render all requested formats before writing.
    # Exclusive creation still protects against races after the preflight.
    paths = [p for p in (args.json, args.html, args.sarif, args.pdf) if p is not None]
    if any(p.is_symlink() or p.exists() for p in paths):
        raise FileExistsError
    if any(not p.parent.is_dir() for p in paths):
        raise FileNotFoundError
    if len({p.resolve() for p in paths}) != len(paths):
        raise FileExistsError
    outputs = {}
    if args.json:
        outputs[args.json] = generate_json_report(result).encode("utf-8")
    if args.html:
        outputs[args.html] = generate_html_report(result).encode("utf-8")
    if args.sarif:
        outputs[args.sarif] = json.dumps(generate_sarif_report(result)).encode("utf-8")
    if args.pdf:
        buffer = BytesIO()
        save_pdf_report(result, buffer, offline=True)
        outputs[args.pdf] = buffer.getvalue()
    for path, content in outputs.items():
        with path.open("xb") as out:
            out.write(content)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Compare offline receipts. No application scan or network access.")
    parser.add_argument("--catalog", action="store_true", help="Print the review plan and policy schemas as JSON.")
    parser.add_argument("--release", type=Path, help="Release file to bind to signed reviews.")
    parser.add_argument("--observations", type=Path, help="JSON object keyed by policy name.")
    parser.add_argument("--require-signed-observations", action="store_true",
                        help="Require a verified test-runner signature for this release.")
    parser.add_argument("--observation-receipt", type=Path,
                        help="Test-runner signature and validity window in JSON.")
    parser.add_argument("--observation-key", type=Path,
                        help="Separately pinned raw 32-byte test-runner public key.")
    parser.add_argument("--reviews", type=Path, help="Signed review JSON keyed by CWE.")
    parser.add_argument("--trusted-keys", type=Path, help="Separate trusted JSON mapping CWE IDs to base64 public keys.")
    parser.add_argument("--review-documents", type=Path,
                        help="Require signed manifests and base64 documents by CWE and role.")
    for fmt in ("json", "html", "pdf", "sarif"):
        parser.add_argument("--" + fmt, type=Path, help="New output file (never overwrites).")
    args = parser.parse_args(argv)
    if args.catalog:
        if any(value for name, value in vars(args).items() if name != "catalog"):
            parser.error("--catalog must be used alone")
        print(json.dumps({"plan": review_plan(), "controls": control_catalog()}, indent=2))
        return 0
    if not args.release or not args.observations:
        parser.error("--release and --observations are required")
    try:
        keys = {name: b64decode(key, validate=True) for name, key in _read(args.trusted_keys).items()}
        result = verify_suite(
            "offline review", _read(args.observations), release=args.release.read_bytes(),
            reviews=_load_reviews(args.reviews), trusted_keys=keys, as_of=int(time.time()),
            review_documents=_load_documents(args.review_documents),
            observation_receipt=_observation_receipt(args.observation_receipt),
            observation_key=args.observation_key.read_bytes() if args.observation_key else None,
            require_signed_observations=args.require_signed_observations,
        )
        _write_reports(args, result)
    except FileExistsError:
        print("Output already exists. Choose new report paths.", file=sys.stderr)
        return 2
    except ImportError:
        print("Install the signing extra to verify signatures.", file=sys.stderr)
        return 2
    except (ValueError, TypeError, OSError, RecursionError):
        print("Review failed. Check file access, JSON fields, base64 data and the policy catalog.", file=sys.stderr)
        return 2
    from security_scanner.verification.evidence import control_overview
    print(control_overview(result))
    for cwe, state in result.specialist_reviews:
        print(cwe, state)
    return 2 if result.incomplete else int(bool(result.findings))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.stdout.close()
        sys.exit(1)
