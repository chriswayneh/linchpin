"""Command-line interface: ``linchpin identity`` and ``linchpin signals``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta, timezone

from . import __version__
from .demo import DEMO_NOW, generate
from .errors import short_repr
from .loader import FILES, LoadError, load_dir_with_sources
from .models import parse_ts
from .output import RENDERERS
from .rules import (
    identity_findings,
    mfa_unknown_count,
    never_signed_in_count,
    signal_findings,
    unknown_okta_statuses,
)
from .runinfo import RunInfo, SourceInfo, capped_unknown_okta_displays, demo_sources


def _int_min(minimum: int) -> Callable[[str], int]:
    """argparse type: integer >= minimum (argparse equivalent of click.IntRange)."""

    def parse(value: str) -> int:
        try:
            n = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError(f"invalid integer: {value!r}") from None
        if n < minimum:
            raise argparse.ArgumentTypeError(f"must be >= {minimum}, got {n}")
        return n

    return parse


def _common(p: argparse.ArgumentParser) -> None:
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--demo", action="store_true", help="use seeded fake demo data")
    src.add_argument("--data", metavar="DIR", help="directory of JSON exports")
    p.add_argument("--seed", type=int, default=42, help="demo RNG seed (default 42)")
    p.add_argument("--users", type=int, default=30, help="demo user count (default 30)")
    p.add_argument("--now", help="reference time ISO-8601 (default: demo epoch or current UTC)")
    p.add_argument("--format", choices=sorted(RENDERERS), default="table")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="linchpin", description=__doc__)
    parser.add_argument("--version", action="version", version=f"linchpin {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    ident = sub.add_parser("identity", help="identity hygiene flags")
    _common(ident)
    ident.add_argument("--stale-days", type=_int_min(1), default=90)
    sig = sub.add_parser("signals", help="insider-risk signals")
    _common(sig)
    sig.add_argument("--mass-threshold", type=_int_min(1), default=10)
    sig.add_argument("--leaver-window-days", type=_int_min(0), default=30)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.demo and not 7 <= args.users <= 300:
        parser.error("--users must be between 7 and 300 (demo scenarios need >= 7)")
    try:
        now = parse_ts(args.now) if args.now else None
    except (ValueError, OverflowError):
        parser.error(f"invalid --now timestamp: {args.now!r}")
    window = args.stale_days if args.command == "identity" else args.leaver_window_days
    try:
        (now or DEMO_NOW) - timedelta(days=window)
    except OverflowError:
        parser.error(f"--now is too early for a {window}-day window (or the window is too large)")
    try:
        if args.demo:
            now = now or DEMO_NOW
            try:
                data = generate(seed=args.seed, users=args.users, now=now)
                sources: tuple[SourceInfo, ...] = demo_sources(data)
                missing: tuple[str, ...] = ()
                notes: tuple[str, ...] = ()
                reasons: tuple[str, ...] = ()
                privilege: tuple[int, tuple[str, ...]] = (0, ())
                privilege_disabled = 0
                case_mismatched: tuple[str, ...] = ()
            except OverflowError:
                # Demo data is dated up to ~200 days before --now; any offset that falls
                # outside datetime's range is reported as a bad --now (exit 2).
                parser.error(f"--now {args.now!r} is too early to generate demo data")
        else:
            now = now or datetime.now(timezone.utc)
            data, loaded = load_dir_with_sources(args.data)
            sources = tuple(SourceInfo(*entry) for entry in loaded.read)
            missing = loaded.missing
            notes = loaded.notes
            reasons = loaded.incomplete_reasons
            privilege = loaded.privilege_unknown
            privilege_disabled = loaded.privilege_unknown_disabled
            case_mismatched = loaded.case_mismatched
    except LoadError as exc:
        print(f"linchpin: error: {exc}", file=sys.stderr)
        return 2

    if args.command == "identity":
        findings = identity_findings(data, now, stale_days=args.stale_days)
    else:
        findings = signal_findings(
            data,
            now,
            mass_threshold=args.mass_threshold,
            leaver_window_days=args.leaver_window_days,
        )
    run = RunInfo(
        run_time=now,
        sources=sources,
        missing_sources=missing,
        unknown_okta_statuses=unknown_okta_statuses(data),
        mfa_unknown=mfa_unknown_count(data),
        never_signed_in=never_signed_in_count(data),
        incomplete_reasons=reasons,
        privilege_unknown=privilege,
        privilege_unknown_disabled=privilege_disabled,
    )
    if case_mismatched:
        print(
            "linchpin: warning: file name(s) in the data directory differ only in case from an "
            "export file name and are not read: "
            + ", ".join(short_repr(n) for n in case_mismatched),
            file=sys.stderr,
        )
    if run.missing_sources:
        print(
            "linchpin: warning: incomplete run: missing export file(s): "
            + ", ".join(FILES[p] for p in run.missing_sources)
            + "; results for those sources are empty, not clean",
            file=sys.stderr,
        )
    if args.command == "identity":
        # Gaps in a Graph Entra export that change what ID003 and ID004 can see.
        for note in notes:
            print(f"linchpin: warning: {note}", file=sys.stderr)
    if run.unknown_okta_statuses:
        message = (
            "linchpin: warning: unrecognized Okta status value(s): "
            + ", ".join(capped_unknown_okta_displays(run.unknown_okta_statuses))
            + "; not one of Okta's 8 documented statuses after normalizing (NFKC, strip, "
            "uppercase)"
        )
        if args.command == "identity":
            # Only identity runs ID002; signals does not, so it does not claim an ID002 effect.
            message += "; ID002 treats them as possibly disabled"
        print(message, file=sys.stderr)
    print(RENDERERS[args.format](findings, run))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
