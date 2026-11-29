#!/usr/bin/env python3
"""Keep the zip < 9 audit ignores honest (zip 2.4.2 via citrate-storage).

cargo-audit.yml ignores RUSTSEC-2026-0367, -0368, -0369, -0429 (owner renewal
2026-11-29, EXPIRES 2027-01-31) and RUSTSEC-2026-0545, -0548 (EXPIRES
2027-01-31). The reason is one copy of zip 2.4.2 that only citrate-storage
uses, at the pinned citrate-chain rev f9f6257b: citrate-storage opens the
Windows IPFS release archive through ZipArchive::by_index and copies one
entry, with no extract(), no ZipStreamReader and no password.

This check fails CI when that reason stops being true:

1. Cargo.lock has a zip below 9.0.5 other than 2.4.2 (a new old copy:
   upgrade it, never widen the acceptance);
2. anything but citrate-storage depends on a zip below 9.0.5 (a new user
   of the old copy, whose use of zip nobody has checked);
3. no zip below 9.0.5 is left (the acceptance is stale: delete the ignores
   and this check);
4. today is after EXPIRES (decide again; do not renew by reflex).

The real fix is the citrate-chain re-pin past f9f6257b (citrate-chain main
carries zip 9.0.5 in citrate-storage: zip 9, deflate only), tracked as #36.

Usage: check_zip_acceptance.py [--lock Cargo.lock] [--self-test]
"""
import argparse
import sys
import tomllib
from datetime import date, timedelta
from pathlib import Path

ADVISORIES = ("RUSTSEC-2026-0367", "RUSTSEC-2026-0368", "RUSTSEC-2026-0369",
              "RUSTSEC-2026-0429", "RUSTSEC-2026-0545", "RUSTSEC-2026-0548")
EXPIRES = date(2027, 1, 31)
FIXED = (9, 0, 5)  # the highest fixed-in across the six advisories (0548)
ACCEPTED = "2.4.2"
USERS = {"citrate-storage"}


def vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split("+")[0].split("-")[0].split(".")[:3])


def check(lock: dict, today: date) -> list[str]:
    pkgs = lock.get("package", [])
    errors = []
    if today > EXPIRES:
        errors.append(f"the zip ignores ({', '.join(ADVISORIES)}) expired on {EXPIRES}: decide again")
    old = sorted({p["version"] for p in pkgs if p.get("name") == "zip" and vtuple(p["version"]) < FIXED})
    if not old:
        errors.append("no zip below 9.0.5 in Cargo.lock: the zip ignores are stale, "
                      "remove them from audit.toml and cargo-audit.yml, and this check")
        return errors
    for v in old:
        if v != ACCEPTED:
            errors.append(f"zip {v} is below 9.0.5 and is not the accepted {ACCEPTED}: upgrade it")
    for p in pkgs:
        for dep in p.get("dependencies", []):
            parts = dep.split()
            if parts[0] != "zip":
                continue
            # A dependency names its version only when the lock holds more than one zip.
            if len(parts) > 1:
                ver = parts[1]
            else:
                ver = next(q["version"] for q in pkgs if q.get("name") == "zip")
            if vtuple(ver) < FIXED and p["name"] not in USERS:
                errors.append(f"{p['name']} {p['version']} depends on zip {ver}: "
                              f"only {sorted(USERS)} is accepted on a zip below 9.0.5")
    return errors


def _lock(*rows: tuple[str, str, list[str]]) -> dict:
    return {"package": [{"name": n, "version": v, "dependencies": d} for n, v, d in rows]}


def self_test() -> int:
    ok_day = EXPIRES - timedelta(days=30)
    base = [("zip", "2.4.2", []), ("zip", "9.4.1", []),
            ("citrate-storage", "0.4.0", ["zip 2.4.2"]), ("calamine", "0.38.0", ["zip 9.4.1"])]
    cases = [
        ("today's lock", _lock(*base), ok_day, 0),
        ("last day of the window", _lock(*base), EXPIRES, 0),
        ("expired", _lock(*base), EXPIRES + timedelta(days=1), 1),
        ("stale: only zip 9", _lock(("zip", "9.4.1", []), ("calamine", "0.38.0", ["zip"])), ok_day, 1),
        ("another old copy", _lock(*base, ("zip", "1.1.4", []), ("x", "1.0.0", ["zip 1.1.4"])), ok_day, 2),
        ("new user of 2.4.2", _lock(*base, ("other", "0.1.0", ["zip 2.4.2"])), ok_day, 1),
        ("single zip, unversioned dep", _lock(("zip", "2.4.2", []), ("citrate-storage", "0.4.0", ["zip"])), ok_day, 0),
        ("single zip, wrong user", _lock(("zip", "2.4.2", []), ("other", "0.1.0", ["zip"])), ok_day, 1),
        ("9.0.4 is still old", _lock(("zip", "9.0.4", []), ("citrate-storage", "0.4.0", ["zip"])), ok_day, 1),
    ]
    failed = 0
    for name, lock, today, want in cases:
        got = len(check(lock, today))
        if got != want:
            failed += 1
            print(f"self-test FAIL: {name}: {got} error(s), want {want}")
    if failed:
        return 1
    print(f"self-test: {len(cases)} cases pass")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", default="Cargo.lock")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    lock = tomllib.loads(Path(args.lock).read_text())
    errors = check(lock, date.today())
    for e in errors:
        print(f"zip acceptance: {e}")
    if errors:
        return 1
    print(f"zip acceptance: only zip {ACCEPTED}, only via citrate-storage; ignores expire {EXPIRES} (#36)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
