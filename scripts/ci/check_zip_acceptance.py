#!/usr/bin/env python3
"""Keep the zip < 9 audit ignores honest (zip 2.4.2 via citrate-storage).

cargo-audit.yml ignores RUSTSEC-2026-0367, -0368, -0369, -0429 (owner renewal
2026-11-29, EXPIRES 2027-01-31) and RUSTSEC-2026-0545, -0548 (EXPIRES
2027-01-31). The reason is one copy of zip 2.4.2 that only citrate-storage
uses, at the pinned citrate-chain rev f9f6257b: citrate-storage opens the
Windows IPFS release archive through ZipArchive::by_index and copies one
entry, with no extract(), no ZipStreamReader and no password.

This check fails CI when that reason stops being true:

1. Cargo.lock has a zip entry below 9.0.5 other than the one zip 2.4.2
   from crates.io (entries are counted, so a second 2.4.2 from a fork or
   another registry fails too: upgrade it, never widen the acceptance);
2. anything but citrate-storage at chain rev f9f6257b (matched on the lock
   source, not the name) depends on a zip below 9.0.5: a new user, or the
   same crate at another rev, whose use of zip nobody has read;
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
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
ACCEPTED = ("2.4.2", CRATES_IO)
CHAIN_REV = "f9f6257b2dcde21149fe9c09236231ccfc32da68"
# The one user whose zip use was read (ipfs/daemon.rs at this rev). A re-pin of the
# chain crates changes this source, so the guard fails until someone reads it again.
USERS = {("citrate-storage",
          f"git+https://github.com/CitrateNetwork/citrate-chain?rev={CHAIN_REV}#{CHAIN_REV}")}


def vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split("+")[0].split("-")[0].split(".")[:3])


def resolve(dep: str, zips: list[dict]) -> list[dict]:
    """The zip lock entries a dependency string ("zip", "zip 2.4.2", "zip 2.4.2 (src)") names."""
    parts = dep.split(maxsplit=2)
    found = zips
    if len(parts) > 1:
        found = [z for z in found if z["version"] == parts[1]]
    if len(parts) > 2:
        found = [z for z in found if f"({z.get('source', '')})" == parts[2]]
    return found


def check(lock: dict, today: date) -> list[str]:
    pkgs = lock.get("package", [])
    errors = []
    if today > EXPIRES:
        errors.append(f"the zip ignores ({', '.join(ADVISORIES)}) expired on {EXPIRES}: decide again")
    zips = [p for p in pkgs if p.get("name") == "zip"]
    old = [z for z in zips if vtuple(z["version"]) < FIXED]
    if not old:
        errors.append("no zip below 9.0.5 in Cargo.lock: the zip ignores are stale, "
                      "remove them from audit.toml and cargo-audit.yml, and this check")
        return errors
    # Count lock entries, not version strings: a second 2.4.2 from a fork must not merge into ours.
    if len(old) != 1:
        errors.append(f"{len(old)} zip entries below 9.0.5 in Cargo.lock; exactly one "
                      f"(zip {ACCEPTED[0]} from crates.io) is accepted")
    for z in old:
        if (z["version"], z.get("source", "")) != ACCEPTED:
            errors.append(f"zip {z['version']} from {z.get('source', '(path)')} is below 9.0.5 and "
                          f"is not the accepted zip {ACCEPTED[0]} from crates.io: upgrade it")
    for p in pkgs:
        for dep in p.get("dependencies", []):
            if dep.split()[0] != "zip":
                continue
            targets = resolve(dep, zips)
            if not targets:
                errors.append(f"{p['name']} {p['version']} names {dep!r}, which matches no zip in Cargo.lock")
                continue
            if any(vtuple(z["version"]) < FIXED for z in targets) and (p["name"], p.get("source", "")) not in USERS:
                errors.append(f"{p['name']} {p['version']} ({p.get('source', 'path')}) depends on {dep!r}, "
                              f"below 9.0.5: only citrate-storage at chain rev {CHAIN_REV[:8]} is accepted")
    return errors


STORAGE = ("citrate-storage", "0.4.0", next(iter(USERS))[1])


def _lock(*rows: tuple) -> dict:
    out = []
    for r in rows:
        name, version, deps = r[0], r[1], r[2]
        pkg = {"name": name, "version": version, "dependencies": deps}
        src = r[3] if len(r) > 3 else (CRATES_IO if name == "zip" else None)
        if src:
            pkg["source"] = src
        out.append(pkg)
    return {"package": out}


def self_test() -> int:
    ok_day = EXPIRES - timedelta(days=30)
    fork = "git+https://github.com/someone/zip2?rev=abc#abc"
    other_rev = "git+https://github.com/CitrateNetwork/citrate-chain?rev=02aa3f89#02aa3f89"
    storage = (STORAGE[0], STORAGE[1], ["zip 2.4.2"], STORAGE[2])
    base = [("zip", "2.4.2", []), ("zip", "9.4.1", []), storage, ("calamine", "0.38.0", ["zip 9.4.1"])]
    cases = [
        ("today's lock", _lock(*base), ok_day, 0),
        ("last day of the window", _lock(*base), EXPIRES, 0),
        ("expired", _lock(*base), EXPIRES + timedelta(days=1), 1),
        ("stale: only zip 9", _lock(("zip", "9.4.1", []), ("calamine", "0.38.0", ["zip"])), ok_day, 1),
        ("another old version", _lock(*base, ("zip", "1.1.4", []), ("x", "1.0.0", ["zip 1.1.4"])), ok_day, 3),
        ("new user of 2.4.2", _lock(*base, ("other", "0.1.0", ["zip 2.4.2"])), ok_day, 1),
        ("single zip, unversioned dep", _lock(("zip", "2.4.2", []), (*STORAGE[:2], ["zip"], STORAGE[2])), ok_day, 0),
        ("single zip, wrong user", _lock(("zip", "2.4.2", []), ("other", "0.1.0", ["zip"])), ok_day, 1),
        ("9.0.4 is still old", _lock(("zip", "9.0.4", []), (*STORAGE[:2], ["zip"], STORAGE[2])), ok_day, 1),
        ("a second 2.4.2 from a git fork",
         _lock(("zip", "2.4.2", []), ("zip", "2.4.2", [], fork), ("zip", "9.4.1", []),
               (*STORAGE[:2], [f"zip 2.4.2 (registry+{CRATES_IO[9:]})"], STORAGE[2]),
               ("y", "0.1.0", [f"zip 2.4.2 ({fork})"])), ok_day, 3),
        ("the only 2.4.2 is a fork", _lock(("zip", "2.4.2", [], fork), (*STORAGE[:2], ["zip"], STORAGE[2])), ok_day, 1),
        ("citrate-storage at another chain rev", _lock(("zip", "2.4.2", []), ("citrate-storage", "0.4.0", ["zip"], other_rev)), ok_day, 1),
        ("a path citrate-storage", _lock(("zip", "2.4.2", []), ("citrate-storage", "0.4.0", ["zip"])), ok_day, 1),
        ("a dependency that matches no zip", _lock(*base, ("z", "0.1.0", ["zip 3.0.0"])), ok_day, 1),
    ]
    failed = 0
    for name, lock, today, want in cases:
        got = check(lock, today)
        if len(got) != want:
            failed += 1
            print(f"self-test FAIL: {name}: {len(got)} error(s), want {want}: {got}")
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
    print(f"zip acceptance: one zip {ACCEPTED[0]} (crates.io), used only by citrate-storage at chain "
          f"{CHAIN_REV[:8]}; ignores expire {EXPIRES} (#36)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
