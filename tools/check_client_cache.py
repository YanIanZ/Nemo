"""Read-only preflight for the c_items tilesheet fallback seen in macOS QA."""
import argparse
from pathlib import Path
import re
import struct


def catalog(path):
    with path.open("rb") as source:
        data = source.read(8 * 1024 * 1024 + 1)
    if not 6 <= len(data) <= 8 * 1024 * 1024:
        raise ValueError("catalog outside Kelp QA size bounds")
    return data


def required_sheets(data):
    # Look only for the observed family of length-prefixed asset basenames.
    # Matching arbitrary substrings also picks up suffixes of unrelated names.
    return {m[0].decode("ascii") for m in re.finditer(rb"c_items[0-9]{1,6}(?:_icon)?\.rttex", data)
            if m.start() >= 2 and data[m.start()-2:m.start()] == struct.pack("<H", len(m[0]))}


def check(app, cache, server):
    data = catalog(server)
    if catalog(cache / "items.dat") != data:
        raise ValueError("client and Kelp catalogs differ")
    version, count = struct.unpack_from("<HI", data)
    names = required_sheets(data)
    if not names:
        raise ValueError("no recognized c_items records, cannot verify this catalog")
    roots = (app / "Contents/Resources/game", cache / "game")
    missing = sorted(name for name in names if not any(
        (folder / name).is_file() and (folder / name).stat().st_size > 0 for folder in roots))
    if missing:
        raise ValueError("missing tilesheets " + ", ".join(missing))
    return version, count, len(names)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("app", "cache", "server_catalog"):
        parser.add_argument(field, type=Path)
    args = parser.parse_args()
    try:
        version, count, found = check(args.app, args.cache, args.server_catalog)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f"Matching catalog v{version}, {count} entries, {found} c_items sheets present")
