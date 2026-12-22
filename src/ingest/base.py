"""Normalized source records shared by both importers."""

import hashlib
import json
import subprocess
from pathlib import Path


def digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()


def provenance(path, source, edition, url=""):
    path = Path(path).absolute()
    content_hash = hashlib.sha256(path.read_bytes()).hexdigest()
    revision = content_hash
    relative = path.name
    try:

        def git(*args):
            return subprocess.check_output(
                ["git", "-C", str(path.parent), *args],
                stderr=subprocess.DEVNULL,
                text=True,
            ).strip()

        base = Path(git("rev-parse", "--show-toplevel"))
        relative = str(path.relative_to(base))
        git("ls-files", "--error-unmatch", "--", path.name)
        if not git("status", "--porcelain", "--", path.name):
            revision = git("rev-parse", "HEAD")
    except (OSError, subprocess.CalledProcessError, ValueError):
        pass
    link = ""
    if url and revision != content_hash and base.name == url.rsplit("/", 1)[-1]:
        link = f"{url}/blob/{revision}/{relative}"
    return dict(
        source=source,
        edition=edition,
        path=relative,
        revision=revision,
        checksum=content_hash,
        source_url=link,
    )


def edge(kind, start, end, meta, locator, **props):
    return dict(
        type=kind,
        start=start,
        end=end,
        locator=locator,
        id=digest([kind, start, end, locator]),
        **meta,
        **props,
    )
