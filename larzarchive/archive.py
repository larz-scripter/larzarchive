"""Create and extract zip/tar archives - with safe extraction by default.

Extracting an untrusted archive is a classic vulnerability: a member named
``../../etc/cron.d/x`` or an absolute path escapes the destination directory
("Zip Slip"). larzarchive refuses those by resolving every member's real path and
checking it stays inside the target - and it skips symlink/device members in tars.
A clean create/extract/list API over the standard library, auto-detecting format.

    from larzarchive import create, extract, listing

    create("bundle.zip", "myfolder")
    create("bundle.tar.gz", ["a.txt", "b.txt"])
    extract("bundle.zip", "out/")        # raises UnsafeArchive on a malicious member
    listing("bundle.zip")
"""

import os
import shutil
import tarfile
import zipfile


class ArchiveError(Exception):
    """Bad archive or unknown format."""


class UnsafeArchive(ArchiveError):
    """A member would extract outside the destination (path traversal)."""


def _detect(path):
    p = path.lower()
    if p.endswith(".zip"):
        return ("zip", None)
    if p.endswith((".tar.gz", ".tgz")):
        return ("tar", "gz")
    if p.endswith((".tar.bz2", ".tbz2", ".tbz")):
        return ("tar", "bz2")
    if p.endswith(".tar.xz"):
        return ("tar", "xz")
    if p.endswith(".tar"):
        return ("tar", "")
    raise ArchiveError("cannot detect archive format for %r" % path)


def _collect(source):
    """Yield (full_path, arcname) pairs for a dir, a file, or an iterable."""
    if isinstance(source, str) and os.path.isdir(source):
        base = os.path.dirname(os.path.abspath(source.rstrip(os.sep)))
        for root, _dirs, files in os.walk(source):
            for name in files:
                full = os.path.join(root, name)
                yield full, os.path.relpath(full, base)
    elif isinstance(source, str):
        yield source, os.path.basename(source)
    else:
        for item in source:
            if isinstance(item, (tuple, list)):
                yield item[0], item[1]
            else:
                yield item, os.path.basename(item)


def _safe_target(dest, name):
    dest_real = os.path.realpath(dest)
    target = os.path.realpath(os.path.join(dest, name))
    if target != dest_real and not target.startswith(dest_real + os.sep):
        raise UnsafeArchive("refusing unsafe path in archive: %r" % name)
    return target


# -- create ----------------------------------------------------------------

def create(archive, source, format=None):
    """Create ``archive`` from ``source`` (a directory, a file, or an iterable of
    paths / (path, arcname) pairs). Format is detected from the extension."""
    kind, comp = format if format else _detect(archive)
    members = list(_collect(source))
    if kind == "zip":
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
            for full, arc in members:
                zf.write(full, arc)
    else:
        mode = "w:" + comp if comp else "w"
        with tarfile.open(archive, mode) as tf:
            for full, arc in members:
                tf.add(full, arcname=arc, recursive=False)
    return archive


# -- list ------------------------------------------------------------------

def listing(archive, format=None):
    """The member names in ``archive``."""
    kind, _ = format if format else _detect(archive)
    if kind == "zip":
        with zipfile.ZipFile(archive) as zf:
            return zf.namelist()
    with tarfile.open(archive, "r:*") as tf:
        return tf.getnames()


# -- extract ---------------------------------------------------------------

def extract(archive, dest=".", format=None, safe=True):
    """Extract ``archive`` into ``dest``. With ``safe=True`` (default), any member
    that would escape ``dest`` raises :class:`UnsafeArchive`, and non-regular tar
    members (symlinks/devices) are skipped. Returns the list of extracted paths."""
    kind, _ = format if format else _detect(archive)
    os.makedirs(dest, exist_ok=True)
    extracted = []
    if kind == "zip":
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                name = info.filename
                if safe:
                    target = _safe_target(dest, name)
                else:
                    target = os.path.join(dest, name)
                if name.endswith("/"):
                    os.makedirs(target, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
                with zf.open(info) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out)
                extracted.append(target)
    else:
        with tarfile.open(archive, "r:*") as tf:
            for member in tf.getmembers():
                if safe and not (member.isfile() or member.isdir()):
                    continue                     # skip symlink/hardlink/device
                target = _safe_target(dest, member.name) if safe \
                    else os.path.join(dest, member.name)
                if member.isdir():
                    os.makedirs(target, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    continue
                with src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out)
                extracted.append(target)
    return extracted
