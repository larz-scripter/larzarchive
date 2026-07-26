# Changelog

## 0.1.0
First release. Pure Python (stdlib), zero dependencies.
- create(archive, source): zip / tar / tar.gz / tar.bz2 / tar.xz from a dir, file,
  or iterable of paths / (path, arcname) pairs; format auto-detected.
- listing(archive); extract(archive, dest, safe=True).
- Safe extraction: rejects members escaping dest (zip-slip / tar traversal,
  absolute paths) with UnsafeArchive; skips non-regular tar members (symlinks/
  devices). safe=False escape hatch. 7 tests incl. zip-slip + tar-slip.
