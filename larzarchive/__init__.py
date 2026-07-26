"""larzarchive - zip/tar with safe (zip-slip-proof) extraction. Zero deps.

    from larzarchive import create, extract, listing
    create("out.zip", "folder"); extract("out.zip", "dest/")

Part of the Larz stack - https://github.com/larz-scripter/larzarchive
"""

from .archive import ArchiveError, UnsafeArchive, create, extract, listing

__version__ = "0.1.0"
__all__ = ["create", "extract", "listing", "ArchiveError", "UnsafeArchive",
           "__version__"]
