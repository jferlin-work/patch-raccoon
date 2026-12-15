"""Owner-only reads for grouped approvals and evidence."""
import os
from pathlib import Path
import stat

from patchqueue.inputs import InputError, read_json
from ..private_files import private_directory


def private_read(path):
    root = private_directory(create=False).resolve()
    path = Path(path)
    if path.is_symlink() or path.resolve() == root or not path.resolve().is_relative_to(root):
        raise InputError("Use an owner-only path below the current private directory.")
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or (os.name == "posix" and
                                         (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
        raise InputError("Use an owner-only local file.")
    return read_json(path)
