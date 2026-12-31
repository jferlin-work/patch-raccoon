"""Local storage shared by the checkout starter and its connection wizard."""

from contextlib import contextmanager
import os
import stat
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory

from patchqueue.inputs import InputError


def private_directory(*, create):
    # SQLite opens the database and its sidecars by name. A private child
    # alone cannot protect its entry in a shared, renameable parent.
    if os.name == "posix":
        parent = os.stat(".")
        if parent.st_uid not in (0, os.geteuid()) or (
            parent.st_mode & 0o022 and not parent.st_mode & stat.S_ISVTX
        ):
            raise InputError("Use an owner-controlled working directory for private state.")
    root = Path("private")
    if root.is_symlink():
        raise InputError("private is a symbolic link. Use local private storage.")
    if create:
        root.mkdir(mode=0o700, exist_ok=True)
    info = root.stat()
    if not root.is_dir() or (os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o022)):
        raise InputError("private must be a directory owned by you and writable only by you.")
    return root


def save_new(name, write):
    root = private_directory(create=True)
    path = root / name
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=root, delete=False) as stream:
            temporary = Path(stream.name)
            write(stream)
        os.link(temporary, path)  # Publish a complete file without replacing an earlier result.
    except FileExistsError:
        raise InputError("That private output already exists. Choose a new name.") from None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return path


@contextmanager
def staged_run():
    previous_mask = os.umask(0o077)
    try:
        root = private_directory(create=True)
        with TemporaryDirectory(dir=root, prefix=".start-") as stage:
            run = Path(stage) / "result"
            run.mkdir(mode=0o700)
            destination = root / Path(stage).name.replace(".start-", "run-", 1)
            yield run, destination
            run.rename(destination)
    finally:
        os.umask(previous_mask)
