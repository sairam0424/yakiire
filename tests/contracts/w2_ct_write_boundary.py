"""The child of CT-15: run commands under an audit hook that notes writes and program starts.

Run as `python -I -B w2_ct_write_boundary.py SPEC`, SPEC being a JSON file
`{"root": folder, "commands": [[arg, ...], ...]}`. It prints one JSON object: for each command its
exit code, the kind of an exception that is no exit, what it added, changed or removed below
`root`, and every path outside `root` that it opened for writing, made, moved or removed, a name
relative to a folder handle included (what a started program writes there is not seen); and
for each started program its name and only the four variables CT-15 judges. No other variable of
any environment is read out, kept or printed.
"""

import fcntl
import json
import os
import sys
from pathlib import Path
from typing import Any, Final

PINNED: Final = ("HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "GIT_TERMINAL_PROMPT")
_WRITE_FLAGS: Final = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
# event -> (the written path, its folder handle or None) by their places among the arguments
_CHANGES: Final = {
    "os.mkdir": ((0, 2),),
    "os.remove": ((0, 1),),
    "os.rmdir": ((0, 1),),
    "os.truncate": ((0, None),),
    "os.rename": ((0, 2), (1, 3)),
    "os.link": ((1, 3),),
    "os.symlink": ((1, 2),),
}
_OTHER_STARTS: Final = frozenset({"os.system", "os.exec", "os.spawn", "os.posix_spawn"})


def _snapshot(root: str) -> dict[str, object]:
    """Every entry below `root`: a file by its size and write time, a folder by its presence."""
    found: dict[str, object] = {}
    for folder, folders, files in os.walk(root):
        for name in folders:
            found[os.path.join(folder, name)] = "folder"
        for name in files:
            path = os.path.join(folder, name)
            status = os.lstat(path)
            found[path] = (status.st_size, status.st_mtime_ns)
    return found


def _folder_of(handle: int) -> str:
    """The path of the open folder `handle`, as macOS and Linux tell it."""
    if sys.platform == "darwin":
        return os.fsdecode(fcntl.fcntl(handle, fcntl.F_GETPATH, bytes(1024)).split(b"\0")[0])
    return os.readlink(f"/proc/self/fd/{handle}")


def main(spec_path: str) -> None:
    spec = json.loads(Path(spec_path).read_text(encoding="utf-8"))
    root, commands = spec["root"], spec["commands"]
    writes: list[str] = []
    starts: list[dict[str, object]] = []

    def note(path: object, handle: object = None) -> None:
        if isinstance(path, str | bytes | os.PathLike):
            name = os.fsdecode(path)
            if isinstance(handle, int) and handle >= 0:
                name = os.path.join(_folder_of(handle), name)
            # a relative name with no handle is one from the working folder
            writes.append(os.path.normpath(os.path.join(os.getcwd(), name)))

    def hook(event: str, args: tuple[object, ...]) -> None:
        if event == "open":
            flags = args[2]
            if isinstance(flags, int) and flags & _WRITE_FLAGS:
                note(args[0])
        elif event in _CHANGES:
            for path, handle in _CHANGES[event]:
                note(args[path], None if handle is None else args[handle])
        elif event == "subprocess.Popen":
            argv, env = args[1], args[3]
            source: Any = os.environ if env is None else env
            program = os.path.basename(str(argv[0])) if isinstance(argv, list | tuple) else "?"
            starts.append({"program": program, "env": {n: source.get(n) for n in PINNED}})
        elif event in _OTHER_STARTS:
            starts.append({"program": event, "env": {}})

    real_open = os.open

    def watched_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        # The "open" event does not say which folder a relative name belongs to.
        if dir_fd is not None and flags & _WRITE_FLAGS:
            note(path, dir_fd)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    os.open = watched_open
    os.supports_dir_fd.add(watched_open)
    sys.addaudithook(hook)  # before the package is imported
    from typer.testing import CliRunner

    from yakiire.cli import app

    runs = []
    for args in commands:
        first, before = len(writes), _snapshot(root)
        result = CliRunner().invoke(app, args)
        crashed = result.exception is not None and not isinstance(result.exception, SystemExit)
        after = _snapshot(root)
        outside = [
            path
            for path in writes[first:]
            if path != os.devnull and not Path(path).is_relative_to(root)
        ]
        runs.append(
            {
                "args": args,
                "exit": result.exit_code,
                "crash": type(result.exception).__name__ if crashed else None,
                "changed": sorted(
                    path for path in {*before, *after} if before.get(path) != after.get(path)
                ),
                "outside": outside,
                "stderr": result.stderr[-300:],
            }
        )
    print(json.dumps({"runs": runs, "starts": starts}))


if __name__ == "__main__":
    main(sys.argv[1])
