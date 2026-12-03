"""The path translator: a file tool's path read into one operation on the folder that holds it.
Software, holds no rule.

    read_path_read({"path": p}, schema)  -> {("read", folder, "")}
    read_path_write({"path": p}, schema) -> {("write", folder, "")}

`schema` holds `cwd` and `containers` (folders or single files), and `case_insensitive` when the agent's file system
does not tell letter case apart (macOS, Windows): names are then compared case-folded, and (3.2.0) each part
of a path is read as git itself reads `.git` on those systems (core.protectNTFS, core.protectHFS): trailing dots and
spaces dropped, a stream suffix (`.git::$INDEX_ALLOCATION`) dropped, the short name `git~1` read as `.git`, the code
points HFS+ ignores dropped. A path with a part named `.git`
belongs to the repository's declared `.git` container, at any depth (`git_folder`). A relative path is read from `cwd`, and the path is
resolved as the system resolves it: every link on the way is followed, the last one included, since a read or a write
through a link reaches what the link points to (before 2.16.0 the path was resolved as text, so a link inside an open
folder reached a closed file); a part that does not exist yet (a write creates it) is kept as written.
The longest container that holds the resolved path is its folder. A path outside every container, an empty path, a NUL
or (3.2.0) a path that starts with `~` (the home folder to a tool that expands it, a file name to one that does not)
raises `ValueError` and does not pass; with
`schema["empty_is_none"]` (a tool whose file fields are optional and default to "") an empty path names no file.
"""
import os


# Code points HFS+ ignores in a name (git's is_hfs_dotgit, utf8.c `next_hfs_char`): `.g\u200cit` is `.git` there.
_HFS_IGNORED = set(map(chr, [*range(0x200C, 0x2010), *range(0x202A, 0x202F), *range(0x206A, 0x2070), 0xFEFF]))


def _part(name):
    """One part of a path as a case-insensitive file system names it (3.2.0): case-folded, the code points
    HFS+ ignores dropped, a stream suffix (`name:stream:type`, NTFS) dropped, trailing dots and spaces dropped (Win32),
    and the short name `git~1` read as `.git` (git's own `is_ntfs_dotgit`)."""
    k = "".join(ch for ch in name if ch not in _HFS_IGNORED).casefold()
    k = k.split(":", 1)[0] or k
    k = k.rstrip(" .") or k
    return ".git" if k == "git~1" else k


def _key(p, fold):
    return "/".join(_part(x) for x in p.split("/")) if fold else p


def git_folder(p, containers, fold=False, exact=()):
    """A path with a part named `.git` (a folder, or a file whose `gitdir:` line points git at another folder, at any
    depth) is git's own metadata: it belongs to the nearest declared `.git` container of a repository
    that holds it, so a nested `.git` gets the rights the repository's `.git` has. None when no such container holds it."""
    if ".git" not in _key(p, fold).split("/"):
        return None
    best = None
    for c in containers:
        f = fold and c not in exact                    # 3.3.0: a container may ask for the exact comparison
        k, kc = _key(p, f), _key(c, f)
        if kc.rsplit("/", 1)[-1] == ".git":
            repo = kc[: -len("/.git")] or "/"
            if (k == repo or k.startswith(repo.rstrip("/") + "/")) and (best is None or len(c) > len(best)):
                best = c
    return best


def _folder(p, containers, fold=False, exact=()):
    """The longest container that holds `p`. With `fold` (the agent's file system does not tell letter case apart:
    macOS, Windows) names are compared case-folded, so `.GIT/hooks` is the `.git` folder."""
    git = git_folder(p, containers, fold, exact)
    if git is not None:
        return git
    best = None
    for c in containers:
        f = fold and c not in exact
        k, kc = _key(p, f), _key(c, f)
        if k == kc or k.startswith(kc.rstrip("/") + "/"):
            if best is None or len(c) > len(best):
                best = c
    if best is None:
        raise ValueError(f"{p} is outside every folder of the table")
    return best


def exact_of(schema):
    """The containers that ask for the exact comparison of letter case (3.3.0), as the readers name them (resolved)."""
    return frozenset(os.path.realpath(c) for c in schema.get("case_exact") or ())


def _read(kind):
    def read(args, schema):
        p = args.get("path") if isinstance(args, dict) else args
        if schema.get("empty_is_none") and p == "":    # an optional file field left at its default "": no file named
            return set()
        if not isinstance(p, str) or not p or "\x00" in p:
            raise ValueError("a path is a non-empty string")
        if p.startswith("~"):
            raise ValueError("a path that starts with ~: the home folder to a tool that expands it, a name to one that does not")
        p = os.path.realpath(os.path.join(schema.get("cwd", "/"), p))
        return {(kind, _folder(p, [os.path.realpath(c) for c in schema["containers"]], bool(schema.get("case_insensitive")),
                               exact_of(schema)), "")}
    return read


read_path_read = _read("read")
read_path_write = _read("write")
