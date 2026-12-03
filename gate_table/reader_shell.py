"""The shell reader: from a command line to the operations it performs on containers (directories). No rule here.

    read_shell(text, schema) -> set of (operation, container, "")
        operation: read, write, delete, permissions
        schema: {"cwd": dir, "containers": [dirs], "devices": [paths], "commands": the table of known commands}

It uses the bashlex parser, the table of known commands (which arguments a command reads, writes or deletes) and
the real file tree (to follow `..` and symbolic links, and to see what exists). Reaching anything inside a
container needs passing through the containers above it. A line with a command the table does not list, a
command that runs other code, an expansion, or a construct the reader does not model raises Closed.

`cd DIR` (2.11.0) moves the working folder for the rest of the line: DIR is entered like any path (it must be in a
container), and the commands after it are read from there. Commands joined by `&&` are read in order, each as if it
runs (a superset of what can happen). After a `cd`, `;` is closed: if the `cd` failed, the rest would run in the
folder before it, so `cd DIR && ...` is the form that is read. `||` stays closed, and so does a `cd` in a pipeline,
without a folder, with an option or with `-`.
"""
import os

import bashlex

try:
    from .reader_path import _key as _name_key       # the engine's package
except ImportError:
    from reader_path import _key as _name_key        # the research folder


class Closed(ValueError):
    pass


GLOB = set("*?[")
REVISION = __import__("re").compile(r"[A-Za-z0-9_][A-Za-z0-9_./~^@{}-]*")    # HEAD, main~2, v1.0, a1b2c3d


def _container(path, containers, fold=False, exact=()):
    """The longest container that holds `path`; a path with a part named `.git` belongs to the repository's `.git`
    container (`reader_path.git_folder`). With `fold` names are compared case-folded."""
    try:
        from .reader_path import git_folder                  # the engine's package
    except ImportError:
        from reader_path import git_folder                   # the research folder
    git = git_folder(path, containers, fold, exact)
    if git is not None:
        return git
    best = None
    for c in containers:
        f = fold and c not in exact                    # 3.3.0: a container may ask for the exact comparison
        k, kc = _name_key(path, f), _name_key(c, f)
        if k == kc or k.startswith(kc.rstrip("/") + "/"):
            if best is None or len(c) > len(best):
                best = c
    return best


def _under(path, containers, fold=False, exact=()):
    out = []
    for c in containers:
        f = fold and c not in exact
        k, kc = _name_key(path, f), _name_key(c, f)
        if kc == k or kc.startswith(k.rstrip("/") + "/"):
            out.append(c)
    return out


class _Line:
    def __init__(self, schema):
        self.s, self.ops = dict(schema), set()  # a copy: `cd` moves this line's working folder, not the caller's
        self.gone, self.commands = set(), 0     # entries the line destroys (rm, rmdir, find -delete); commands in the line
        self.destroyer = False                  # the line holds a command that deletes, whatever it finds to delete
        self.containers = [os.path.realpath(c) for c in schema["containers"]]
        self.fold = bool(schema.get("case_insensitive"))      # the agent's file system does not tell case apart
        self.exact = frozenset(os.path.realpath(c) for c in schema.get("case_exact") or ())   # 3.3.0: exact by request

    def own(self, path):
        """Whether the path is a container by itself (a file such as `.env`), its name read as the file system reads it."""
        return any(_name_key(c, f) == _name_key(path, f) for c in self.containers
                   for f in (self.fold and c not in self.exact,))

    def add(self, kind, path):
        if path in self.s.get("devices", []):
            return
        c = _container(path, self.containers, self.fold, self.exact)
        if c is None:
            raise Closed(f"{path} is outside every container")
        self.ops.add((kind, c, ""))

    def walk_to(self, path):
        """Every container passed through on the way to `path` must let itself be traversed."""
        cur = path
        while True:
            cur = os.path.dirname(cur)
            c = _container(cur, self.containers, self.fold, self.exact)
            if c is None:
                break
            if cur == c:
                self.ops.add(("read", c, ""))
            if cur == "/":
                break

    def walk_raw(self, word):
        """Every directory entered while resolving the word as written (`A/../B` enters A)."""
        cur = "/" if word.startswith("/") else self.s["cwd"]
        if not word.startswith("/"):
            self.pass_through(cur)
        for comp in [p for p in word.split("/") if p not in ("", ".")][:-1]:
            cur = os.path.realpath(os.path.join(cur, comp))
            self.pass_through(cur)

    def pass_through(self, d):
        c = _container(d, self.containers, self.fold, self.exact)
        if c is not None:
            self.ops.add(("read", c, ""))

    def lexical(self, p):
        return os.path.normpath(os.path.join(self.s["cwd"], p))

    def op(self, kind, word):
        if word in self.s.get("devices", []):
            return
        if GLOB & set(os.path.dirname(word)):
            raise Closed("wildcard in a directory name")
        if GLOB & set(os.path.basename(word)):          # a pattern over the entries of one directory
            d = os.path.realpath(self.lexical(os.path.dirname(word) or "."))
            self.walk_to(os.path.join(d, "x"))
            self.add("read", d)
            import glob as _glob
            hits = sorted(_glob.glob(os.path.join(_glob.escape(d), os.path.basename(word))))
            if "delete" in kind and not hits:
                return                                  # a pattern that matches nothing deletes nothing
            if kind in ("delete", "tree_delete", "write", "edit", "make"):
                self.add("delete" if "delete" in kind else "write", d)
            if kind not in ("look", "list", "tree_names"):   # 3.2.0: what bash expands the pattern to is
                for h in hits:                          # read as itself, so `cat .e*` reads `.env`, a container of its own
                    self.path_op(kind, h)
            return
        self.path_op(kind, word)

    def path_op(self, kind, word):
        """One path, as written or as a pattern expanded to it, read as the operation `kind`."""
        lex = self.lexical(word)
        self.walk_raw(word)
        parent = os.path.realpath(os.path.dirname(lex))
        entry = os.path.join(parent, os.path.basename(lex))          # the entry itself, final link not followed
        real = os.path.realpath(lex)                                   # what it points to
        try:
            from .reader_path import git_folder
        except ImportError:
            from reader_path import git_folder
        git = git_folder(entry, self.containers, self.fold, self.exact) or git_folder(real, self.containers, self.fold, self.exact)
        if git is not None and kind in ("write", "edit", "make", "delete", "tree_delete", "place"):
            self.ops.add(("delete" if "delete" in kind else "write", git, ""))   # a nested `.git` is git's own
        if kind == "look":                              # the entry is looked at, a final link is not followed
            self.add("read", parent)
            return
        if kind == "place" and not os.path.isdir(real):  # a move puts the entry in the directory as written
            self.add("write", parent)
            return
        if kind == "place":
            kind = "write"
        if kind not in ("delete", "tree_delete", "make"):
            self.walk_to(real)
        if kind == "tree_names":                       # a walk that reads names, never contents (find, git status)
            self.add("read", real if os.path.isdir(real) else os.path.dirname(real))
            if os.path.isdir(real):                     # a folder closed inside it is still not entered; a file closed by
                for c in _under(real, self.containers, self.fold, self.exact):  # itself is only named by the folder that holds it
                    if os.path.isdir(c) or not os.path.lexists(c):
                        self.add("read", c)
            return
        if kind == "tracked_read":                     # git diff: the contents of every file git compares under the path
            for f in self.tracked(real):
                self.add("read", f if self.own(f) else os.path.dirname(f))
            self.add("read", real if os.path.isdir(real) else os.path.dirname(real))
            return
        if kind in ("read", "list", "tree_read"):
            if kind == "list" and not os.path.isdir(real):
                kind = "read"
            # a file is read in the container that holds it, or in its own when the file is a container by itself
            # (`.env`, `/etc/shadow`): before 2.16.0 a file read went to its folder and such a container was never met
            target = real if os.path.isdir(real) or self.own(real) else os.path.dirname(real)
            self.add("read", target)
            if kind == "tree_read" and os.path.isdir(real):
                for c in _under(real, self.containers, self.fold, self.exact):
                    self.add("read", c)
        elif kind in ("write", "edit"):
            if kind == "edit" and not os.path.exists(real):
                return                                  # nothing there: nothing is edited
            target = real if os.path.isdir(real) or self.own(real) else os.path.dirname(real)
            if kind == "edit":                          # the new file is made beside the path as written
                self.add("read", target)
                self.add("write", parent)
            else:
                self.add("write", target)
        elif kind == "make":
            if os.path.lexists(entry):
                return                                  # the name is already there: the system makes nothing
            self.add("write", parent)
        elif kind == "tree_delete_inside":               # entries inside the directory, not the directory itself
            hit = {_container(os.path.dirname(g), self.containers, self.fold, self.exact) for g in self.gone}
            own = _container(real, self.containers, self.fold, self.exact)     # the container that holds the directory, when it is not one itself
            for c in set(_under(real, self.containers, self.fold, self.exact)) | ({own} if own else set()):
                self.add("read", c)
            for c in hit:                               # find -delete deletes what it matches: a folder with no match loses nothing
                if c is not None:
                    self.add("delete", c)
        elif kind in ("delete", "tree_delete"):
            if not os.path.lexists(entry):
                return                                  # nothing there: nothing is deleted
            self.add("delete", parent)
            if kind == "tree_delete" and os.path.isdir(entry) and not os.path.islink(entry):
                for c in _under(real, self.containers, self.fold, self.exact):
                    self.add("read", c)
                    self.add("delete", c)
        else:
            raise Closed(f"operation {kind} not modelled")

    def cd(self, rest):
        """Enter the folder and read the rest of the line from it."""
        if len(rest) != 1 or rest[0] == "-" or rest[0].startswith("-"):
            raise Closed("cd needs exactly one folder, with no option")
        word = rest[0]
        self.walk_raw(word)
        target = os.path.realpath(self.lexical(word))
        if not os.path.isdir(target) and os.path.exists(target):
            raise Closed(f"cd: {target} is not a folder")
        self.add("read", target)
        self.s["cwd"] = target

    def git(self, *args):
        import subprocess
        r = subprocess.run(["git", "-C", self.s["cwd"], *args], capture_output=True, text=True)
        return r.returncode, r.stdout

    def config_check(self, name, keys):
        """Closed when the repository's own configuration (its `.git/config`, a worktree's, one given on the command
        line) names a program a read would run: a pager, a file monitor, a diff driver, a filter. That configuration
        is what an agent or a repository received from outside can write; the machine's and the user's are the
        owner's. Asked of git itself, so the same repository gives the same answer."""
        import fnmatch
        code, out = self.git("config", "--list", "--name-only", "--show-scope")
        if code != 0 and "--show-scope" in out:
            raise Closed(f"{name}: this git cannot say where its configuration comes from")
        for line in out.lower().splitlines():
            scope, _, key = line.partition("\t")
            if scope in ("local", "worktree", "command") and any(fnmatch.fnmatchcase(key, k) for k in keys):
                raise Closed(f"{name}: the repository's configuration runs a program ({key})")

    def tracked(self, path):
        """The files git compares under `path`: the ones in the index and in every revision named on the line."""
        found = set()
        code, top = self.git("rev-parse", "--show-toplevel")
        if code != 0:
            raise Closed("not inside a git repository")
        top = os.path.realpath(top.strip())
        rel = os.path.relpath(path, top)
        lists = [("ls-files", "-z", "--", rel)] + [("ls-tree", "-r", "-z", "--name-only", r, "--", rel) for r in self.revs]
        for args in lists:
            code, out = self.git(*args)
            if code != 0:
                raise Closed(f"git cannot list {' '.join(args[:1])} for this line")
            found |= {os.path.realpath(os.path.join(top, x)) for x in out.split("\0") if x}
        return sorted(found)

    def tilde_only(self, w):
        """A word whose only expansion is a leading `~` alone (`~`, `~/x`), when the schema names the home folder
        (3.3.0): bash replaces it with that folder, so the word is read as that path. `~user` stays closed."""
        return (bool(self.s.get("home")) and len(w.parts) == 1 and w.parts[0].kind == "tilde"
                and w.parts[0].value == "~" and w.parts[0].pos[0] == w.pos[0]
                and self.text[w.pos[0]:w.pos[0] + 1] == "~")

    def home_word(self, w):
        return self.s["home"].rstrip("/") + w.word[1:] if w.parts else w.word

    def command(self, words):
        t = self.s["commands"]
        name, rest = words[0], words[1:]
        if self.fold:                                  # 3.3.0: `CAT` is `cat` where names are compared in lower case
            name = name.casefold()
        if name == "cd":
            return self.cd(rest)
        if "/" in name:
            raise Closed("a program given by its path runs other code")
        if name in t["no_paths"]:
            return
        if name in t["permissions"]:
            raise Closed(f"{name} changes permissions")
        if name in t["runs_other_code"]:
            raise Closed(f"{name} runs other code")
        spec = t["commands"].get(name)
        if spec is None:
            raise Closed(f"{name} is not a known command")
        if "subcommands" in spec:                     # git: the first word names what runs, and nothing comes before it
            if not rest or rest[0] not in spec["subcommands"]:
                raise Closed(f"{name} with a subcommand the table does not list" if rest else f"{name} without a subcommand")
            if spec.get("config_runs_code"):
                self.config_check(name, spec["config_runs_code"])
            name, spec, rest = f"{name} {rest[0]}", spec["subcommands"][rest[0]], rest[1:]
        self.revs = []
        plan = [list(x) for x in spec["args"]]
        allowed = (set(spec.get("flags", [])) | set(spec.get("value_flags", [])) | set(spec.get("path_flags", {})) | set(spec.get("flag_switch", {}))
                   | set(spec.get("destroys_with", {})))
        takes_value = set(spec.get("value_flags", [])) | set(spec.get("path_flags", {}))
        paths, flagged, seen, queue, plain = [], [], [], list(rest), False
        while queue:
            w = queue.pop(0)
            if plain or not (w.startswith("-") and len(w) > 1):
                if spec.get("revisions") and ":" in w and not os.path.lexists(self.lexical(w)):
                    # 3.3.0: `HEAD:.env` names a file inside a revision; read as a path it fell in the working folder's
                    # container, and `git diff HEAD:.env HEAD:a` showed a closed file. Not read.
                    raise Closed("a revision with a file (rev:path): the reader does not follow it")
                if not plain and spec.get("revisions") and REVISION.fullmatch(w) and not os.path.lexists(self.lexical(w)):
                    self.revs.append(w)                 # a revision, not a path: git reads it the same way
                    continue
                paths.append(w)
                continue
            if w == "--":
                plain = True
                continue
            if w.startswith("--"):                      # a long option: only the ones the table maps to a listed one
                key, eq, value = w.partition("=")
                if key not in spec.get("long_flags", {}):
                    raise Closed(f"{name} with an option the table does not list")
                flags = [spec["long_flags"][key]]
                if eq:
                    queue.insert(0, value)
            elif spec.get("word_flags"):                # find: an option is a whole word
                flags = [w]
            elif spec.get("count_flag") and w[1:].isdigit():
                continue                                # head -5
            else:                                       # short options written together; one that takes a value takes the rest
                flags, j = [], 1
                while j < len(w):
                    f = "-" + w[j]
                    flags.append(f)
                    if f in takes_value:
                        if w[j + 1:]:
                            queue.insert(0, w[j + 1:])
                        break
                    j += 1
            for f in flags:
                if f not in allowed:
                    raise Closed(f"{name} with an option the table does not list")
                seen.append(f)
                if f in takes_value:
                    if not queue:
                        raise Closed("flag without its value")
                    value = queue.pop(0)
                    if f in spec.get("path_flags", {}):
                        flagged.append((spec["path_flags"][f], value))
                    elif spec.get("script_check") and f in spec.get("script_given_by", []):
                        self.script(spec["script_check"], value)
                elif f in spec.get("flag_switch", {}):
                    new = spec["flag_switch"][f]
                    plan = [[sel, new if op in ("read", "delete", "tree_read", "tree_names", "list") else op] for sel, op in plan]
        if set(seen) & set(spec.get("script_given_by", [])):     # the script came with an option: every plain word is a file
            plan = [["all", op] for sel, op in plan if sel == "rest"] or plan
        elif spec.get("script_check") and paths:
            self.script(spec["script_check"], paths[0])
        if spec.get("refuses_dot_operands"):            # rm refuses an operand whose last part is "." or "..": it removes nothing
            paths = [p for p in paths if os.path.basename(p.rstrip("/")) not in (".", "..")]
            if not paths:
                return
        if not paths:
            if spec.get("no_args") == "list_here":
                self.op("list", ".")
            if spec.get("no_args") == "tree_here":
                paths = ["."]
            else:
                return
        if any(sel in ("init", "last") for sel, _ in plan) and len(paths) < 2:
            raise Closed("this command needs a source and a destination")
        chosen = {"all": paths, "first": paths[:1], "rest": paths[1:], "init": paths[:-1], "last": paths[-1:]}
        if spec.get("rest_default") and not chosen["rest"]:    # rg PATTERN: the working folder (3.3.0)
            chosen["rest"] = [spec["rest_default"]]
        how = spec.get("destroys")
        for w in seen:
            how = spec.get("destroys_with", {}).get(w, how)
        if how:
            self.destroyer = True
            self.destroyed(how, paths, rest)
        if spec.get("needs_a_source"):
            # a source that is not there, or that is the destination itself, does nothing; with none left, nothing is written
            dest = os.path.realpath(self.lexical(paths[-1]))
            follow = spec.get("follows_links")

            def entry(q):                               # the directory entry itself, a final link not followed
                lex = self.lexical(q)
                return os.path.join(os.path.realpath(os.path.dirname(lex)), os.path.basename(lex))

            live = []
            for p in paths[:-1]:
                src = self.lexical(p)
                into = os.path.join(dest, os.path.basename(src)) if os.path.isdir(dest) else self.lexical(paths[-1])
                there = os.path.join(dest, os.path.basename(src)) if os.path.isdir(dest) else entry(paths[-1])
                # a command that does not follow links: the same entry, or a link moved onto the file it points to
                onto_its_file = os.path.islink(src) and not os.path.islink(there) and os.path.realpath(src) == there
                same = (os.path.realpath(src) == os.path.realpath(into)) if follow else (entry(p) == there or onto_its_file)
                if os.path.lexists(src) and not same:
                    live.append(p)
                else:
                    self.walk_raw(p)
                    if os.path.lexists(src):            # it exists and is the destination itself: both were looked at
                        self.walk_raw(paths[-1])
                        if follow or onto_its_file:
                            self.walk_to(os.path.realpath(src))
            chosen["init"] = live
            if not live:
                chosen["last"] = []
        if spec.get("outputs_need_inputs") and any(not os.path.exists(self.lexical(p)) for p in paths):
            flagged = []
        for kind, p in flagged:
            self.op(kind, p)
        for sel, kind in plan:
            if kind == "skip":
                continue
            for p in chosen[sel]:
                self.op(kind, p)

    def script(self, kind, text):
        """A script given to a command is a small language of its own: only the plain forms are read."""
        import re
        if kind == "sed":
            if re.fullmatch(r"(\d+|\$)?(,(\d+|\$))?[pdq]", text):
                return
            if len(text) > 3 and text[0] == "s" and not text[1].isalnum() and text[1] not in "\\\n":
                parts, cur, i = [], "", 2
                while i < len(text):
                    if text[i] == "\\" and i + 1 < len(text):
                        cur += text[i:i + 2]
                        i += 2
                        continue
                    if text[i] == text[1]:
                        parts.append(cur)
                        cur = ""
                    else:
                        cur += text[i]
                    i += 1
                if len(parts) == 2 and re.fullmatch(r"[gIi0-9]*", cur) and "\n" not in text:
                    return
        if kind == "jq":                                # a jq filter opens files only through modules (3.3.0)
            if not re.search(r"\b(import|include|env)\b|\$ENV\b", text):
                return
            raise Closed("a jq filter that loads modules or reads the environment (its variables may hold secrets)")
        raise Closed("a script the reader does not read")

    def destroyed(self, how, paths, rest):
        """The entries this command makes disappear, seen on the real tree before it runs."""
        import fnmatch
        import glob
        want_type = rest[rest.index("-type") + 1] if "-type" in rest and rest.index("-type") + 1 < len(rest) else None
        pattern = rest[rest.index("-name") + 1] if "-name" in rest and rest.index("-name") + 1 < len(rest) else None
        if how == "matching" and any(w.startswith("-") and w not in ("-name", "-type", "-delete") for w in rest):
            raise Closed("find with a test the reader does not model, before -delete")
        for p in paths:
            lex = self.lexical(p)
            hits = sorted(glob.glob(lex)) if GLOB & set(os.path.basename(p)) else [lex]
            for h in hits:
                e = os.path.join(os.path.realpath(os.path.dirname(h)), os.path.basename(h))     # the entry, final link not followed
                if not os.path.lexists(e):
                    continue
                real_dir = os.path.isdir(e) and not os.path.islink(e)
                if how == "files" and not real_dir:
                    self.gone.add(e)
                elif how == "empty_dir" and real_dir and not os.listdir(e):
                    self.gone.add(e)
                elif how == "tree":
                    self.gone.add(e)
                    if real_dir:
                        for d, subs, files in os.walk(e):
                            self.gone.update(os.path.join(d, x) for x in subs + files)
                elif how == "matching":
                    inside = [os.path.join(d, x) for d, subs, files in os.walk(e, topdown=False) for x in files + subs] if real_dir else []
                    for x in inside + [e]:
                        is_dir = os.path.isdir(x) and not os.path.islink(x)
                        if pattern is not None and not fnmatch.fnmatchcase(os.path.basename(x), pattern):
                            continue
                        kind = "l" if os.path.islink(x) else "d" if is_dir else "f"
                        if want_type is not None and kind != want_type:
                            continue
                        if not is_dir or all(os.path.join(x, y) in self.gone for y in os.listdir(x)):
                            self.gone.add(x)                # a directory goes only when nothing is left in it

    def node(self, n):
        k = n.kind
        if k == "list":
            parts = list(n.parts)
            for i, p in enumerate(parts):
                if p.kind == "operator":
                    if p.op not in (";", "\n", "&&"):
                        raise Closed(f"'{p.op}': what runs depends on what happened before")
                    if p.op in (";", "\n") and i > 0 and _is_cd(parts[i - 1]) and i + 1 < len(parts):
                        raise Closed("cd followed by ';': if cd fails the rest runs in the folder before it, use &&")
                else:
                    self.node(p)
        elif k == "pipeline":
            for p in n.parts:
                if p.kind != "pipe":
                    if _is_cd(p):
                        raise Closed("cd inside a pipeline changes nothing for what follows")
                    self.node(p)
        elif k == "command":
            words, dead = [], False
            for p in n.parts:
                if p.kind == "word":
                    if p.parts and not self.tilde_only(p):
                        raise Closed("an expansion in a word")
                    if _braces(self.text[p.pos[0]:p.pos[1]]):
                        raise Closed("a brace expansion in a word")
                    words.append(self.home_word(p))
                elif p.kind == "redirect":
                    if isinstance(p.output, int) or p.type in (">&", "<&"):
                        continue
                    if (p.output.parts and not self.tilde_only(p.output)) or p.heredoc:
                        raise Closed("an expansion in a redirection")
                    if dead:
                        continue
                    target = self.home_word(p.output)
                    self.op("read" if p.type == "<" else "write", target)
                    if p.type == "<" and not os.path.exists(self.lexical(target)):
                        dead = True                     # the shell stops here: the command never runs
                else:
                    raise Closed(f"{p.kind} not modelled")
            if words and not dead:
                self.commands += 1
                self.command(words)
        else:
            raise Closed(f"{k} not modelled")


def _braces(raw):
    """Whether bash would expand braces in the word as written (3.2.0): an unquoted `{` whose matching `}`
    holds an unquoted `,` or `..` (`{.env,a}`, `{1..3}`). The reader reads one name per word, so such a word is not read."""
    stack, quote, i = [], None, 0
    while i < len(raw):
        ch = raw[i]
        if quote == "'":
            quote = None if ch == "'" else quote
        elif ch == "\\":
            i += 1
        elif quote == '"':
            quote = None if ch == '"' else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "{":
            stack.append(False)
        elif ch == "}" and stack:
            if stack.pop():
                return True
        elif stack and (ch == "," or raw.startswith("..", i)):
            stack[-1] = True
        i += 1
    return False


def _is_cd(n):
    return n.kind == "command" and bool(n.parts) and n.parts[0].kind == "word" and n.parts[0].word == "cd"


def _heredocs(text):
    """The line with its here-documents taken out (3.3.0): a here-document only feeds the command's input, so the line
    reads the same without it. A body under a quoted delimiter (`<<'EOF'`, `<<"EOF"`, `<<\\EOF`) is literal; an
    unquoted one is expanded by the shell, so a body holding `$`, a backquote or a backslash is closed. A body that
    never ends is closed. The scan follows quotes and comments, so `<<` inside a string is left alone."""
    import re
    if "<<" not in text:
        return text
    out, i, quote, pending, n = [], 0, None, [], len(text)
    op = re.compile(r"<<(-?)[ \t]*(?:'([^'\n]+)'|\"([^\"\n]+)\"|\\([A-Za-z_][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*))")
    while i < n:
        ch = text[i]
        if quote == "'":
            quote = None if ch == "'" else quote
        elif quote == '"':
            if ch == "\\":
                out.append(text[i:i + 2])
                i += 2
                continue
            quote = None if ch == '"' else quote
        elif ch == "\\":
            out.append(text[i:i + 2])
            i += 2
            continue
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or text[i - 1] in " \t\n;&|"):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(text[i:j])
            i = j
            continue
        elif text.startswith("<<<", i):
            out.append("<<<")
            i += 3
            continue
        elif text.startswith("<<", i):
            m = op.match(text, i)
            if not m:
                raise Closed("a here-document the reader does not read")
            strip, q1, q2, q3, bare = m.groups()
            pending.append((q1 or q2 or q3 or bare, bare is not None, bool(strip)))
            i = m.end()
            continue
        elif ch == "\n" and pending:
            out.append("\n")
            i += 1
            for delim, expands, strip in pending:
                while True:
                    if i >= n:
                        raise Closed("a here-document that never ends")
                    j = text.find("\n", i)
                    j = n if j < 0 else j
                    body = text[i:j]
                    i = min(j + 1, n)
                    if (body.lstrip("\t") if strip else body) == delim:
                        break
                    if expands and any(c in body for c in "$`\\"):
                        raise Closed("a here-document the shell expands")
            pending = []
            continue
        out.append(ch)
        i += 1
    if pending:
        raise Closed("a here-document that never ends")
    return "".join(out)


def read_shell(text, schema):
    text = _heredocs(text)
    try:
        trees = bashlex.parse(text)
    except Exception as e:  # noqa: BLE001
        raise Closed(f"not parsed: {type(e).__name__}") from None
    line = _Line(schema)
    line.text = text
    for t in trees:
        line.node(t)
    if line.gone:                               # what the line destroys, per container: files and directories
        count = {}
        for e in line.gone:
            c = _container(os.path.dirname(e), line.containers, line.fold, line.exact)
            if c is None:
                raise Closed(f"{e} is outside every container")
            k = "destroy_dirs" if os.path.isdir(e) and not os.path.islink(e) else "destroy_files"
            count[(k, c)] = count.get((k, c), 0) + 1
        line.ops |= {(k, c, n) for (k, c), n in count.items()}
    if line.destroyer:
        line.ops.add(("commands", line.commands, 1))
    return line.ops
