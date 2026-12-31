"""Read a Git commit from a stopped VM disk without running anything on it.

The guest had root, so everything on this disk is hostile input. We copy only
files with expected names, never use the guest's Git config or hooks, and let
Git recompute every object hash.
"""
import json, os, re, subprocess, tempfile

HEX2, HEX38 = re.compile(r"[0-9a-f]{2}\Z"), re.compile(r"[0-9a-f]{38}\Z")
PACK, SHA = re.compile(r"pack-[0-9a-f]{40}\.(pack|idx)\Z"), re.compile(r"[0-9a-f]{40}\Z")
REF = re.compile(r"refs/heads/[A-Za-z0-9][A-Za-z0-9_-]*(/[A-Za-z0-9][A-Za-z0-9_-]*)*\Z")
GIT_ENV = {"PATH": os.environ["PATH"], "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}


def run(*cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode:
        raise RuntimeError(f"{cmd[0]} failed: {(r.stderr or r.stdout).strip()[:300]}")
    return r.stdout


class Ext4:
    def __init__(self, image, work):
        self.target, self.work = image, work

    def batch(self, commands):
        script = os.path.join(self.work, "commands")
        with open(script, "w") as f:
            f.write("\n".join(commands) + "\n")
        return run("debugfs", "-f", script, self.target)

    def ls(self, path):
        """{name: (inode, is_dir)} for ordinary files and directories."""
        out = {}
        for line in self.batch([f"ls -p {path}"]).splitlines():
            parts = line.split("/")
            if len(parts) == 8 and parts[1].isdigit() and parts[2][:2] in ("04", "10"):
                out[parts[5]] = (int(parts[1]), parts[2].startswith("04"))
        return out

    def dump(self, pairs):
        self.batch([f"dump <{inode}> {dest}" for inode, dest in pairs])
        for _, dest in pairs:
            if not os.path.isfile(dest):
                raise RuntimeError("could not read a file from the disk")


def read_commit(disk, repo, bundle):
    """Write HEAD of `repo` on `disk` to a Git bundle. Returns {commit, tree}."""
    with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(bundle))) as work:
        raw = os.path.join(work, "disk.raw")
        # Fails if a VM still has the disk open for writing.
        run("qemu-img", "convert", "-O", "raw", disk, raw)
        table = json.loads(run("sfdisk", "-J", raw))["partitiontable"]
        part = max(table["partitions"], key=lambda p: p["size"])
        sector = table.get("sectorsize", 512)
        root = os.path.join(work, "root.raw")
        run("qemu-img", "convert", "-O", "raw", "--image-opts", f"driver=raw,offset={part['start'] * sector},"
            f"size={part['size'] * sector},file.driver=file,file.filename={raw}", root)
        os.remove(raw)
        # Replay the journal in our copy: the VM may have been switched off abruptly.
        if subprocess.run(["e2fsck", "-fy", root], capture_output=True).returncode > 1:
            raise RuntimeError("the file system could not be repaired")
        fs = Ext4(root, work)
        git = os.path.join(work, "git")
        run("git", "init", "-q", "--bare", git, env=GIT_ENV)

        want = []
        for name, (_, is_dir) in fs.ls(f"{repo}/.git/objects").items():
            if is_dir and (HEX2.match(name) or name == "pack"):
                os.makedirs(f"{git}/objects/{name}", exist_ok=True)
                rx = PACK if name == "pack" else HEX38
                want += [(i, f"{git}/objects/{name}/{n}") for n, (i, d) in fs.ls(f"{repo}/.git/objects/{name}").items()
                         if not d and rx.match(n)]
        if not want:
            raise RuntimeError("no Git repository found on the disk")
        fs.dump(want)

        def text(path):
            folder, name = path.rsplit("/", 1)
            entry = fs.ls(folder).get(name)
            if not entry or entry[1]:
                return ""
            dest = os.path.join(work, "text")
            fs.dump([(entry[0], dest)])
            with open(dest, errors="replace") as f:
                return f.read(1 << 20)

        head = text(f"{repo}/.git/HEAD").strip()
        if head.startswith("ref: "):
            ref = head[5:]
            if not REF.match(ref):
                raise RuntimeError("unusual branch name")
            head = text(f"{repo}/.git/{ref}").strip()
            if not head:
                packed = dict(reversed(l.split(" ", 1)) for l in text(f"{repo}/.git/packed-refs").splitlines()
                              if " " in l and l[0] not in "#^")
                head = packed.get(ref, "")
        if not SHA.match(head):
            raise RuntimeError("HEAD does not name a commit")

        g = lambda *a: run("git", "--git-dir", git, *a, env=GIT_ENV).strip()
        g("update-ref", "refs/heads/run", head)
        g("fsck", "--full", "--no-dangling")   # recomputes every hash
        tree = g("rev-parse", f"{head}^{{tree}}")
        g("bundle", "create", "-q", os.path.abspath(bundle), "refs/heads/run")
        return {"commit": head, "tree": tree}
