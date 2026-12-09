"""Reads `git log -p` and `git diff` output: for every commit and file, the
added lines joined into one text, with the real line number of each, so a
key split over lines (a PEM block) is still found."""

import re
from collections import namedtuple

MARK = "\x1eSGC"
LOG_FORMAT = "--format=%x1eSGC%H%x1f%aI%x1f%an"
Chunk = namedtuple("Chunk", "commit date author path text numbers")
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _path(header):
    value = header[4:].strip()
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1].replace('\\"', '"').replace("\\t", "\t").replace("\\\\", "\\")
    if value == "/dev/null":
        return None
    return value[2:] if value.startswith("b/") else value


def chunks(lines):
    commit = date = author = ""
    path = None
    header = False
    number = 0
    added = []

    def flush():
        if path and added:
            return Chunk(commit, date, author, path, "\n".join(t for _, t in added), [n for n, _ in added])
        return None

    for raw in lines:
        line = raw.rstrip("\r\n")
        if line.startswith(MARK):
            done = flush()
            if done:
                yield done
            added = []
            path = None
            parts = line[len(MARK):].split("\x1f")
            commit, date, author = (parts + ["", "", ""])[:3]
            continue
        if line.startswith("diff --git "):
            done = flush()
            if done:
                yield done
            added, path, header = [], None, True
            continue
        if header:
            if line.startswith("+++ "):
                path = _path(line)
                continue
            if line.startswith("@@"):
                header = False
            else:
                continue
        if line.startswith("@@"):
            hunk = HUNK.match(line)
            number = int(hunk.group(1)) if hunk else number
            continue
        if line.startswith("+"):
            added.append((number, line[1:]))
            number += 1
        elif line.startswith(" "):
            number += 1
    done = flush()
    if done:
        yield done
