"""Verify local inline Markdown links and images against the Git inventory."""

import posixpath
import re
import subprocess
import unittest
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]


def links(text):
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if marker:
            if fence is None:
                fence = marker[1]
            elif marker[1].startswith(fence) and not line[marker.end() :].strip():
                fence = None
            continue
        if fence is None:
            line = re.sub(r"(`+).*?\1", "", line)
            for match in re.finditer(r"\[[^]\n]*\]\(\s*(?:<([^>]+)>|([^)\s]+))", line):
                url = urlsplit(match[1] or match[2])
                if not url.scheme and not url.netloc:
                    yield number, unquote(url.path), unquote(url.fragment)


def headings(text):
    for title in re.findall(r"^#{1,6}\s+(.+)$", text, re.MULTILINE):
        yield re.sub(r"[^\w -]", "", title.strip().lower()).replace(" ", "-")


class MarkdownLinks(unittest.TestCase):
    def test_examples_and_remote_links_are_ignored(self):
        text = "~~~md\n[test](no)\n~~~\n[web](https://example.org) `[sample](no)`\n![a](a%20b.png)"
        self.assertEqual(list(links(text)), [(5, "a b.png", "")])

    def test_tracked_documents(self):
        tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
        files = set(tracked.decode().rstrip("\0").split("\0"))
        directories = {str(p) for name in files for p in PurePosixPath(name).parents}
        docs = {
            f: (ROOT / f).read_text(encoding="utf-8")
            for f in files
            if f.lower().endswith(".md")
        }
        broken = []
        for doc, text in sorted(docs.items()):
            for line, path, anchor in links(text):
                target = doc
                if path:
                    base = "" if path.startswith("/") else posixpath.dirname(doc)
                    target = posixpath.normpath(posixpath.join(base, path.lstrip("/")))
                if target not in files and target not in directories:
                    broken.append(f"{doc}:{line}: {target}")
                elif anchor and target in docs and anchor not in headings(docs[target]):
                    broken.append(f"{doc}:{line}: {target}#{anchor}")
        self.assertFalse(broken, "\n" + "\n".join(broken))


if __name__ == "__main__":
    unittest.main()
