"""Text extraction and section-aware chunking for approved PDF, DOCX, HTML, Markdown and text documents."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

import docx
from bs4 import BeautifulSoup
from pypdf import PdfReader

from app.schemas import KnowledgeChunk

Section = tuple[str, str]
_MD_HEADING = re.compile(r"^(#{1,6})\s+(.*)$")


def _from_headings(items: list[tuple[int | None, str]]) -> list[Section]:
    """items: (heading level or None for body text, text) in document order."""
    stack: list[str] = []
    sections: list[Section] = []
    body: list[str] = []

    def flush():
        if body:
            sections.append((" > ".join(stack) or "document", "\n".join(body).strip()))
            body.clear()

    for level, text in items:
        if level is None:
            if text.strip():
                body.append(text.strip())
            continue
        flush()
        del stack[level - 1:]
        stack.append(text.strip())
    flush()
    return [s for s in sections if s[1]]


def _markdown(text: str) -> list[Section]:
    items = []
    for line in text.splitlines():
        m = _MD_HEADING.match(line)
        items.append((len(m.group(1)), m.group(2)) if m else (None, line))
    return _from_headings(items)


def _docx(path: Path) -> list[Section]:
    items = []
    for p in docx.Document(str(path)).paragraphs:
        m = re.match(r"Heading (\d)", p.style.name or "")
        items.append((int(m.group(1)), p.text) if m else (None, p.text))
    return _from_headings(items)


def _html(text: str) -> list[Section]:
    soup = BeautifulSoup(text, "html.parser")
    for tag in soup(["script", "style", "nav", "header", "footer", "aside", "form", "noscript"]):
        tag.decompose()
    items = []
    for el in soup.find_all(["h1", "h2", "h3", "h4", "p", "li", "pre", "td"]):
        txt = el.get_text(" ", strip=True)
        items.append((int(el.name[1]), txt) if el.name in ("h1", "h2", "h3", "h4") else (None, txt))
    return _from_headings(items)


def _pdf(path: Path) -> list[Section]:
    return [(f"page {i}", (page.extract_text() or "").strip())
            for i, page in enumerate(PdfReader(str(path)).pages, start=1)
            if (page.extract_text() or "").strip()]


def extract_sections(path: Path) -> list[Section]:
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        return _pdf(path)
    if suffix == ".docx":
        return _docx(path)
    if suffix in (".html", ".htm"):
        return _html(path.read_text(encoding="utf-8", errors="replace"))
    if suffix == ".md":
        return _markdown(path.read_text(encoding="utf-8", errors="replace"))
    if suffix == ".txt":
        return _from_headings([(None, path.read_text(encoding="utf-8", errors="replace"))])
    raise ValueError(f"unsupported document type: {suffix}")


def chunk_sections(source_id: str, sections: list[Section], max_chars: int = 2500) -> list[KnowledgeChunk]:
    chunks = []
    for section_path, text in sections:
        paragraphs = [p.strip() for p in re.split(r"\n\s*\n|\n", text) if p.strip()]
        buf = ""
        pieces = []
        for para in paragraphs:
            while len(para) > max_chars:  # a single oversized paragraph is cut at the limit
                pieces.append(para[:max_chars])
                para = para[max_chars:]
            if buf and len(buf) + len(para) + 1 > max_chars:
                pieces.append(buf)
                buf = ""
            buf = f"{buf}\n{para}" if buf else para
        if buf:
            pieces.append(buf)
        for piece in pieces:
            content = f"{section_path}\n{piece}"
            h = hashlib.sha256(f"{source_id}|{content}".encode()).hexdigest()
            chunks.append(KnowledgeChunk(chunk_id=f"{source_id}:{h[:16]}", source_id=source_id,
                                         section_path=section_path, content=content, content_hash=h))
    return chunks
