import docx
import pytest
from reportlab.pdfgen import canvas

from app.ingestion.documents import chunk_sections, extract_sections


def test_markdown_sections_follow_heading_hierarchy(tmp_path):
    p = tmp_path / "guide.md"
    p.write_text("# Investigate\nintro\n## Risky sign-ins\nCheck the sign-in logs.\n# Remediate\nReset.")
    assert extract_sections(p) == [
        ("Investigate", "intro"),
        ("Investigate > Risky sign-ins", "Check the sign-in logs."),
        ("Remediate", "Reset."),
    ]


def test_docx_headings_become_section_paths(tmp_path):
    d = docx.Document()
    d.add_heading("Detect", level=1)
    d.add_paragraph("Body one.")
    d.add_heading("Password spray", level=2)
    d.add_paragraph("Body two.")
    p = tmp_path / "x.docx"
    d.save(p)
    assert extract_sections(p) == [("Detect", "Body one."), ("Detect > Password spray", "Body two.")]


def test_pdf_sections_are_pages(tmp_path):
    p = tmp_path / "x.pdf"
    c = canvas.Canvas(str(p))
    c.drawString(72, 720, "Containment strategy text")
    c.showPage()
    c.drawString(72, 720, "Eradication text")
    c.save()
    sections = extract_sections(p)
    assert [s for s, _ in sections] == ["page 1", "page 2"]
    assert "Containment strategy text" in sections[0][1]


def test_html_drops_scripts_and_navigation(tmp_path):
    p = tmp_path / "x.html"
    p.write_text("<html><nav>menu</nav><script>alert(1)</script><h1>Risk</h1><p>Investigate risk.</p></html>")
    assert extract_sections(p) == [("Risk", "Investigate risk.")]


def test_unsupported_type_is_rejected(tmp_path):
    p = tmp_path / "x.exe"
    p.write_bytes(b"MZ")
    with pytest.raises(ValueError):
        extract_sections(p)


def test_long_sections_split_on_paragraphs_with_stable_ids():
    text = "\n\n".join(f"paragraph {i} " + "x" * 300 for i in range(10))
    chunks = chunk_sections("doc:nist", [("Respond", text)], max_chars=1000)
    assert len(chunks) > 1
    assert all(len(c.content) <= 1000 + len("Respond\n") for c in chunks)
    assert all(c.section_path == "Respond" for c in chunks)
    again = chunk_sections("doc:nist", [("Respond", text)], max_chars=1000)
    assert [c.chunk_id for c in chunks] == [c.chunk_id for c in again]
