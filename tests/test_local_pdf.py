"""Reading a local PDF through `paper://`.

The network fetcher refuses application/pdf on purpose: decoding arbitrary bytes
as text is how a parser bug becomes a crash. That refusal stays. A PDF you
already have is a different problem, and refusing it means the appliance cannot
read what it exists to read.
"""

import sys
from pathlib import Path

import pytest

from core import local_sources
from core.fetcher import FetchError, fetch


def _make_pdf(path: Path, lines: list[str]) -> None:
    """Write a minimal valid PDF containing `lines`, using pypdf.

    Hand-built rather than committed as a binary fixture: a 300-byte PDF in the
    repo would be an opaque blob nobody could review.
    """
    pytest.importorskip("pypdf")
    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

    writer = PdfWriter()
    page = writer.add_blank_page(width=612, height=792)
    # A real Type1 font resource. A content stream with no font extracts as
    # empty text, which would make these tests pass for the wrong reason.
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    page[NameObject("/Resources")] = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): writer._add_object(font)})}
    )
    content = "BT /F1 12 Tf 72 720 Td " + " ".join(f"({l}) Tj 0 -20 Td" for l in lines) + " ET"
    stream = DecodedStreamObject()
    stream.set_data(content.encode("latin-1"))
    page[NameObject("/Contents")] = writer._add_object(stream)
    with path.open("wb") as fh:
        writer.write(fh)


@pytest.fixture
def papers_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(local_sources, "PAPERS_DIR", tmp_path)
    return tmp_path


def test_a_local_pdf_is_extracted_through_the_same_entry_point(papers_dir):
    _make_pdf(papers_dir / "lfp-fast-charge.pdf", ["Cells retained 91.2% after 1200 cycles."])
    text = fetch("paper://lfp-fast-charge", allowlist=None)
    assert "91.2" in text and "1200" in text


def test_the_pdf_extension_is_optional_but_nothing_else_is(papers_dir):
    _make_pdf(papers_dir / "paper.pdf", ["A claim."])
    assert "claim" in fetch("paper://paper.pdf", allowlist=None)
    assert "claim" in fetch("paper://paper", allowlist=None)


@pytest.mark.parametrize(
    "url",
    ["paper://../etc/passwd", "paper://sub/dir", "paper:///abs", "paper://"],
)
def test_a_paper_name_cannot_escape_the_papers_directory(url, papers_dir):
    with pytest.raises(FetchError, match="paper names look like"):
        fetch(url, allowlist=None)


def test_a_missing_pdf_says_where_to_put_it(papers_dir):
    with pytest.raises(FetchError, match="no paper named"):
        fetch("paper://absent", allowlist=None)


def test_a_file_that_is_not_a_pdf_is_named_as_such(papers_dir):
    (papers_dir / "broken.pdf").write_bytes(b"this is not a pdf at all")
    with pytest.raises(FetchError, match="not a readable PDF"):
        fetch("paper://broken", allowlist=None)


def test_a_scan_with_no_text_layer_is_not_reported_as_an_empty_paper(papers_dir):
    """A PDF of page images has no text. That is "needs OCR", not "said nothing"."""
    pypdf = pytest.importorskip("pypdf")
    from pypdf import PdfWriter

    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)  # no content stream at all
    with (papers_dir / "scan.pdf").open("wb") as fh:
        writer.write(fh)

    with pytest.raises(FetchError, match="no extractable text"):
        fetch("paper://scan", allowlist=None)
    assert pypdf  # imported, so this test is about the message, not the import


def test_missing_pypdf_is_an_actionable_error_not_an_empty_string(papers_dir, monkeypatch):
    """Without pypdf the failure must name the fix, not look like a silent paper."""
    _make_pdf(papers_dir / "paper.pdf", ["A claim."])
    monkeypatch.setitem(sys.modules, "pypdf", None)  # forces ImportError on import

    with pytest.raises(FetchError, match="pip install pypdf"):
        fetch("paper://paper", allowlist=None)


def test_the_paper_scheme_is_distinct_from_a_fixture(papers_dir):
    assert local_sources.is_local_pdf("paper://x")
    assert not local_sources.is_fixture("paper://x")
    assert local_sources.is_fixture("fixture://x")
    assert not local_sources.is_local_pdf("fixture://x")


def test_bundled_documents_resolve_against_the_install_not_the_cwd(monkeypatch, tmp_path):
    """An installed copy looked for its papers in ./packs/.

    DOCUMENTS_DOC_DIR was a relative Path, so `boot --ui` started from /tmp
    tried /tmp/packs/battery-materials/documents/ and reported "bundled document
    missing from this checkout" while the file sat in the install directory.
    Found by installing the product and reading a paper, which is the only way
    a relative default reveals itself.
    """
    from core import local_sources

    assert local_sources.DOCUMENTS_DOC_DIR.is_absolute()
    # And every bundled name must actually exist where the map says it does.
    for name in local_sources.names():
        path = local_sources.resolve(f"fixture://{name}")
        assert path.is_file(), f"{name} -> {path} is missing"

    # Changing directory must not change the answer.
    monkeypatch.chdir(tmp_path)
    assert local_sources.read("fixture://lfp-fast-charge").strip()
