"""Build a publication-grade Microsoft Word (.docx) version of the SEC-285 Capstone Paper.

Reads:
  - docs/capstone-paper.md
  - .agents/skills/capstone-research-notes/references/sources-index.md

Outputs:
  - docs/SEC-285_Capstone_Paper.docx
  - Updates docs/capstone-paper.md References section with all 119 verbatim sources
"""

from __future__ import annotations

import re
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[1]
PAPER_MD = ROOT / "docs" / "capstone-paper.md"
SOURCES_MD = ROOT / ".agents" / "skills" / "capstone-research-notes" / "references" / "sources-index.md"
OUTPUT_DOCX = ROOT / "docs" / "SEC-285_Capstone_Paper.docx"

NAVY = RGBColor(0x1B, 0x2A, 0x4A)
SLATE = RGBColor(0x33, 0x41, 0x55)
ACCENT = RGBColor(0x25, 0x63, 0xEB)
BODY_DARK = RGBColor(0x1E, 0x29, 0x3B)
MUTED = RGBColor(0x64, 0x74, 0x8B)

_INLINE_TOKEN_RE = re.compile(r"(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)")


def parse_sources_index(path: Path) -> list[dict[str, str]]:
    """Parse canonical [1]..[N] entries from sources-index.md, excluding non-academic forum posts."""
    entries: list[dict[str, str]] = []
    row_re = re.compile(
        r"^\|\s*`\[(\d+)\]`\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*`([^`]+)`\s*\|\s*(.*?)\s*\|$"
    )
    seq = 1
    for line in path.read_text(encoding="utf-8").splitlines():
        m = row_re.match(line.strip())
        if m:
            url = m.group(4).strip()
            if "reddit.com" in url.lower():
                continue
            entries.append(
                {
                    "id": str(seq),
                    "publisher": m.group(2).strip(),
                    "title": m.group(3).strip(),
                    "url": url,
                    "claims": m.group(5).strip(),
                }
            )
            seq += 1
    return entries


def order_entries_by_paper(paper_path: Path, ledger_entries: list[dict[str, str]]) -> list[dict[str, str]]:
    """Return canonical ledger entries ordered to match [1]..[118] in docs/capstone-paper.md."""
    text = paper_path.read_text(encoding="utf-8")
    _, sep, tail = text.partition("## References")
    if not sep:
        return ledger_entries
    by_url = {e["url"]: e for e in ledger_entries}
    ref_urls = re.findall(r"^\[\d+\]\s+.*?\bAvailable:\s+(\S+)\s*$", tail, re.M)
    if len(ref_urls) != len(ledger_entries) or set(ref_urls) != set(by_url):
        return ledger_entries
    ordered: list[dict[str, str]] = []
    for idx, url in enumerate(ref_urls, 1):
        base = dict(by_url[url])
        base["id"] = str(idx)
        ordered.append(base)
    return ordered


def sync_markdown_references(paper_path: Path, entries: list[dict[str, str]]) -> None:
    """Ensure docs/capstone-paper.md ends with the exact IEEE [1]..[118] reference list."""
    text = paper_path.read_text(encoding="utf-8")
    marker = "## References"
    head, sep, _ = text.partition(marker)
    if not sep:
        return
    ref_lines = [
        marker,
        "",
    ]
    for e in entries:
        tit = e["title"]
        tit_fmt = tit if tit.endswith(("?", "!")) else f"{tit}."
        ref_lines.append(
            f"[{e['id']}] {e['publisher']}, \"{tit_fmt}\" [Online]. Available: {e['url']}"
        )
    paper_path.write_text(head + "\n".join(ref_lines) + "\n", encoding="utf-8")


def set_cell_shading(cell, fill_hex: str) -> None:
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def set_cell_margins(cell, top: int = 80, bottom: int = 80, left: int = 110, right: int = 110) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for side, val in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        node = OxmlElement(f"w:{side}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    tcPr.append(tcMar)


def set_table_borders(table, color: str = "CBD5E1") -> None:
    tblPr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'<w:top w:val="single" w:sz="6" w:space="0" w:color="{color}"/>'
        f'<w:bottom w:val="single" w:sz="8" w:space="0" w:color="1B2A4A"/>'
        f'<w:insideH w:val="single" w:sz="4" w:space="0" w:color="{color}"/>'
        f'<w:left w:val="none"/><w:right w:val="none"/><w:insideV w:val="none"/>'
        f"</w:tblBorders>"
    )
    tblPr.append(borders)


def prevent_row_split(row, is_header: bool = False) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:cantSplit"))
    if is_header:
        trPr.append(OxmlElement("w:tblHeader"))


def add_field(paragraph, field_name: str) -> None:
    run = paragraph.add_run()
    run.font.name = "Times New Roman"
    run.font.size = Pt(9)
    run.font.color.rgb = MUTED
    fldChar1 = parse_xml(r'<w:fldChar %s w:fldCharType="begin"/>' % nsdecls("w"))
    instrText = parse_xml(r'<w:instrText %s xml:space="preserve"> %s </w:instrText>' % (nsdecls("w"), field_name))
    fldChar2 = parse_xml(r'<w:fldChar %s w:fldCharType="separate"/>' % nsdecls("w"))
    fldChar3 = parse_xml(r'<w:fldChar %s w:fldCharType="end"/>' % nsdecls("w"))
    run._r.append(fldChar1)
    run._r.append(instrText)
    run._r.append(fldChar2)
    run._r.append(fldChar3)


def _emit_span_with_code(paragraph, span: str, *, bold: bool, italic: bool, base_size: float, base_color: RGBColor) -> None:
    pos = 0
    for cm in re.finditer(r"`[^`]+`", span):
        if cm.start() > pos:
            r = paragraph.add_run(span[pos : cm.start()])
            r.bold = bold
            r.italic = italic
            r.font.name = "Times New Roman"
            r.font.size = Pt(base_size)
            r.font.color.rgb = base_color
        rc = paragraph.add_run(cm.group(0)[1:-1])
        rc.bold = bold
        rc.italic = italic
        rc.font.name = "Consolas"
        rc.font.size = Pt(max(8.5, base_size - 1.0))
        rc.font.color.rgb = NAVY if base_color == BODY_DARK else base_color
        pos = cm.end()
    if pos < len(span):
        r = paragraph.add_run(span[pos:])
        r.bold = bold
        r.italic = italic
        r.font.name = "Times New Roman"
        r.font.size = Pt(base_size)
        r.font.color.rgb = base_color


def add_formatted_runs(paragraph, text: str, *, base_size: float = 10.0, base_color: RGBColor = BODY_DARK) -> None:
    pos = 0
    for m in _INLINE_TOKEN_RE.finditer(text):
        if m.start() > pos:
            r = paragraph.add_run(text[pos : m.start()])
            r.font.name = "Times New Roman"
            r.font.size = Pt(base_size)
            r.font.color.rgb = base_color
        tok = m.group(0)
        if tok.startswith("**") and tok.endswith("**"):
            _emit_span_with_code(paragraph, tok[2:-2], bold=True, italic=False, base_size=base_size, base_color=base_color)
        elif tok.startswith("*") and tok.endswith("*"):
            _emit_span_with_code(paragraph, tok[1:-1], bold=False, italic=True, base_size=base_size, base_color=base_color)
        elif tok.startswith("`") and tok.endswith("`"):
            r = paragraph.add_run(tok[1:-1])
            r.font.name = "Consolas"
            r.font.size = Pt(max(8.5, base_size - 1.0))
            r.font.color.rgb = NAVY
        pos = m.end()
    if pos < len(text):
        r = paragraph.add_run(text[pos:])
        r.font.name = "Times New Roman"
        r.font.size = Pt(base_size)
        r.font.color.rgb = base_color


def add_callout_box(doc: Document, text: str, *, title: str | None = None) -> None:
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False
    tbl.columns[0].width = Inches(6.8)
    cell = tbl.cell(0, 0)
    cell.width = Inches(6.8)
    set_cell_shading(cell, "EFF6FF")
    set_cell_margins(cell, top=120, bottom=120, left=160, right=140)
    tcPr = cell._tc.get_or_add_tcPr()
    borders = parse_xml(
        f'<w:tcBorders {nsdecls("w")}>'
        f'<w:left w:val="single" w:sz="24" w:space="0" w:color="2563EB"/>'
        f'<w:top w:val="none"/><w:right w:val="none"/><w:bottom w:val="none"/>'
        f"</w:tcBorders>"
    )
    tcPr.append(borders)
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    p.paragraph_format.line_spacing = 1.15
    if title:
        rt = p.add_run(title + "\n")
        rt.bold = True
        rt.font.name = "Times New Roman"
        rt.font.size = Pt(10.0)
        rt.font.color.rgb = NAVY
    add_formatted_runs(p, text, base_size=10.0, base_color=NAVY)
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.space_after = Pt(4)


def add_code_block(doc: Document, lines: list[str]) -> None:
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False
    tbl.columns[0].width = Inches(6.8)
    cell = tbl.cell(0, 0)
    cell.width = Inches(6.8)
    set_cell_shading(cell, "F8FAFC")
    set_cell_margins(cell, top=110, bottom=110, left=120, right=120)
    tcPr = cell._tc.get_or_add_tcPr()
    borders = parse_xml(
        f'<w:tcBorders {nsdecls("w")}>'
        f'<w:top w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        f'<w:bottom w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        f'<w:left w:val="single" w:sz="12" w:space="0" w:color="1B2A4A"/>'
        f'<w:right w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        f"</w:tcBorders>"
    )
    tcPr.append(borders)
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    p.paragraph_format.line_spacing = 1.0
    r = p.add_run("\n".join(lines))
    r.font.name = "Consolas"
    r.font.size = Pt(7.6)
    r.font.color.rgb = RGBColor(0x0F, 0x17, 0x2A)
    prevent_row_split(tbl.rows[0])
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.space_after = Pt(6)


def add_markdown_table(doc: Document, table_lines: list[str]) -> None:
    rows_raw: list[list[str]] = []
    for idx, line in enumerate(table_lines):
        if idx == 1 and set(line.replace("|", "").replace(":", "").replace("-", "").strip()) == set():
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        rows_raw.append(cells)

    if not rows_raw:
        return
    num_cols = len(rows_raw[0])
    tbl = doc.add_table(rows=len(rows_raw), cols=num_cols)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = True
    set_table_borders(tbl)

    total_width = 6.8
    col_width = total_width / num_cols

    for r_idx, row_cells in enumerate(rows_raw):
        row = tbl.rows[r_idx]
        is_hdr = r_idx == 0
        prevent_row_split(row, is_header=is_hdr)
        for c_idx in range(num_cols):
            val = row_cells[c_idx] if c_idx < len(row_cells) else ""
            cell = row.cells[c_idx]
            cell.width = Inches(col_width)
            cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
            set_cell_margins(cell, top=70, bottom=70, left=90, right=90)
            if is_hdr:
                set_cell_shading(cell, "1B2A4A")
            elif r_idx % 2 == 1:
                set_cell_shading(cell, "FFFFFF")
            else:
                set_cell_shading(cell, "F4F7FC")
            p = cell.paragraphs[0]
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            p.paragraph_format.line_spacing = 1.1
            add_formatted_runs(
                p,
                val,
                base_size=9.0,
                base_color=RGBColor(0xFF, 0xFF, 0xFF) if is_hdr else BODY_DARK,
            )

    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.space_after = Pt(6)


def configure_styles_and_page(doc: Document) -> None:
    section = doc.sections[0]
    section.page_width = Inches(8.5)
    section.page_height = Inches(11.0)
    section.top_margin = Inches(0.85)
    section.bottom_margin = Inches(0.85)
    section.left_margin = Inches(0.85)
    section.right_margin = Inches(0.85)
    section.different_first_page_header_footer = True

    header = section.header
    hp = header.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    hr = hp.add_run("SEC-285 Cybersecurity Capstone  |  Cross-Agent, Cross-Tool MCP DLP Framework")
    hr.font.name = "Times New Roman"
    hr.font.size = Pt(8.5)
    hr.font.color.rgb = MUTED

    footer = section.footer
    fp = footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    fr1 = fp.add_run("Page ")
    fr1.font.name = "Times New Roman"
    fr1.font.size = Pt(9)
    fr1.font.color.rgb = MUTED
    add_field(fp, "PAGE")
    fr2 = fp.add_run(" of ")
    fr2.font.name = "Times New Roman"
    fr2.font.size = Pt(9)
    fr2.font.color.rgb = MUTED
    add_field(fp, "NUMPAGES")

    normal = doc.styles["Normal"]
    normal.font.name = "Times New Roman"
    normal.font.size = Pt(10.0)
    normal.font.color.rgb = BODY_DARK

    for style_name, size, color, before, after, is_italic in (
        ("Heading 1", 12, NAVY, 12, 4, False),
        ("Heading 2", 10.5, SLATE, 9, 3, True),
        ("Heading 3", 10, ACCENT, 7, 2, True),
    ):
        st = doc.styles[style_name]
        st.font.name = "Times New Roman"
        st.font.size = Pt(size)
        st.font.bold = True
        st.font.italic = is_italic
        st.font.color.rgb = color
        st.paragraph_format.space_before = Pt(before)
        st.paragraph_format.space_after = Pt(after)
        st.paragraph_format.keep_with_next = True


def build_title_page(doc: Document, title: str, meta_lines: list[str]) -> None:
    top_pad = doc.add_paragraph()
    top_pad.paragraph_format.space_before = Pt(48)

    kicker = doc.add_paragraph()
    kr = kicker.add_run("SEC-285 CYBERSECURITY CAPSTONE  •  IEEE TECHNICAL MANUSCRIPT")
    kr.bold = True
    kr.font.name = "Times New Roman"
    kr.font.size = Pt(10.0)
    kr.font.color.rgb = ACCENT

    tp = doc.add_paragraph()
    tp.paragraph_format.space_before = Pt(8)
    tp.paragraph_format.space_after = Pt(14)
    tp.paragraph_format.line_spacing = 1.15
    tr = tp.add_run(title)
    tr.bold = True
    tr.font.name = "Times New Roman"
    tr.font.size = Pt(20)
    tr.font.color.rgb = NAVY

    sub = doc.add_paragraph()
    sub.paragraph_format.space_after = Pt(24)
    sr = sub.add_run(
        "Separating Control Plane Orchestration from Subtractive Protocol-Layer "
        "Data Loss Prevention Across Heterogeneous LLM Agents and MCP Servers"
    )
    sr.italic = True
    sr.font.name = "Times New Roman"
    sr.font.size = Pt(11.5)
    sr.font.color.rgb = SLATE

    # Metadata summary card
    tbl = doc.add_table(rows=len(meta_lines), cols=2)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False
    set_table_borders(tbl, color="CBD5E1")
    for idx, line in enumerate(meta_lines):
        clean = line.strip()
        key, _, val = clean.partition(":")
        key = key.replace("**", "").strip()
        val = val.replace("**", "").strip()
        row = tbl.rows[idx]
        prevent_row_split(row)
        c0, c1 = row.cells[0], row.cells[1]
        c0.width = Inches(2.0)
        c1.width = Inches(4.8)
        set_cell_shading(c0, "EFF6FF")
        set_cell_shading(c1, "F8FAFC")
        set_cell_margins(c0, top=80, bottom=80, left=100, right=100)
        set_cell_margins(c1, top=80, bottom=80, left=100, right=100)
        p0 = c0.paragraphs[0]
        p0.paragraph_format.space_after = Pt(0)
        r0 = p0.add_run(key)
        r0.bold = True
        r0.font.name = "Times New Roman"
        r0.font.size = Pt(9.5)
        r0.font.color.rgb = NAVY
        p1 = c1.paragraphs[0]
        p1.paragraph_format.space_after = Pt(0)
        add_formatted_runs(p1, val, base_size=9.5, base_color=BODY_DARK)

    doc.add_page_break()


def render_paper_to_docx(entries: list[dict[str, str]]) -> None:
    lines = PAPER_MD.read_text(encoding="utf-8").splitlines()
    doc = Document()
    configure_styles_and_page(doc)

    # Extract title and metadata block before first '---'
    title = lines[0].lstrip("# ").strip()
    meta_lines: list[str] = []
    body_start = 1
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            body_start = i + 1
            break
        if lines[i].strip():
            meta_lines.append(lines[i])

    build_title_page(doc, title, meta_lines)

    i = body_start
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        if not stripped or stripped == "---":
            i += 1
            continue

        # Stop before empty markdown References placeholder and render full ledger cleanly
        if stripped.startswith("## References"):
            break

        # Fenced code block
        if stripped.startswith("```"):
            i += 1
            code_lines: list[str] = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            add_code_block(doc, code_lines)
            i += 1
            continue

        # Markdown table
        if stripped.startswith("|"):
            tbl_lines: list[str] = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                tbl_lines.append(lines[i])
                i += 1
            add_markdown_table(doc, tbl_lines)
            continue

        # Markdown image ![alt](relpath)
        img_match = re.match(r"^!\[([^\]]*)\]\(([^)]+)\)$", stripped)
        if img_match:
            img_path = (PAPER_MD.parent / img_match.group(2)).resolve()
            if img_path.exists():
                ip = doc.add_paragraph()
                ip.alignment = WD_ALIGN_PARAGRAPH.CENTER
                ip.paragraph_format.space_before = Pt(6)
                ip.paragraph_format.space_after = Pt(2)
                ip.paragraph_format.keep_with_next = True
                ip.add_run().add_picture(str(img_path), width=Inches(6.6))
            i += 1
            continue

        # Blockquote
        if stripped.startswith(">"):
            quote_parts: list[str] = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                quote_parts.append(lines[i].strip().lstrip(">").strip())
                i += 1
            add_callout_box(doc, " ".join(quote_parts))
            continue

        # Headings
        if stripped.startswith("### "):
            doc.add_heading(stripped[4:].replace("`", "").strip(), level=2)
            i += 1
            continue
        if stripped.startswith("## "):
            doc.add_heading(stripped[3:].replace("`", "").strip(), level=1)
            i += 1
            continue

        # Bulleted list
        if stripped.startswith("- ") or stripped.startswith("* "):
            if stripped.startswith("*Index Terms*—"):
                p = doc.add_paragraph()
                p.paragraph_format.space_before = Pt(2)
                p.paragraph_format.space_after = Pt(8)
                p.paragraph_format.line_spacing = 1.15
                add_formatted_runs(p, stripped, base_size=9.5)
                i += 1
                continue
            p = doc.add_paragraph(style="List Bullet")
            p.paragraph_format.space_before = Pt(1)
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.line_spacing = 1.15
            add_formatted_runs(p, stripped[2:].strip(), base_size=10.0)
            i += 1
            continue

        # Numbered list
        num_match = re.match(r"^(\d+)\.\s+(.*)$", stripped)
        if num_match:
            p = doc.add_paragraph(style="List Number")
            p.paragraph_format.space_before = Pt(1)
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.line_spacing = 1.15
            add_formatted_runs(p, num_match.group(2).strip(), base_size=10.0)
            i += 1
            continue

        # IEEE Table and Figure Captions
        if re.match(r"^\*\*TABLE\s+[IVX]+\.", stripped):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(8)
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.keep_with_next = True
            add_formatted_runs(p, stripped, base_size=9.5, base_color=NAVY)
            i += 1
            continue

        if re.match(r"^\*\*Fig\.\s+\d+\.", stripped):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(2)
            p.paragraph_format.space_after = Pt(8)
            add_formatted_runs(p, stripped, base_size=9.0, base_color=SLATE)
            i += 1
            continue

        # Regular paragraph
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(6)
        p.paragraph_format.line_spacing = 1.15
        add_formatted_runs(p, stripped, base_size=10.0)
        i += 1

    # Append full IEEE References [1]..[118]
    doc.add_heading("References", level=1)

    for entry in entries:
        rp = doc.add_paragraph()
        rp.paragraph_format.left_indent = Inches(0.32)
        rp.paragraph_format.first_line_indent = Inches(-0.32)
        rp.paragraph_format.space_before = Pt(0)
        rp.paragraph_format.space_after = Pt(2.5)
        rp.paragraph_format.line_spacing = 1.08

        r_id = rp.add_run(f"[{entry['id']}] ")
        r_id.font.name = "Times New Roman"
        r_id.font.size = Pt(9.0)
        r_id.font.color.rgb = NAVY

        pub_clean = entry["publisher"].replace("`", "")
        tit_clean = entry["title"].replace("`", "")
        tit_fmt = tit_clean if tit_clean.endswith(("?", "!")) else f"{tit_clean}."

        r_pub = rp.add_run(f"{pub_clean}, ")
        r_pub.font.name = "Times New Roman"
        r_pub.font.size = Pt(9.0)
        r_pub.font.color.rgb = BODY_DARK

        r_tit = rp.add_run(f"\"{tit_fmt}\" ")
        r_tit.font.name = "Times New Roman"
        r_tit.font.size = Pt(9.0)
        r_tit.font.color.rgb = BODY_DARK

        r_onl = rp.add_run("[Online]. ")
        r_onl.italic = True
        r_onl.font.name = "Times New Roman"
        r_onl.font.size = Pt(9.0)
        r_onl.font.color.rgb = BODY_DARK

        r_avail = rp.add_run("Available: ")
        r_avail.font.name = "Times New Roman"
        r_avail.font.size = Pt(9.0)
        r_avail.font.color.rgb = BODY_DARK

        r_url = rp.add_run(entry["url"])
        r_url.font.name = "Times New Roman"
        r_url.font.size = Pt(8.5)
        r_url.font.color.rgb = ACCENT

    doc.save(str(OUTPUT_DOCX))
    print(f"Generated {OUTPUT_DOCX} ({OUTPUT_DOCX.stat().st_size} bytes) with {len(entries)} references.")


def main() -> None:
    ledger_entries = parse_sources_index(SOURCES_MD)
    assert len(ledger_entries) == 118, f"Expected 118 academic sources, got {len(ledger_entries)}"
    entries = order_entries_by_paper(PAPER_MD, ledger_entries)
    sync_markdown_references(PAPER_MD, entries)
    render_paper_to_docx(entries)


if __name__ == "__main__":
    main()
