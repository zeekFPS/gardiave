"""Export du rapport de veille en Markdown et PDF.

Le Markdown sert a coller dans un ticket ou un wiki ; le PDF a le presenter.
Pour le PDF, si reportlab est installe on l'utilise ; sinon on ecrit un PDF
texte minimal valide a la main (A4, pagination), plutot que d'echouer. Un
export qui marche toujours vaut mieux qu'un export joli qui plante.
"""
from __future__ import annotations

import logging
import textwrap
from datetime import datetime, timezone

from . import tracking

log = logging.getLogger(__name__)

FONTS = {"Helvetica": "Helvetica", "Helvetica-Bold": "Helvetica-Bold"}


def build_markdown(con, title: str = "Rapport Gardiave") -> str:
    """Rapport complet : perimetre, alertes ouvertes, suivi, avis editeurs."""
    now = datetime.now(timezone.utc).astimezone()
    counts = tracking.counts(con)
    backlog = tracking.backlog(con)
    inventory = con.execute("SELECT techno FROM inventory ORDER BY techno").fetchall()
    advisories = con.execute(
        "SELECT source, title, url, published FROM advisories "
        "ORDER BY COALESCE(published,'') DESC LIMIT 20").fetchall()
    runs = con.execute("SELECT started_at, stats FROM runs ORDER BY id DESC LIMIT 5").fetchall()

    lines = ["# %s" % title, "", "_Généré le %s_" % now.strftime("%d/%m/%Y à %H:%M"),
             "", "## Périmètre surveillé", ""]
    if inventory:
        lines.append("**%d technos** :" % len(inventory))
        lines.append("")
        lines.append(", ".join("`%s`" % row["techno"] for row in inventory))
    else:
        lines.append("Aucune techno cochée pour l'instant.")
    lines.append("")

    lines += ["## Alertes ouvertes", ""]
    if backlog:
        lines += ["| Priorité | CVE | CVSS | Technos | Statut |", "|---|---|---|---|---|"]
        for row in backlog:
            lines.append("| %s | [%s](https://nvd.nist.gov/vuln/detail/%s) | %s | %s | %s |"
                         % (row["priority"], row["cve_id"], row["cve_id"],
                            row["cvss"] if row["cvss"] is not None else "n/a",
                            ", ".join(_technos(row["technos"])), row["status"]))
    else:
        lines.append("Aucune alerte ouverte. Rien à traiter.")
    lines += ["", "## Suivi", ""]
    for key, label, _desc in tracking.STATUSES:
        lines.append("- %s : **%d**" % (label, counts.get(key, 0)))
    lines.append("")

    if advisories:
        lines += ["## Avis éditeurs récents", ""]
        for row in advisories:
            published = (row["published"] or "")[:10]
            link = "[%s](%s)" % (row["title"], row["url"]) if row["url"] else row["title"]
            lines.append("- %s — %s (%s)" % (row["source"], link, published))
        lines.append("")

    if runs:
        lines += ["## Derniers cycles", "", "| Démarré | Candidats | P0 | P1 | Groupes |", "|---|---|---|---|---|"]
        import json
        for row in runs:
            stats = json.loads(row["stats"] or "{}")
            lines.append("| %s | %s | %s | %s | %s |"
                         % ((row["started_at"] or "")[:19], stats.get("candidates", "—"),
                            stats.get("P0", "—"), stats.get("P1", "—"), stats.get("groups", "—")))
        lines.append("")

    return "\n".join(lines)


def _technos(raw) -> list[str]:
    import json
    try:
        return json.loads(raw or "[]")
    except ValueError:
        return []


def _pdf_escape(value: str) -> str:
    """Echappe pour une chaine PDF, en preservant les accents.

    Helvetica en PDF attend du PDFDocEncoding : les caracteres latins accentues
    existent a leur position Latin-1, donc on encode en cp1252 et on echappe les
    octets en octal. Sans ca, « Généré » sort en « GØnØrØ ».
    """
    out = []
    for byte in value.encode("cp1252", "replace"):
        char = chr(byte)
        if char in "\\()":
            out.append("\\" + char)
        elif 32 <= byte < 127:
            out.append(char)
        else:
            out.append("\\%03o" % byte)
    return "".join(out)


def _pdf_text(text: str, lines_per_page: int = 46) -> bytes:
    """PDF minimal valide : A4, Helvetica 10, une page par bloc de lignes."""
    wrapped: list[str] = []
    for raw in text.splitlines():
        if not raw.strip():
            wrapped.append("")
            continue
        wrapped.extend(textwrap.wrap(raw, width=92) or [""])

    pages = [wrapped[i:i + lines_per_page] for i in range(0, len(wrapped), lines_per_page)] or [[""]]
    page_ids = []
    next_id = 4
    for _page in pages:
        page_ids.append((next_id, next_id + 1))
        next_id += 2

    out = bytearray(b"%PDF-1.4\n")
    offsets: dict[int, int] = {}

    def add_obj(num: int, body: bytes):
        offsets[num] = len(out)
        out.extend(b"%d 0 obj\n" % num + body + b"\nendobj\n")

    add_obj(1, b"<< /Type /Catalog /Pages 2 0 R >>")
    kids = " ".join("%d 0 R" % pid for pid, _ in page_ids)
    add_obj(2, ("<< /Type /Pages /Count %d /Kids [%s] >>" % (len(page_ids), kids)).encode())
    add_obj(3, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")

    for (page_id, content_id), page in zip(page_ids, pages):
        stream_lines = ["BT", "/F1 10 Tf", "12 TL", "40 800 Td"]
        for line in page:
            stream_lines.append("T*")
            stream_lines.append("(%s) Tj" % _pdf_escape(line))
        stream_lines.append("ET")
        stream = "\n".join(stream_lines).encode("ascii", "replace")
        add_obj(page_id, ("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                          "/Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>"
                          % content_id).encode())
        add_obj(content_id, b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")

    xref_at = len(out)
    total = next_id
    out.extend(b"xref\n0 %d\n" % total)
    out.extend(b"0000000000 65535 f \n")
    for num in range(1, total):
        out.extend(b"%010d 00000 n \n" % offsets.get(num, 0))
    out.extend(b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (total, xref_at))
    return bytes(out)


def build_pdf(con, title: str = "Rapport Gardiave") -> bytes:
    """PDF du rapport. reportlab si present, sinon generateur interne."""
    markdown = build_markdown(con, title)
    plain = _markdown_to_plain(markdown)
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas

        import io
        buffer = io.BytesIO()
        pdf = canvas.Canvas(buffer, pagesize=A4)
        width, height = A4
        y = height - 60
        pdf.setFont("Helvetica", 10)
        for line in plain.splitlines():
            for chunk in textwrap.wrap(line, width=92) or [""]:
                pdf.drawString(40, y, chunk)
                y -= 13
                if y < 50:
                    pdf.showPage()
                    pdf.setFont("Helvetica", 10)
                    y = height - 60
        pdf.save()
        return buffer.getvalue()
    except ImportError:
        return _pdf_text(plain)


def _markdown_to_plain(markdown: str) -> str:
    """Retire le balisage Markdown pour un rendu texte lisible en PDF."""
    import re

    out = []
    for line in markdown.splitlines():
        # liens d'abord, avant que les pipes des tableaux ne soient traites
        line = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1", line)
        if line.startswith("|"):
            if set(line.replace("|", "").strip()) <= {"-", " ", ":"}:
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            out.append("   ".join(c for c in cells if c))
            continue
        if set(line.strip()) <= {"-", "|", " "} and line.strip():
            continue
        line = line.replace("**", "").replace("`", "")
        if line.startswith("_"):
            line = line.strip("_")
        out.append(line.lstrip("#").strip())
    return "\n".join(out)
