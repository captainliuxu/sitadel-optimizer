"""Server-side inline SVG charts for the HTML report.

No JavaScript, no CDN, no build step: the report stays a single file that opens
offline and prints correctly. That constraint drove the technique — donut slices
are drawn with ``stroke-dasharray`` on concentric circles rather than arc paths,
which keeps the markup short enough to read and impossible to get wrong.
"""
from __future__ import annotations

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

SEVERITY_COLOR = {
    "critical": "#b60205",
    "high": "#d93f0b",
    "medium": "#e0a800",
    "low": "#5a9e6f",
    "info": "#8b8f9c",
}

# Human labels; the report is read by people who do not memorise the enum.
SEVERITY_LABEL = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "info": "提示",
}


def _ordered(counts):
    """Severity counts ordered worst-first, only the non-zero ones."""
    return [(key, counts[key]) for key in SEVERITY_ORDER if counts.get(key)]


def donut(counts, size=170, thickness=26):
    """Return an inline SVG donut of severity distribution.

    ``counts`` maps severity value to count. Returns an empty-state SVG when
    there is nothing to draw, so the report never shows a blank box.
    """
    rows = _ordered(counts)
    total = sum(value for _, value in rows)
    radius = (size - thickness) / 2.0
    cx = cy = size / 2.0
    circumference = 2 * 3.141592653589793 * radius

    if not total:
        return (
            f'<svg viewBox="0 0 {size} {size}" width="{size}" height="{size}" '
            'role="img" aria-label="无发现">'
            f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="none" '
            f'stroke="#e5e7eb" stroke-width="{thickness}"/>'
            f'<text x="{cx}" y="{cy + 5}" text-anchor="middle" '
            'font-size="13" fill="#6b7280">无发现</text></svg>'
        )

    parts = [
        f'<svg viewBox="0 0 {size} {size}" width="{size}" height="{size}" '
        'role="img" aria-label="风险等级分布">',
        f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="none" '
        f'stroke="#f1f2f4" stroke-width="{thickness}"/>',
    ]
    offset = 0.0
    for severity, value in rows:
        length = circumference * value / total
        parts.append(
            f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="none" '
            f'stroke="{SEVERITY_COLOR[severity]}" stroke-width="{thickness}" '
            f'stroke-dasharray="{length:.2f} {circumference - length:.2f}" '
            f'stroke-dashoffset="{-offset:.2f}" '
            f'transform="rotate(-90 {cx} {cy})"/>'
        )
        offset += length
    parts.append(
        f'<text x="{cx}" y="{cy - 2}" text-anchor="middle" font-size="22" '
        f'font-weight="600" fill="#1f2933">{total}</text>'
    )
    parts.append(
        f'<text x="{cx}" y="{cy + 16}" text-anchor="middle" font-size="11" '
        'fill="#6b7280">条发现</text></svg>'
    )
    return "".join(parts)


def severity_legend(counts):
    """Colour swatches with counts, laid out beside the donut."""
    rows = _ordered(counts)
    if not rows:
        return ""
    items = []
    for severity, value in rows:
        items.append(
            '<span class="lg-item">'
            f'<i style="background:{SEVERITY_COLOR[severity]}"></i>'
            f'{SEVERITY_LABEL[severity]} <b>{value}</b></span>'
        )
    return '<div class="legend">' + "".join(items) + "</div>"


def owasp_bars(groups, width=420, row_height=26):
    """Horizontal bars, one per OWASP Top 10 category.

    ``groups`` maps category label to a list of findings. Categories are shown
    worst-first by count so the report leads with what is actually concentrated.
    """
    rows = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    if not rows:
        return ""
    peak = max(len(items) for _, items in rows)
    height = row_height * len(rows) + 8
    label_width = 190
    parts = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" '
        f'height="{height}" role="img" aria-label="按 OWASP 分类的发现数量">'
    ]
    for index, (label, items) in enumerate(rows):
        y = index * row_height + 4
        count = len(items)
        bar_width = 0 if peak == 0 else int((width - label_width - 40) * count / peak)
        short = label if len(label) <= 30 else label[:29] + "…"
        parts.append(
            f'<text x="0" y="{y + 15}" font-size="11" fill="#374151">{short}</text>'
        )
        parts.append(
            f'<rect x="{label_width}" y="{y + 4}" width="{max(bar_width, 2)}" '
            f'height="14" rx="3" fill="#3b6ea5"/>'
        )
        parts.append(
            f'<text x="{label_width + max(bar_width, 2) + 8}" y="{y + 15}" '
            f'font-size="11" fill="#6b7280">{count}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)
