"""One place for severity names, colors, and the score -> level mapping."""

SEVERITIES = ["Critical", "High", "Medium", "Low"]

# fg = text color, bg = badge background, bar = solid color for the chart
SEVERITY_STYLES = {
    "Critical": {"fg": "#8F1D1D", "bg": "#FCE4E4", "bar": "#B42318"},
    "High": {"fg": "#9A3E0A", "bg": "#FDEBD6", "bar": "#E8590C"},
    "Medium": {"fg": "#6B5200", "bg": "#F9F0C2", "bar": "#D4A017"},
    "Low": {"fg": "#1B8F4F", "bg": "#E1ECF8", "bar": "#1B8F4F"},
}


LIGHT_STYLES = {level: dict(style) for level, style in SEVERITY_STYLES.items()}
DARK_STYLES = {
    "Critical": {"fg": "#FFB4B4", "bg": "#4A1F1F", "bar": "#E5484D"},
    "High": {"fg": "#FFC98F", "bg": "#4A2D14", "bar": "#F07B2D"},
    "Medium": {"fg": "#F2D675", "bg": "#433A12", "bar": "#D4A017"},
    "Low": {"fg": "#7FD1A0", "bg": "#17372A", "bar": "#2FA866"},
}


def set_dark(dark: bool) -> None:
    """Switch the severity colours in place, so every file that imported them sees it."""
    for level, style in (DARK_STYLES if dark else LIGHT_STYLES).items():
        SEVERITY_STYLES[level].update(style)


def level_for_score(score: int) -> str:
    if score >= 90:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def count_by_severity(findings: list) -> dict:
    return {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
