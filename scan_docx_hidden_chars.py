#!/usr/bin/env python3
"""Scan .docx for NBSP and common hidden/suspicious characters.

Usage:
    python scan_docx_hidden_chars.py test.docx
"""

from __future__ import annotations

import argparse
import os
import sys
import unicodedata
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

# Suspicious/hidden characters to scan for (extend as needed).
SUSPICIOUS_CHARS = {
    "\u00A0",  # NO-BREAK SPACE (&nbsp;)
    "\u202F",  # NARROW NO-BREAK SPACE
    "\u2007",  # FIGURE SPACE
    "\u200B",  # ZERO WIDTH SPACE
    "\u200C",  # ZERO WIDTH NON-JOINER
    "\u200D",  # ZERO WIDTH JOINER
    "\u2060",  # WORD JOINER
    "\uFEFF",  # ZERO WIDTH NO-BREAK SPACE / BOM
    "\u00AD",  # SOFT HYPHEN
    "\u200E",  # LEFT-TO-RIGHT MARK
    "\u200F",  # RIGHT-TO-LEFT MARK
    "\u202A",  # LEFT-TO-RIGHT EMBEDDING
    "\u202B",  # RIGHT-TO-LEFT EMBEDDING
    "\u202C",  # POP DIRECTIONAL FORMATTING
    "\u202D",  # LEFT-TO-RIGHT OVERRIDE
    "\u202E",  # RIGHT-TO-LEFT OVERRIDE
}

NBSP_NEARBY_MERGE_GAP = 12
CONTEXT_DISPLAY_RADIUS = 18

@dataclass
class Hit:
    xml_file: str
    char: str
    codepoint: str
    name: str
    start_index: int
    end_index: int
    length: int
    positions: list[int]
    context_text: str
    context_marker: str


def safe_char_name(ch: str) -> str:
    try:
        return unicodedata.name(ch)
    except ValueError:
        return "UNKNOWN"


def char_display_width(ch: str) -> int:
    """Return terminal display width for a character (for marker alignment)."""
    if ch in ("\n", "\r"):
        # In context output, they are escaped as "\\n" / "\\r"
        return 2
    if ch == "\t":
        # Approximate tab width to reduce severe misalignment
        return 4
    if unicodedata.combining(ch):
        return 0
    if unicodedata.east_asian_width(ch) in ("F", "W"):
        return 2
    return 1


def display_width_of_text(text: str) -> int:
    return sum(char_display_width(ch) for ch in text)


def context_snippet(
    text: str, hit_start_idx: int, hit_len: int, radius: int = CONTEXT_DISPLAY_RADIUS
) -> tuple[str, str]:
    hit_end_idx = hit_start_idx + hit_len - 1
    start = max(0, hit_start_idx - radius)
    end = min(len(text), hit_end_idx + radius + 1)
    snippet = text[start:end]
    escaped = snippet.replace("\n", "\\n").replace("\r", "\\r")

    # Column offset of hit start in the escaped snippet
    hit_col = display_width_of_text(snippet[: hit_start_idx - start])

    # Marker width for continuous hits
    hit_width = display_width_of_text(text[hit_start_idx : hit_start_idx + hit_len])

    marker = " " * hit_col + "^" * max(1, hit_width)
    return escaped, marker


def context_snippet_multi(text: str, positions: list[int], radius: int = CONTEXT_DISPLAY_RADIUS) -> tuple[str, str]:
    if not positions:
        return "", ""

    first = positions[0]
    last = positions[-1]
    start = max(0, first - radius)
    end = min(len(text), last + radius + 1)
    snippet = text[start:end]
    escaped = snippet.replace("\n", "\\n").replace("\r", "\\r")

    marker_chars = [" "] * max(1, display_width_of_text(snippet))
    for pos in positions:
        col = display_width_of_text(text[start:pos])
        if col >= len(marker_chars):
            continue
        marker_chars[col] = "^"

    return escaped, "".join(marker_chars).rstrip()


def supports_color(mode: str) -> bool:
    if mode == "always":
        return True
    if mode == "never":
        return False

    # auto: 需要 tty，且未显式禁用
    if not sys.stdout.isatty():
        return False
    if os.getenv("NO_COLOR") is not None:
        return False
    return True


def colorize(text: str, color_enabled: bool, ansi_code: str) -> str:
    if not color_enabled:
        return text
    return f"\x1b[{ansi_code}m{text}\x1b[0m"


def iter_docx_xml_texts(docx_path: Path) -> Iterable[tuple[str, str, str]]:
    """Iterate XML files inside .docx zip and yield (xml_name, raw_xml, extracted_text)."""
    with zipfile.ZipFile(docx_path, "r") as zf:
        for name in zf.namelist():
            if not name.endswith(".xml"):
                continue
            raw_bytes = zf.read(name)
            raw_xml = raw_bytes.decode("utf-8", errors="replace")

            extracted = ""
            try:
                root = ET.fromstring(raw_bytes)
                parts = []
                for elem in root.iter():
                    if elem.text:
                        parts.append(elem.text)
                    if elem.tail:
                        parts.append(elem.tail)
                extracted = "".join(parts)
            except ET.ParseError:
                # Some XML parts might be malformed; fall back to raw XML text
                extracted = raw_xml

            yield name, raw_xml, extracted


def merge_nearby_hits(hits: list[Hit], text_by_xml: dict[str, str]) -> list[Hit]:
    merged: list[Hit] = []
    i = 0
    while i < len(hits):
        cur = hits[i]

        cluster = [cur]
        j = i + 1
        while j < len(hits):
            nxt = hits[j]
            if nxt.xml_file != cur.xml_file or nxt.char != cur.char:
                break
            gap = nxt.start_index - cluster[-1].end_index - 1
            if gap > NBSP_NEARBY_MERGE_GAP:
                break
            cluster.append(nxt)
            j += 1

        if len(cluster) == 1:
            merged.append(cur)
            i += 1
            continue

        all_positions: list[int] = []
        for h in cluster:
            all_positions.extend(h.positions)
        text = text_by_xml[cur.xml_file]
        context_text, context_marker = context_snippet_multi(text, all_positions)
        merged.append(
            Hit(
                xml_file=cur.xml_file,
                char=cur.char,
                codepoint=cur.codepoint,
                name=cur.name,
                start_index=cluster[0].start_index,
                end_index=cluster[-1].end_index,
                length=sum(h.length for h in cluster),
                positions=all_positions,
                context_text=context_text,
                context_marker=context_marker,
            )
        )
        i = j

    return merged


def scan_docx(docx_path: Path) -> list[Hit]:
    hits: list[Hit] = []
    text_by_xml: dict[str, str] = {}

    for xml_name, raw_xml, text in iter_docx_xml_texts(docx_path):
        text_by_xml[xml_name] = text
        # 字符级扫描（将连续相同的非常规字符合并为一个命中）
        idx = 0
        while idx < len(text):
            ch = text[idx]
            if ch in SUSPICIOUS_CHARS:
                run_start = idx
                run_end = idx
                while run_end + 1 < len(text) and text[run_end + 1] == ch:
                    run_end += 1

                run_len = run_end - run_start + 1
                context_text, context_marker = context_snippet(text, run_start, run_len)
                hits.append(
                    Hit(
                        xml_file=xml_name,
                        char=ch,
                        codepoint=f"U+{ord(ch):04X}",
                        name=safe_char_name(ch),
                        start_index=run_start,
                        end_index=run_end,
                        length=run_len,
                        positions=list(range(run_start, run_end + 1)),
                        context_text=context_text,
                        context_marker=context_marker,
                    )
                )
                idx = run_end + 1
                continue
            idx += 1

    hits.sort(key=lambda h: (h.xml_file, h.start_index))
    hits = merge_nearby_hits(hits, text_by_xml)
    return hits


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan .docx for NBSP and hidden characters")
    parser.add_argument("docx", type=Path, help="Path to the .docx file to scan")
    parser.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default="auto",
        help="Color mode: auto (default) / always / never",
    )
    args = parser.parse_args()

    if not args.docx.exists() or not args.docx.suffix.lower() in (".docx", ".doc"):
        print(f"Error: file does not exist or is not a .docx file: {args.docx}", file=sys.stderr)
        return 2

    hits = scan_docx(args.docx)
    use_color = supports_color(args.color)
    total_hidden_chars = sum(h.length for h in hits)

    print(f"File: {args.docx}")
    print(f"Hidden/suspicious characters found (raw count): {total_hidden_chars}")
    print(f"Grouped hit entries: {len(hits)}")
    print("-" * 80)

    if not hits:
        print("No NBSP or common hidden/suspicious characters found.")
        return 0

    if hits:
        print(colorize("[Character Hits]", use_color, "1;36"))
        for i, h in enumerate(hits, 1):
            display_char = repr(h.char)
            positions_text = ",".join(str(p) for p in h.positions)
            chr = f"{h.name} ({h.codepoint})"
            print(
                f"[{i}] {colorize(chr, use_color, '1')} | "
                f"len={colorize(str(h.length), use_color, '1;35')} | positions=[{colorize(positions_text, use_color, '1;35')}]"
            )
            context_prefix = "     context: ..."
            print(colorize(f"{context_prefix}{h.context_text}...", use_color, "36"))
            print(
                " " * len(context_prefix)
                + colorize(h.context_marker, use_color, "1;31")
                + "  <- hidden character"
            )
            print()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
