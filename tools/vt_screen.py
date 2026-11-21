#!/usr/bin/env python3
"""Minimal VT100 screen reconstructor for ratatui output.

The Night Crawler TUI is a full-screen ratatui application: it only does
anything useful inside a real terminal. ``ratatui`` renders by moving the
cursor and writing only the cells that changed, so the raw PTY byte stream
cannot be grepped for screen titles — the text of a title is split across
many escape sequences and persists across frames.

This module replays the byte stream into a character grid so a test can ask
"what was on screen?" rather than "what bytes were written?".

It implements the subset of the VT100 protocol that ratatui emits:

* ``CUP`` — ``ESC[y;xH`` (``MoveTo``)
* ``ED``  — ``ESC[2J`` (clear screen)
* ``EL``  — ``ESC[K`` (erase to end of line)
* ``SGR`` — ``ESC[...m`` (colours/styles — ignored, they carry no text)
* plain text, ``CR``, ``LF`` and ``BS``

Usage:
    from vt_screen import Screen
    scr = Screen(rows=44, cols=150)
    scr.feed(raw_bytes)
    print(scr.text())
"""

import re

CSI = re.compile(r"\x1b\[([0-9;?]*)([@-~])")

#: Screen titles the Night Crawler TUI renders, in priority order.
SCREEN_TITLES = (
    "API KEY",
    "MODEL SELECTION",
    "TARGET ENTRY",
    "MODE SELECT",
    "SCANNING",
    "RESULTS",
)


class Screen:
    """A character grid reconstructed from a VT100 byte stream."""

    def __init__(self, rows=44, cols=150):
        self.rows, self.cols = rows, cols
        self.buf = [[" "] * cols for _ in range(rows)]
        self.y = self.x = 0

    def _put(self, ch):
        if 0 <= self.y < self.rows and 0 <= self.x < self.cols:
            self.buf[self.y][self.x] = ch
        self.x += 1

    def text(self):
        """The visible screen as text, one string per row, trailing spaces stripped."""
        return "\n".join("".join(r).rstrip() for r in self.buf)

    def title(self):
        """The first matching screen title currently visible, or ``None``."""
        visible = self.text()
        for key in SCREEN_TITLES:
            if key in visible:
                return key
        return None

    def feed(self, data):
        """Apply a chunk of terminal output to the grid."""
        i = 0
        n = len(data)
        while i < n:
            ch = data[i]
            if ch == "\x1b":
                m = CSI.match(data, i)
                if m:
                    params, cmd = m.group(1), m.group(2)
                    nums = [int(p) for p in params.split(";") if p.isdigit()]
                    if cmd == "H":
                        self.y = (nums[0] - 1) if nums else 0
                        self.x = (nums[1] - 1) if len(nums) > 1 else 0
                    elif cmd == "J":
                        mode = nums[0] if nums else 0
                        if mode == 2:
                            self.buf = [[" "] * self.cols for _ in range(self.rows)]
                            self.y = self.x = 0
                    elif cmd == "K":
                        for c in range(self.x, self.cols):
                            self.buf[self.y][c] = " "
                    i = m.end()
                    continue
                i += 1
                continue
            if ch == "\r":
                self.x = 0
            elif ch == "\n":
                self.y = min(self.y + 1, self.rows - 1)
            elif ch == "\b":
                self.x = max(0, self.x - 1)
            elif ch >= " ":
                self._put(ch)
            i += 1


def screen_sequence(raw, step=200):
    """Replay ``raw`` and return the ordered list of distinct screens seen.

    Ratatui redraws only changed cells, so a screen title persists for many
    frames. This returns each title once, in the order it first appeared —
    which is exactly the navigation sequence the operator followed.
    """
    scr = Screen()
    seq = []
    last = None
    for i in range(0, len(raw), step):
        scr.feed(raw[i:i + step])
        title = scr.title()
        if title != last:
            seq.append(title)
            last = title
    return seq, scr
