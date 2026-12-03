#!/usr/bin/env python3
"""
Add diary entries written in a UTF-8 text file to DIARY.DB.

The text file holds entries like this:

    @1989-09-21 1 1 Pilot
    The text of the entry, in as many lines as needed.
    An empty line starts a new paragraph.

The header line gives the date, then optionally the season, the episode and
its title, which are added as a last line "(1시즌 1화 "Pilot")".  Lines
starting with # are comments.

Each entry gets the date prefix the diary program uses ("1989년 9월 21일...
"), is wrapped to the 60 cells of the writing area and stored in Johab, as
plain (not encrypted) text; DIARY.EXE encrypts them the next time it
starts.  Days that already have an entry in the
database are left alone.  Do not run this while DIARY.EXE has the database
open.

usage: python addentries.py entries.txt [DIARY.DB]
"""
import os
import re
import struct
import sys

WIDTH = 60


def cells(ch):
    return 1 if ord(ch) < 0x80 else 2


def wrap(text, width):
    """Wrap at spaces to width cells; a word longer than a line is cut"""
    lines, line, used = [], "", 0
    for word in text.split(" "):
        w = sum(cells(c) for c in word)
        if line and used + 1 + w > width:
            lines.append(line)
            line, used = "", 0
        while w > width:                        # A very long word
            part, pw = "", 0
            for c in word:
                if pw + cells(c) > width:
                    break
                part += c
                pw += cells(c)
            lines.append(part)
            word = word[len(part):]
            w -= pw
        if line:
            line += " "
            used += 1
        line += word
        used += w
    if line:
        lines.append(line)
    return lines


def johab(text, where):
    out = bytearray()
    for ch in text:
        if ord(ch) < 0x80:
            out.append(ord(ch))
            continue
        try:
            code = ch.encode("johab")
        except UnicodeEncodeError:
            raise SystemExit("%s: no Johab code for %r" % (where, ch))
        out += code
    return bytes(out)


def read_entries(path):
    entries, cur = [], None
    for n, line in enumerate(open(path, encoding="utf-8"), 1):
        line = line.rstrip("\r\n")
        if line.startswith("#"):
            continue
        m = re.match(r"@(\d{4})-(\d\d)-(\d\d)(?:\s+(\d+)\s+(\d+)\s+(.*))?$",
                     line)
        if m:
            y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
            cur = {"date": y * 10000 + mo * 100 + d, "y": y, "m": mo,
                   "d": d, "paras": [[]], "line": n,
                   "episode": m.group(4) and (int(m.group(4)),
                                              int(m.group(5)),
                                              m.group(6).strip())}
            entries.append(cur)
        elif line.startswith("@"):
            raise SystemExit("%s:%d: bad header line" % (path, n))
        elif cur is not None:
            if line.strip():
                cur["paras"][-1].append(line.strip())
            elif cur["paras"][-1]:
                cur["paras"].append([])
    return entries


def make_text(e):
    lines = []
    prefix = "%d년 %d월 %d일... " % (e["y"], e["m"], e["d"])
    paras = [" ".join(p) for p in e["paras"] if p]
    for i, para in enumerate(paras):
        lines += wrap((prefix if i == 0 else "") + para, WIDTH)
    if e["episode"]:
        s, ep, title = e["episode"]
        lines.append("")
        lines += wrap('(%d시즌 %d화 "%s")' % (s, ep, title), WIDTH)
    where = "entry of %d" % e["date"]
    return b"".join(johab(l, where) + b"\r\n" for l in lines)


def scan(path):
    """The live dates of an existing database, and the end of its records"""
    data = open(path, "rb").read()
    if data[:4] != b"DGDB" or struct.unpack("<I", data[4:8])[0] != 1:
        raise SystemExit("%s is not a diary database" % path)
    live, pos = {}, 16
    while pos + 16 <= len(data):
        magic, date, length, flags = struct.unpack("<4sIII",
                                                   data[pos:pos + 16])
        if magic != b"DREC" or pos + 16 + length > len(data):
            break
        if not flags & 1:       # Deleted records are simply passed over
            live[date] = pos
        pos += 16 + length
    return set(live), pos


def main():
    src = sys.argv[1]
    db = sys.argv[2] if len(sys.argv) > 2 else "DIARY.DB"
    entries = read_entries(src)
    seen = set()
    for e in entries:
        if e["date"] in seen:
            raise SystemExit("%s:%d: %d appears twice" % (src, e["line"],
                                                          e["date"]))
        seen.add(e["date"])

    if os.path.exists(db):
        existing, end = scan(db)
        fp = open(db, "r+b")
        fp.seek(end)
        fp.truncate()           # Drop a record cut short, as DIARY.EXE does
    else:
        existing = set()
        fp = open(db, "wb")
        fp.write(b"DGDB" + struct.pack("<I", 1) + bytes(8))

    added = skipped = 0
    for e in sorted(entries, key=lambda e: e["date"]):
        if e["date"] in existing:
            skipped += 1
            continue
        text = make_text(e)
        fp.write(b"DREC" + struct.pack("<III", e["date"], len(text), 0))
        fp.write(text)
        added += 1
    fp.close()
    print("added %d entries, %d days already had one" % (added, skipped))


if __name__ == "__main__":
    main()
