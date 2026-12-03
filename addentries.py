#!/usr/bin/env python3
"""
Add diary entries written in a UTF-8 text file to DIARY.DB.

The text file holds entries like this:

    @1989-09-21 1 1 Pilot
    The text of the entry, in as many lines as needed.
    An empty line starts a new paragraph.

The header line gives the date, then optionally the season, the episode and
its title, which are added as a last line "(1시즌 1화 "Pilot")".  An entry
about more than one episode has a line "@+ season episode title" for each
further one, right after the header.  Lines starting with # are comments.

Each entry gets the date prefix the diary program uses ("1989년 9월 21일...
"), is wrapped to the 60 cells of the writing area and stored in Johab, as
plain (not encrypted) text; DIARY.EXE encrypts them the next time it
starts.  Days that already have an entry in the database are left alone,
unless --replace is given: then their entries are replaced.  Do not run
this while DIARY.EXE has the database open.

usage: python addentries.py [--replace] entries.txt [DIARY.DB]
"""
import os
import re
import struct
import sys

WIDTH = 60
F_DELETED = 1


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
        more = re.match(r"@\+\s+(\d+)\s+(\d+)\s+(.*)$", line)
        if m:
            y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
            cur = {"date": y * 10000 + mo * 100 + d, "y": y, "m": mo,
                   "d": d, "paras": [[]], "line": n, "episodes": []}
            if m.group(4):
                cur["episodes"].append((int(m.group(4)), int(m.group(5)),
                                        m.group(6).strip()))
            entries.append(cur)
        elif more:
            if cur is None or any(cur["paras"]) or not cur["episodes"]:
                raise SystemExit("%s:%d: @+ must follow a header with an "
                                 "episode" % (path, n))
            cur["episodes"].append((int(more.group(1)), int(more.group(2)),
                                    more.group(3).strip()))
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
    if e["episodes"]:
        lines.append("")
        for s, ep, title in e["episodes"]:
            lines += wrap('(%d시즌 %d화 "%s")' % (s, ep, title), WIDTH)
    where = "entry of %d" % e["date"]
    return b"".join(johab(l, where) + b"\r\n" for l in lines)


def scan(path):
    """The live records of an existing database (date -> offset of the
    record header), and the end of its records"""
    data = open(path, "rb").read()
    if data[:4] != b"DGDB" or struct.unpack("<I", data[4:8])[0] != 1:
        raise SystemExit("%s is not a diary database" % path)
    live, pos = {}, 16
    while pos + 16 <= len(data):
        magic, date, length, flags = struct.unpack("<4sIII",
                                                   data[pos:pos + 16])
        if magic != b"DREC" or pos + 16 + length > len(data):
            break
        if not flags & F_DELETED:   # Deleted records are simply passed over
            live[date] = (pos, flags)
        pos += 16 + length
    return live, pos


def main():
    args = sys.argv[1:]
    replace = "--replace" in args
    args = [a for a in args if a != "--replace"]
    if not args:
        raise SystemExit(__doc__)
    src = args[0]
    db = args[1] if len(args) > 1 else "DIARY.DB"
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
        existing, end = {}, 16
        fp = open(db, "wb")
        fp.write(b"DGDB" + struct.pack("<I", 1) + bytes(8))

    added = replaced = skipped = 0
    for e in sorted(entries, key=lambda e: e["date"]):
        old = existing.get(e["date"])
        if old and not replace:
            skipped += 1
            continue
        text = make_text(e)
        fp.seek(0, os.SEEK_END)
        fp.write(b"DREC" + struct.pack("<III", e["date"], len(text), 0))
        fp.write(text)
        if old:                 # As DIARY.EXE does: new record first,
            fp.flush()          # then the old one is marked deleted
            pos, flags = old
            fp.seek(pos + 12)
            fp.write(struct.pack("<I", flags | F_DELETED))
            replaced += 1
        else:
            added += 1
    fp.close()
    print("added %d entries, replaced %d, %d days already had one"
          % (added, replaced, skipped))


if __name__ == "__main__":
    main()
