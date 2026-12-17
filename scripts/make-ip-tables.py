#!/usr/bin/env python3
"""Shrink DB-IP's free databases to the tables Informant ships.

Usage:
  make-ip-tables.py countries dbip-country-lite-YYYY-MM.mmdb out.bin
  make-ip-tables.py places dbip-city-lite-YYYY-MM.mmdb out.bin

countries: the country of every address, exactly as in the database.
places: the towns behind the map, per 256 IPv4 addresses (/24) and per IPv6 /40.
Towns close together in the same state are merged into one place, named after
the one with the most addresses.

Format (little endian):
  magic  "INFIPTB1"
  u32    record count, record size, size of the names
  records: 2 bytes country. For places also i16 lat*100, i16 lon*100, u32 start of its name
  names: per place u8 length + state, u8 length + town (UTF-8)
  IPv4 ranges, then IPv6 ranges. Each is:
    u8 low address bits left out, u8 key size in bytes
    u32 range count, u32 data size
    15 keys: the most common steps from one range to the next
    index, one entry per 128 ranges: key of the first one, u32 offset into the data
    data, per range: one byte, high half: which of the 15 values used last in this group
      (0 = the latest, 15 = none of them: a varint follows), low half: which of the common
      steps (15 = none of them: u8 shift and a varint follow, after the value)
  A key is an address without the bits left out. A value is a record number + 1,
  or 0 for none. A range runs up to the next one.
"""
import collections
import struct
import sys

GRID = 0.5
GROUP = 128
RECENT = 15
V4_BITS, V6_BITS = 24, 40


class Database:
    """Reads MaxMind DB files."""

    def __init__(self, path):
        self.b = open(path, "rb").read()
        start = self.b.rfind(b"\xab\xcd\xefMaxMind.com") + 14
        meta = self.decode(start, start)[0]
        assert meta["ip_version"] == 6 and meta["record_size"] in (24, 28), "unexpected layout"
        self.nodes = meta["node_count"]
        self.width = meta["record_size"] // 4
        self.data = self.nodes * self.width + 16
        self.v4 = 0
        for _ in range(96):
            self.v4 = self.child(self.v4, 0)

    def child(self, node, side):
        b, o = self.b, node * self.width
        if self.width == 6:
            return int.from_bytes(b[o + 3 * side:o + 3 * side + 3], "big")
        if side == 0:
            return (b[o + 3] & 0xF0) << 20 | b[o] << 16 | b[o + 1] << 8 | b[o + 2]
        return (b[o + 3] & 0x0F) << 24 | b[o + 4] << 16 | b[o + 5] << 8 | b[o + 6]

    def decode(self, p, base):
        b = self.b
        c = b[p]
        p += 1
        kind = c >> 5
        if kind == 1:
            size, v = (c >> 3) & 3, c & 7
            n = size + 1
            raw = int.from_bytes(b[p:p + n], "big")
            target = raw if size == 3 else (v << 8 * n | raw) + (0, 2048, 526336)[size]
            return self.decode(base + target, base)[0], p + n
        if kind == 0:
            kind = 7 + b[p]
            p += 1
        n = c & 31
        if n >= 29:
            extra = n - 28
            n = (29, 285, 65821)[extra - 1] + int.from_bytes(b[p:p + extra], "big")
            p += extra
        if kind == 2:
            return b[p:p + n].decode(), p + n
        if kind == 3:
            return struct.unpack(">d", b[p:p + 8])[0], p + 8
        if kind == 15:
            return struct.unpack(">f", b[p:p + 4])[0], p + 4
        if kind in (5, 6, 8, 9, 10):
            return int.from_bytes(b[p:p + n], "big"), p + n
        if kind == 7:
            out = {}
            for _ in range(n):
                key, p = self.decode(p, base)
                out[key], p = self.decode(p, base)
            return out, p
        if kind == 11:
            out = []
            for _ in range(n):
                v, p = self.decode(p, base)
                out.append(v)
            return out, p
        if kind == 14:
            return bool(n), p
        raise ValueError(f"unsupported type {kind}")

    def leaves(self, root, width, skip=None):
        """Yields (first address, prefix length, data offset or None) in address order."""
        stack = [(root, 0, 0)]
        while stack:
            node, depth, bits = stack.pop()
            if node >= self.nodes:
                off = node - self.nodes - 16
                yield bits, depth, off if off >= 0 else None
            elif node == skip:
                yield bits, depth, None
            else:
                stack.append((self.child(node, 1), depth + 1, bits | 1 << (width - 1 - depth)))
                stack.append((self.child(node, 0), depth + 1, bits))


def english(record):
    return (record.get("names") or {}).get("en", "")


class Places:
    def __init__(self, db):
        self.db = db
        self.by_offset = {}
        self.cells = {}
        self.towns = []  # per cell: Counter of (town, lat, lon) by addresses

    def cell(self, off):
        """The merged place and the town of a record, or None if only the country is known."""
        if off in self.by_offset:
            return self.by_offset[off]
        v = self.db.decode(self.db.data + off, self.db.data)[0]
        code = v.get("country", {}).get("iso_code", "")
        state = english((v.get("subdivisions") or [{}])[0])
        # "San Francisco (Financial District)" is shown as San Francisco.
        town = english(v.get("city", {})).split(" (")[0]
        at = v.get("location", {})
        out = None
        if len(code) == 2 and (town or state) and "latitude" in at and "longitude" in at:
            lat, lon = at["latitude"], at["longitude"]
            if (lat, lon) != (0, 0):
                key = (code, state, round(lat / GRID), round(lon / GRID))
                i = self.cells.setdefault(key, len(self.cells))
                if i == len(self.towns):
                    self.towns.append(collections.Counter())
                out = (i, (town, round(lat * 100), round(lon * 100)))
        self.by_offset[off] = out
        return out

    def ranges(self, root, width, bits, skip=None):
        """Ranges of blocks; a block with several places gets the one with most addresses."""
        out, last = [], -1
        shift = width - bits
        block, share = None, collections.Counter()

        def add(start, place):
            nonlocal last
            if place != last:
                out.append((start, place))
                last = place

        for first, depth, off in self.db.leaves(root, width, skip):
            found = self.cell(off) if off is not None else None
            place = None
            if found:
                place = found[0]
                if width == 32:
                    self.towns[place][found[1]] += 1 << (32 - depth)
                else:
                    self.towns[place][found[1]] += 1
            b = first >> shift
            if share and b != block:
                add(block, share.most_common(1)[0][0])
                share.clear()
            if depth <= bits:
                add(b, place)
            else:
                block = b
                share[place] += 1 << (width - depth)
        if share:
            add(block, share.most_common(1)[0][0])
        return out


def varint(n, out):
    while n > 127:
        out.append(n & 127 | 128)
        n >>= 7
    out.append(n)


def short(text):
    raw = text.encode()[:255].decode("utf-8", "ignore").encode()
    return bytes([len(raw)]) + raw


def family(ranges, left_out, key_size):
    """Packs (key, value) pairs in address order."""
    key = lambda n: n.to_bytes(key_size, "little")
    steps = collections.Counter(b[0] - a[0] for a, b in zip(ranges, ranges[1:]))
    common = [s for s, _ in steps.most_common(15)]
    common += [0] * (15 - len(common))
    code = {s: i for i, s in reversed(list(enumerate(common))) if s}
    index, data = bytearray(), bytearray()
    for i, (start, value) in enumerate(ranges):
        if i % GROUP == 0:
            index += key(start) + struct.pack("<I", len(data))
            step, recent = 0, []
        else:
            step = code.get(start - ranges[i - 1][0], 15)
        slot = recent.index(value) if value in recent else 15
        data.append(slot << 4 | step)
        if slot == 15:
            varint(value, data)
        else:
            recent.pop(slot)
        recent = [value] + recent[:RECENT - 1]
        if step == 15:
            n = start - ranges[i - 1][0]
            shift = (n & -n).bit_length() - 1
            data.append(shift)
            varint(n >> shift, data)
    return struct.pack("<BBII", left_out, key_size, len(ranges), len(data)) + b"".join(map(key, common)) + index + data


def write(path, records, record_size, names, families):
    out = b"INFIPTB1" + struct.pack("<III", len(records) // record_size, record_size, len(names)) + records + names
    out += b"".join(families)
    open(path, "wb").write(out)
    print(f"{len(records) // record_size} records, {len(out)} bytes -> {path}")


def numbered(families):
    """Gives the most common values the smallest numbers. None stays 0."""
    used = collections.Counter(v for f in families for _, v in f if v is not None)
    order = [v for v, _ in used.most_common()]
    number = {v: i + 1 for i, v in enumerate(order)}
    number[None] = 0
    return order, [[(start, number[v]) for start, v in f] for f in families]


def countries(db, out_path):
    codes = {None: None}

    def code(off):
        if off not in codes:
            c = db.decode(db.data + off, db.data)[0].get("country", {}).get("iso_code", "")
            codes[off] = c if len(c) == 2 else None
        return codes[off]

    def ranges(root, width, skip=None):
        out = []
        for first, _, off in db.leaves(root, width, skip):
            if not out or out[-1][1] != code(off):
                out.append((first, code(off)))
        return out

    order, (v4, v6) = numbered([ranges(db.v4, 32), ranges(0, 128, skip=db.v4)])
    write(out_path, "".join(order).encode("ascii"), 2, b"", [family(v4, 0, 4), family(v6, 0, 16)])


def towns(db, out_path):
    places = Places(db)
    order, (v4, v6) = numbered(
        [places.ranges(db.v4, 32, V4_BITS), places.ranges(0, 128, V6_BITS, skip=db.v4)])
    keys = {i: key for key, i in places.cells.items()}
    table, names = bytearray(), bytearray()
    for p in order:
        code, state = keys[p][:2]
        (town, lat, lon), _ = places.towns[p].most_common(1)[0]
        table += code.encode("ascii") + struct.pack("<hhI", lat, lon, len(names))
        names += short(state) + short(town)
    write(out_path, table, 10, names, [family(v4, 32 - V4_BITS, 4), family(v6, 128 - V6_BITS, 8)])


def main():
    kind, path, out_path = sys.argv[1:4]
    {"countries": countries, "places": towns}[kind](Database(path), out_path)


if __name__ == "__main__":
    main()
