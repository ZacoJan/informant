#!/usr/bin/env python3
"""Convert Natural Earth GeoJSON into Informant's compact map files.

Usage:
  make-worldmap.py world SHAPES.geojson LABELS.geojson out.bin
  make-worldmap.py states LINES.geojson PROVINCES.geojson out.bin

world: shapes come from the first file, label positions and names from the
second, so small countries (SG, HK, MT, ...) still get a name and a position. Used twice:
110m shapes for the whole world, and 50m shapes for when the map is zoomed in.
states: the borders and names of states and provinces, shown when zoomed in.

Format (little endian):
  magic  "INFWMAP1"
  u16    country count
  per country:
    2 bytes ISO 3166-1 alpha-2 (ASCII)
    f32    label longitude, f32 label latitude
    u8     name length, name bytes (UTF-8)
    u16    polygon ring count
    per ring: u16 point count, then i16 lon*100, i16 lat*100 per point

  magic  "INFSTAT1"
  u32    line count, u32 name count
  per line: u16 point count, then i16 lon*100, i16 lat*100 per point
  per name: 2 bytes country, i16 lon*100, i16 lat*100, u8 length + UTF-8
"""
import json
import struct
import sys


def iso(props):
    for key in ("ISO_A2_EH", "ISO_A2"):
        v = props.get(key, "-99")
        if len(v) == 2 and v.isalpha():
            return v.upper()
    return None


def rings(geom):
    if geom["type"] == "Polygon":
        polys = [geom["coordinates"]]
    elif geom["type"] == "MultiPolygon":
        polys = geom["coordinates"]
    else:
        return []
    # Outer rings only, to keep drawing simple. The app draws countries that lie inside others on top.
    return [poly[0] for poly in polys]


def simplify(points, tolerance):
    """Drops points that are closer than `tolerance` degrees to the line without them."""
    keep = {0, len(points) - 1}
    stack = [(0, len(points) - 1)]
    while stack:
        a, b = stack.pop()
        (ax, ay), (bx, by) = points[a][:2], points[b][:2]
        dx, dy = bx - ax, by - ay
        size = dx * dx + dy * dy
        worst, at = tolerance * tolerance, None
        for i in range(a + 1, b):
            x, y = points[i][0] - ax, points[i][1] - ay
            t = max(0, min(1, (x * dx + y * dy) / size)) if size else 0
            d = (x - t * dx) ** 2 + (y - t * dy) ** 2
            if d > worst:
                worst, at = d, i
        if at is not None:
            keep.add(at)
            stack += [(a, at), (at, b)]
    return [points[i] for i in sorted(keep)]


def packed(points):
    return struct.pack("<H", len(points)) + b"".join(
        struct.pack("<hh", round(p[0] * 100), round(p[1] * 100)) for p in points)


def states(lines_path, names_path, out_path):
    lines, names = [], []
    for f in json.load(open(lines_path))["features"]:
        g = f["geometry"]
        if not g:
            continue
        for line in [g["coordinates"]] if g["type"] == "LineString" else g["coordinates"]:
            lines.append(packed(simplify(line, 0.03)))
    for f in json.load(open(names_path))["features"]:
        p = f["properties"]
        name, code = p.get("name_en") or p.get("name"), p.get("iso_a2") or ""
        if name and len(name) < 60 and len(code) == 2 and code.isalpha() and p.get("longitude") is not None:
            raw = name.encode()[:255]
            names.append(code.encode() + struct.pack(
                "<hhB", round(p["longitude"] * 100), round(p["latitude"] * 100), len(raw)) + raw)
    out = b"INFSTAT1" + struct.pack("<II", len(lines), len(names)) + b"".join(lines + names)
    open(out_path, "wb").write(out)
    print(f"{len(lines)} lines, {len(names)} names, {len(out)} bytes -> {out_path}")


def main():
    kind, first, second, out_path = sys.argv[1:5]
    if kind == "states":
        return states(first, second, out_path)
    shapes = json.load(open(first))["features"]
    labels = json.load(open(second))["features"]

    countries = {}
    for f in labels:
        p = f["properties"]
        code = iso(p)
        if not code or code in countries:
            continue
        countries[code] = {
            "name": p["NAME"],
            "x": float(p["LABEL_X"]),
            "y": float(p["LABEL_Y"]),
            "rings": [],
        }
    for f in shapes:
        code = iso(f["properties"])
        if not code:
            continue
        entry = countries.setdefault(code, {
            "name": f["properties"]["NAME"],
            "x": float(f["properties"]["LABEL_X"]),
            "y": float(f["properties"]["LABEL_Y"]),
            "rings": [],
        })
        entry["rings"].extend(rings(f["geometry"]))

    out = bytearray(b"INFWMAP1")
    out += struct.pack("<H", len(countries))
    for code in sorted(countries):
        c = countries[code]
        name = c["name"].encode("utf-8")[:255]
        out += code.encode("ascii")
        out += struct.pack("<ffB", c["x"], c["y"], len(name)) + name
        out += struct.pack("<H", len(c["rings"]))
        for ring in c["rings"]:
            # Meant for the 50m shapes. The 110m ones are coarse already.
            out += packed(simplify(ring, 0.02))
    open(out_path, "wb").write(out)
    print(f"{len(countries)} countries, {len(out)} bytes -> {out_path}")


if __name__ == "__main__":
    main()
