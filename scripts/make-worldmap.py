#!/usr/bin/env python3
"""Convert Natural Earth GeoJSON into Informant's compact world map binary.

Usage: make-worldmap.py ne_110m_admin_0_countries.geojson ne_50m_admin_0_countries.geojson out.bin

Shapes come from the 110m file; centroids and names come from the 50m file so
small countries (SG, HK, MT, ...) still get a map dot.

Format (little endian):
  magic  "INFWMAP1"
  u16    country count
  per country:
    2 bytes ISO 3166-1 alpha-2 (ASCII)
    f32    label longitude, f32 label latitude
    u8     name length, name bytes (UTF-8)
    u16    polygon ring count
    per ring: u16 point count, then i16 lon*100, i16 lat*100 per point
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
    # Outer rings only: 110m holes are negligible and this keeps drawing simple.
    return [poly[0] for poly in polys]


def main():
    shapes_path, labels_path, out_path = sys.argv[1:4]
    shapes = json.load(open(shapes_path))["features"]
    labels = json.load(open(labels_path))["features"]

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
            out += struct.pack("<H", len(ring))
            for lon, lat in ring:
                out += struct.pack("<hh", round(lon * 100), round(lat * 100))
    open(out_path, "wb").write(out)
    print(f"{len(countries)} countries, {len(out)} bytes -> {out_path}")


if __name__ == "__main__":
    main()
