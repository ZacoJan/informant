.PHONY: build test bundle install uninstall clean worldmap places

build:
	swift build -c release --arch arm64

test:
	swift test

bundle:
	scripts/bundle.sh

install: bundle
	sudo scripts/install.sh --from "$$(ls -d dist/informant-*-arm64 | tail -1)"

uninstall:
	sudo scripts/uninstall.sh

clean:
	rm -rf .build dist

# Regenerate the map files from Natural Earth GeoJSON (public domain).
NE = https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson
worldmap:
	for f in ne_110m_admin_0_countries ne_50m_admin_0_countries \
		ne_10m_admin_1_states_provinces_lines ne_10m_admin_1_states_provinces; do \
		curl -fsSL -o /tmp/$$f.geojson $(NE)/$$f.geojson || exit 1; done
	python3 scripts/make-worldmap.py world /tmp/ne_110m_admin_0_countries.geojson /tmp/ne_50m_admin_0_countries.geojson Resources/world.bin
	python3 scripts/make-worldmap.py world /tmp/ne_50m_admin_0_countries.geojson /tmp/ne_50m_admin_0_countries.geojson Resources/world-detail.bin
	python3 scripts/make-worldmap.py states /tmp/ne_10m_admin_1_states_provinces_lines.geojson /tmp/ne_10m_admin_1_states_provinces.geojson Resources/states.bin

# Regenerate Resources/places.bin: make places MONTH=2026-12
places:
	curl -fsSL https://download.db-ip.com/free/dbip-city-lite-$(MONTH).mmdb.gz | gunzip > /tmp/dbip-city-lite.mmdb
	python3 scripts/make-places.py /tmp/dbip-city-lite.mmdb Resources/places.bin
