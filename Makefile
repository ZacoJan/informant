.PHONY: build bundle install uninstall clean worldmap ip-tables

build:
	swift build -c release --arch arm64

bundle:
	scripts/bundle.sh

install: bundle
	sudo scripts/install.sh --from "$$(ls -d dist/informant-*-arm64 | tail -1)"

uninstall:
	sudo scripts/uninstall.sh

clean:
	rm -rf .build dist

# Regenerate the map files from Natural Earth GeoJSON (public domain), at a fixed commit.
# Every download must match scripts/data.sha256: a changed source is a deliberate update
# of both, never a surprise. The committed tables rebuild byte for byte from these.
NE = https://raw.githubusercontent.com/nvkelso/natural-earth-vector/ca96624a56bd078437bca8184e78163e5039ad19/geojson
CHECK = (cd $(DATA) && grep -q " $(1)$$" ../../scripts/data.sha256 \
	&& grep " $(1)$$" ../../scripts/data.sha256 | shasum -a 256 -c -) || exit 1
# Not in /tmp, where other users could put files of the same name first.
DATA = .build/data
worldmap:
	mkdir -p $(DATA)
	for f in ne_110m_admin_0_countries ne_50m_admin_0_countries \
		ne_10m_admin_1_states_provinces_lines ne_10m_admin_1_states_provinces; do \
		curl -fsSL -o $(DATA)/$$f.geojson $(NE)/$$f.geojson || exit 1; \
		$(call CHECK,$$f.geojson); done
	python3 scripts/make-worldmap.py world $(DATA)/ne_110m_admin_0_countries.geojson $(DATA)/ne_50m_admin_0_countries.geojson Resources/world.bin
	python3 scripts/make-worldmap.py world $(DATA)/ne_50m_admin_0_countries.geojson $(DATA)/ne_50m_admin_0_countries.geojson Resources/world-detail.bin
	python3 scripts/make-worldmap.py states $(DATA)/ne_10m_admin_1_states_provinces_lines.geojson $(DATA)/ne_10m_admin_1_states_provinces.geojson Resources/states.bin

# Regenerate the country and town tables: make ip-tables MONTH=2026-12. For a new month,
# put the new files' SHA-256 in scripts/data.sha256 after checking them.
ip-tables:
	mkdir -p $(DATA)
	for f in country city; do \
		curl -fsSL -o $(DATA)/$$f.mmdb.gz https://download.db-ip.com/free/dbip-$$f-lite-$(MONTH).mmdb.gz || exit 1; \
		$(call CHECK,$$f.mmdb.gz); \
		gunzip -c $(DATA)/$$f.mmdb.gz > $(DATA)/$$f.mmdb || exit 1; done
	python3 scripts/make-ip-tables.py countries $(DATA)/country.mmdb Resources/countries.bin
	python3 scripts/make-ip-tables.py places $(DATA)/city.mmdb Resources/places.bin
