.PHONY: build test bundle install uninstall clean worldmap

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

# Regenerate Resources/world.bin from Natural Earth GeoJSON (110m shapes, 50m labels).
worldmap:
	curl -fsSL -o /tmp/ne110.geojson https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_admin_0_countries.geojson
	curl -fsSL -o /tmp/ne50.geojson https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_50m_admin_0_countries.geojson
	python3 scripts/make-worldmap.py /tmp/ne110.geojson /tmp/ne50.geojson Resources/world.bin
