// swift-tools-version:5.7
import PackageDescription

let package = Package(
    name: "Informant",
    platforms: [.macOS(.v11)],
    targets: [
        // Platform-neutral logic; builds and tests on Linux too.
        .target(name: "InformantCore"),
        .target(name: "DNSParser", dependencies: ["InformantCore"]),
        .target(name: "GeoIP", dependencies: ["InformantCore"]),
        .target(name: "WorldMap"),

        // Thin C layer over Darwin APIs (libproc, BPF, sandbox, NetworkStatistics, posix_spawn) and zlib.
        .target(name: "CInformant", linkerSettings: [.linkedLibrary("z", .when(platforms: [.macOS]))]),

        .executableTarget(name: "informantd", dependencies: ["InformantCore", "GeoIP", "CInformant"]),
        .executableTarget(name: "informant-dns", dependencies: ["InformantCore", "DNSParser", "CInformant"]),
        .executableTarget(name: "informant-feeds", dependencies: ["InformantCore", "CInformant"]),
        .executableTarget(name: "Informant", dependencies: ["InformantCore", "GeoIP", "WorldMap"]),

        .testTarget(name: "InformantCoreTests", dependencies: ["InformantCore"]),
        .testTarget(name: "DNSParserTests", dependencies: ["DNSParser", "InformantCore"]),
        .testTarget(name: "GeoIPTests", dependencies: ["GeoIP", "InformantCore"]),
        .testTarget(name: "WorldMapTests", dependencies: ["WorldMap"]),
    ]
)
