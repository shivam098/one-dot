// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "OneDotApple",
    platforms: [
        .macOS(.v14),
        .iOS(.v17)
    ],
    products: [
        .library(name: "OneDotCore", targets: ["OneDotCore"]),
        .executable(name: "OneDotMac", targets: ["OneDotMac"])
    ],
    targets: [
        .target(
            name: "OneDotCore",
            path: "Sources/OneDotCore"
        ),
        .executableTarget(
            name: "OneDotMac",
            dependencies: ["OneDotCore"],
            path: "Sources/OneDotMac"
        ),
        .testTarget(
            name: "OneDotCoreTests",
            dependencies: ["OneDotCore"],
            path: "Tests/OneDotCoreTests"
        )
    ]
)
