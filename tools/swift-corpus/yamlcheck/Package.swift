// swift-tools-version:5.9
// SPDX-License-Identifier: Apache-2.0
// Swift metadata acceptance driver (docs/plans/2026-12-05-swift-metadata.md): Yams and swift-collections, linked
// statically into one executable. build.sh points the dependencies at the fetched release sources.
import PackageDescription

let package = Package(
    name: "yamlcheck",
    dependencies: [
        .package(path: "../sources/Yams-5.1.3"),
        .package(path: "../sources/swift-collections-1.1.4"),
    ],
    targets: [
        .executableTarget(
            name: "yamlcheck",
            dependencies: [
                .product(name: "Yams", package: "Yams-5.1.3"),
                .product(name: "Collections", package: "swift-collections-1.1.4"),
            ]
        ),
    ]
)
