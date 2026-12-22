// swift-tools-version: 5.9
// The swift-tools-version declares the minimum version of Swift required to build this package.

import Foundation
import PackageDescription

// What the app leaves out of the plugin, read when the package is resolved: "0"
// leaves the code out, anything else (or nothing) keeps it. After a change, run
// `flutter clean` so that the package is resolved again.
//   NECESSARY_LOCATION=0    no Core Location: the location measurements are not
//                           measured, and nothing asks for the permission
//   NECESSARY_BIOMETRICS=0  no Face ID or Touch ID: step-up only with the passcode
let environment = ProcessInfo.processInfo.environment
let leftOut: [SwiftSetting] = [
    ("NECESSARY_LOCATION", "NECESSARY_NO_LOCATION"),
    ("NECESSARY_BIOMETRICS", "NECESSARY_NO_BIOMETRICS"),
].compactMap { variable, condition in
    environment[variable]?.trimmingCharacters(in: .whitespaces) == "0" ? .define(condition) : nil
}

let package = Package(
    name: "necessary",
    platforms: [
        .iOS("15.0")
    ],
    products: [
        .library(name: "necessary", targets: ["necessary"])
    ],
    dependencies: [
        .package(name: "FlutterFramework", path: "../FlutterFramework")
    ],
    targets: [
        .target(
            name: "necessary",
            dependencies: [
                .product(name: "FlutterFramework", package: "FlutterFramework")
            ],
            resources: [
                // If your plugin requires a privacy manifest, for example if it uses any required
                // reason APIs, update the PrivacyInfo.xcprivacy file to describe your plugin's
                // privacy impact, and then uncomment these lines. For more information, see
                // https://developer.apple.com/documentation/bundleresources/privacy_manifest_files
                // .process("PrivacyInfo.xcprivacy"),

                // If you have other resources that need to be bundled with your plugin, refer to
                // the following instructions to add them:
                // https://developer.apple.com/documentation/xcode/bundling-resources-with-a-swift-package
            ],
            swiftSettings: leftOut
        )
    ]
)
