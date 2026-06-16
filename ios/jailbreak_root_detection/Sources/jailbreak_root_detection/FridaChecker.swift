//
//  FridaChecker.swift
//  jailbreak_root_detection
//
//  Created by M on 23/1/2566 BE.
//

import Foundation


class FridaChecker {

    static func isFound() -> Bool {
        return isFoundDetailed().found
    }

    static func isFoundDetailed() -> (found: Bool, reasons: [String]) {
        var reasons: [String] = []
        var found = false

        if FileManager.default.fileExists(atPath: "/usr/bin/frida-server") {
            reasons.append("Found: /usr/bin/frida-server")
            found = true
        } else {
            reasons.append("Not found: /usr/bin/frida-server")
        }

        if FileManager.default.fileExists(atPath: "/usr/lib/libfrida-core.dylib") {
            reasons.append("Found: /usr/lib/libfrida-core.dylib")
            found = true
        } else {
            reasons.append("Not found: /usr/lib/libfrida-core.dylib")
        }

        return (found, reasons)
    }
}
