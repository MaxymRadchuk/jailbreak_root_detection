//
//  CydiaChecker.swift
//  jailbreak_root_detection
//
//  Created by M on 23/1/2566 BE.
//

import Foundation

class CydiaChecker {

    static func isFound() -> Bool {
        return isFoundDetailed().found
    }

    static func isFoundDetailed() -> (found: Bool, reasons: [String]) {
        #if targetEnvironment(macCatalyst)
            return (false, ["Skipped: running on Mac"])
        #endif

        var reasons: [String] = []
        var found = false

        if FileManager.default.fileExists(atPath: "/Applications/Cydia.app") {
            reasons.append("Found: /Applications/Cydia.app")
            found = true
        } else {
            reasons.append("Not found: /Applications/Cydia.app")
        }

        if FileManager.default.fileExists(atPath: "/Library/MobileSubstrate/MobileSubstrate.dylib") {
            reasons.append("Found: /Library/MobileSubstrate/MobileSubstrate.dylib")
            found = true
        } else {
            reasons.append("Not found: /Library/MobileSubstrate/MobileSubstrate.dylib")
        }

        if FileManager.default.fileExists(atPath: "/bin/bash") {
            reasons.append("Found: /bin/bash")
            found = true
        } else {
            reasons.append("Not found: /bin/bash")
        }

        let system = NSString(string: "system").utf8String
        var s = stat()
        if stat(system, &s) == 0 {
            reasons.append("Found: system() is reachable via stat")
            found = true
        } else {
            reasons.append("Not found: system() via stat")
        }

        return (found, reasons)
    }
}
