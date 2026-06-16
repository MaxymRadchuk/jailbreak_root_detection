//
//  JailbreakRootDetection.swift
//  jailbreak_root_detection
//
//  Created by M on 24/1/2566 BE.
//

import Foundation
import IOSSecuritySuite
import UIKit

class JailbreakRootDetection {
    
    func checkJailBroken() -> Bool {
        let isJailBroken = UIDevice.current.isJailBroken
        let amJailbroken = IOSSecuritySuite.amIJailbroken()
        let amReverseEngineered = ReverseEngineeringChecker.amIReverseEngineered()
        let amProxied = IOSSecuritySuite.amIProxied()
        let fridaFound = FridaChecker.isFound()
        let cydiaFound = CydiaChecker.isFound()
        
        return isJailBroken
        || amJailbroken
        || amReverseEngineered
        || amProxied
        || fridaFound
        || cydiaFound
    }

    func checkJail() -> Bool {
        let isJailBroken = UIDevice.current.isJailBroken
        let amJailbroken = IOSSecuritySuite.amIJailbroken()
        
        return isJailBroken
        || amJailbroken
    }

    func checkDebugged() -> Bool {
        return IOSSecuritySuite.amIDebugged()
    }

    func checkReverseEngineered() -> Bool {
        return ReverseEngineeringChecker.amIReverseEngineered()
    }

    func checkProxied() -> Bool {
        return IOSSecuritySuite.amIProxied()
    }

    func checkFrida() -> Bool {
        return FridaChecker.isFound()
    }

    func checkCydia() -> Bool {
        return CydiaChecker.isFound()
    }
    
    func checkRealDevice() -> Bool {
        let isSimulator = UIDevice.current.isSimulator
        let amEmulator = IOSSecuritySuite.amIRunInEmulator()
        
        return !isSimulator && !amEmulator
    }
    
    func checkTampered(bundleId: String) -> Bool {
        return IOSSecuritySuite.amITampered([.bundleID(bundleId)]).result
    }

    /// Runs every check and returns a human-readable, multi-line report explaining
    /// which checks failed and why, e.g.:
    /// ```
    /// isJailBroken: true
    ///   - Suspicious apps found: /Applications/Cydia.app
    /// isProxied: true
    ///   - HTTP proxy 127.0.0.1:8888
    /// ```
    func checkAllDetailed() -> String {
        let deviceJailbreak = UIDevice.current.jailBrokenDetailed
        let suiteJailbreak = IOSSecuritySuite.amIJailbrokenWithFailedChecks()
        let isJailBroken = deviceJailbreak.isJailBroken || suiteJailbreak.jailbroken
        let suiteJailbreakReasons = suiteJailbreak.failedChecks.isEmpty
            ? ["Not found: IOSSecuritySuite jailbreak indicators"]
            : suiteJailbreak.failedChecks.map { $0.failMessage }
        let jailBreakReasons = deviceJailbreak.reasons + suiteJailbreakReasons

        let cydia = CydiaChecker.isFoundDetailed()
        let frida = FridaChecker.isFoundDetailed()
        let reverseEngineered = ReverseEngineeringChecker.amIReverseEngineeredDetailed()
        let proxy = proxyStatusDetailed()
        let isDebugged = checkDebugged()
        let debuggedReasons = isDebugged ? ["Found: debugger attached"] : ["Not found: debugger"]

        let isSimulator = UIDevice.current.isSimulator
        let amEmulator = IOSSecuritySuite.amIRunInEmulator()
        let isRealDevice = !isSimulator && !amEmulator
        let realDeviceReasons = [
            isSimulator ? "Found: running on iOS Simulator" : "Not found: iOS Simulator",
            amEmulator ? "Found: emulator runtime characteristics" : "Not found: emulator runtime characteristics"
        ]

        let sections: [(name: String, result: Bool, reasons: [String])] = [
            ("isJailBroken", isJailBroken, jailBreakReasons),
            ("isCydiaFound", cydia.found, cydia.reasons),
            ("isFridaFound", frida.found, frida.reasons),
            ("isReverseEngineered", reverseEngineered.result, reverseEngineered.reasons),
            ("isProxied", proxy.isProxied, proxy.reasons),
            ("isDebugged", isDebugged, debuggedReasons),
            ("isRealDevice", isRealDevice, realDeviceReasons)
        ]

        return sections.map(formatSection).joined(separator: "\n")
    }

    private func formatSection(_ section: (name: String, result: Bool, reasons: [String])) -> String {
        var lines = ["\(section.name): \(section.result)"]
        lines.append(contentsOf: section.reasons.map { "  - \($0)" })
        return lines.joined(separator: "\n")
    }

    /// `IOSSecuritySuite.amIProxied()` only exposes a Bool, so the proxy settings are
    /// inspected directly here to also surface the proxy host/port.
    private func proxyStatusDetailed() -> (isProxied: Bool, reasons: [String]) {
        guard let unmanagedSettings = CFNetworkCopySystemProxySettings(),
              let settings = unmanagedSettings.takeRetainedValue() as? [String: Any] else {
            return (false, ["Not found: system proxy settings"])
        }

        var reasons: [String] = []
        if let host = settings["HTTPProxy"] as? String {
            let port = settings["HTTPPort"].map { "\($0)" } ?? "unknown"
            reasons.append("Found: HTTP proxy \(host):\(port)")
        } else {
            reasons.append("Not found: HTTP proxy")
        }
        if let host = settings["HTTPSProxy"] as? String {
            let port = settings["HTTPSPort"].map { "\($0)" } ?? "unknown"
            reasons.append("Found: HTTPS proxy \(host):\(port)")
        } else {
            reasons.append("Not found: HTTPS proxy")
        }

        let isProxied = settings.keys.contains("HTTPProxy") || settings.keys.contains("HTTPSProxy")
        return (isProxied, reasons)
    }
}
