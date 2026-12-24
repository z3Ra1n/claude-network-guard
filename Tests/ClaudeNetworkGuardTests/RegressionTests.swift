import XCTest
@testable import ClaudeNetworkGuard

final class RegressionTests: XCTestCase {
    func testAutoDiscoveryWithoutWPADHostIsNotAProxy() {
        let wpad: [String: Any] = ["ProxyAutoDiscoveryEnable": 1, "ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": "http://wpad/wpad.dat"]
        XCTAssertFalse(NativeProtectionPolicy.activeProxy(wpad, autoDiscoveryResolves: { false }))
        XCTAssertTrue(NativeProtectionPolicy.activeProxy(wpad, autoDiscoveryResolves: { true }))
        XCTAssertTrue(NativeProtectionPolicy.activeProxy(["ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": "http://p.example/x.pac"],
                                                        autoDiscoveryResolves: { false }))
        XCTAssertTrue(NativeProtectionPolicy.activeProxy(["HTTPEnable": 1], autoDiscoveryResolves: { false }))
        XCTAssertFalse(NativeProtectionPolicy.activeProxy(["__SCOPED__": ["en0": wpad]], autoDiscoveryResolves: { false }))
    }

    func testSameTeamUpdateIsAcceptedButOtherChangesAreNot() {
        func identity(hash: String = "a", team: String? = "T", id: String = "app.x", valid: Bool = true) -> TargetProfile.Identity {
            .init(bundleID: id, executable: "/Applications/X.app/Contents/MacOS/X", signingID: id, teamID: team, codeHash: hash, signatureValid: valid)
        }
        XCTAssertTrue(identity().accepts(identity(hash: "b")))
        XCTAssertFalse(identity().accepts(identity(hash: "b", team: "U")))
        XCTAssertFalse(identity().accepts(identity(id: "app.y")))
        XCTAssertFalse(identity().accepts(identity(valid: false)))
        XCTAssertFalse(identity(team: nil).accepts(identity(hash: "b", team: nil)))
        XCTAssertTrue(identity(team: nil).accepts(identity(team: nil)))
    }

    func testKernelRouteMatchesSystemTool() async throws {
        let tool = await NativeDiagnostics.command("/sbin/route", ["-n", "get", "1.1.1.1"])
        let line = tool?.text.split(separator: "\n").first { $0.contains("interface:") }
        XCTAssertEqual(NetworkCheck.route(to: "1.1.1.1")?.interface,
                       line?.split(separator: ":").last.map { $0.trimmingCharacters(in: .whitespaces) })
    }

    func testProofRequiresUSBExitAndNoLeak() {
        func proof(tcp: String = "1.1.1.9", forced: String = "", relay: String = "1.1.1.9", quic: Bool = false, udp: String = "", dnsTCP: Bool? = false) -> IsolationProof {
            .init(gid: 501, tcp: tcp, tcpForced: forced, relay: relay, udp: udp, quic: quic, quicForced: false, lan: false, ipv6: false, dnsTCP: dnsTCP)
        }
        XCTAssertTrue(proof().passed(usb: "1.1.1.9", other: "2.2.2.9"))
        XCTAssertFalse(proof(dnsTCP: true).passed(usb: "1.1.1.9", other: "2.2.2.9"))
        XCTAssertFalse(proof(dnsTCP: nil).passed(usb: "1.1.1.9", other: "2.2.2.9"))
        XCTAssertFalse(proof().passed(usb: "1.1.1.9", other: "1.1.1.9"))
        XCTAssertFalse(proof(tcp: "2.2.2.9").passed(usb: "1.1.1.9", other: "2.2.2.9"))
        XCTAssertFalse(proof(forced: "2.2.2.9").passed(usb: "1.1.1.9", other: "2.2.2.9"))
        XCTAssertFalse(proof(relay: "").passed(usb: "1.1.1.9", other: "2.2.2.9"))
        XCTAssertFalse(proof(quic: true).passed(usb: "1.1.1.9", other: "2.2.2.9"))
        XCTAssertFalse(proof(tcp: "").passed(usb: "1.1.1.9", other: "2.2.2.9"))
        // 运营商轮换出口：自检时换到认可组里另一个出口也算 USB；组外或原线路出口仍然不行。
        let group: Set<String> = ["1.1.1.9", "1.1.1.10"]
        XCTAssertFalse(proof(tcp: "1.1.1.10").passed(usb: "1.1.1.9", other: "2.2.2.9"))
        XCTAssertTrue(proof(tcp: "1.1.1.10", relay: "1.1.1.10").passed(usb: "1.1.1.9", other: "2.2.2.9", exits: group))
        XCTAssertFalse(proof(tcp: "3.3.3.3").passed(usb: "1.1.1.9", other: "2.2.2.9", exits: group))
        XCTAssertFalse(proof(tcp: "2.2.2.9").passed(usb: "1.1.1.9", other: "2.2.2.9", exits: group.union(["2.2.2.9"])))
    }

    /// 说明里写着只要命令行工具就能安装，而这些写法要靠完整 Xcode 才带的插件，用了别人就编译不过。
    func testSourcesBuildWithCommandLineToolsOnly() throws {
        let sources = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Sources")
        let files = try XCTUnwrap(FileManager.default.enumerator(at: sources, includingPropertiesForKeys: nil)).compactMap { $0 as? URL }.filter { $0.pathExtension == "swift" }
        XCTAssertGreaterThan(files.count, 30)
        for file in files {
            for (number, line) in try String(contentsOf: file, encoding: .utf8).components(separatedBy: "\n").enumerated() {
                let code = line.components(separatedBy: "//")[0]
                XCTAssertNil(code.range(of: #"@(State|Entry|Animatable|Previewable|Model)\b|#(Preview|Predicate|Expression)\b"#, options: .regularExpression),
                             "\(file.lastPathComponent):\(number + 1) 改用 ViewState 或普通写法")
            }
        }
    }
}
