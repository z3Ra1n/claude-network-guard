import XCTest
import GuardCore
@testable import ClaudeNetworkGuard

final class LineCheckTests: XCTestCase {
    /// 2026-12-14：热点检查连着两次因为查不到运营商失败，当时查询只问一次。
    func testCarrierLookupRetriesThenAsksPublicDNS() async {
        var asked: [String?] = []
        let answer = await NativeDiagnostics.firstAnswer("1.2.3.4.origin.asn.cymru.com") { _, server in
            asked.append(server)
            return server == "1.1.1.1" ? "45143 | 1.2.3.0/21 | SG | apnic | 2010-01-01" : nil
        }
        XCTAssertEqual(answer, "45143 | 1.2.3.0/21 | SG | apnic | 2010-01-01")
        XCTAssertEqual(asked, [nil, nil, "1.1.1.1"], "本机 DNS 先问两次，再问公共 DNS，拿到答复就停")

        asked = []
        let none = await NativeDiagnostics.firstAnswer("x") { _, server in asked.append(server); return nil }
        XCTAssertNil(none)
        XCTAssertEqual(asked, [nil, nil, "1.1.1.1", "8.8.8.8"])
    }

    func testSamePhoneNeedsAnotherInterfaceWithTheSameGateway() {
        let usb = (interface: "en7", gateway: "172.20.10.1")
        XCTAssertTrue(LineCheck.samePhone(route: Route(interface: "en0", gateway: "172.20.10.1"), interface: usb.interface, gateway: usb.gateway))
        XCTAssertFalse(LineCheck.samePhone(route: nil, interface: usb.interface, gateway: usb.gateway), "只插 USB、没有别的线路")
        XCTAssertFalse(LineCheck.samePhone(route: Route(interface: "en7", gateway: "172.20.10.1"), interface: usb.interface, gateway: usb.gateway), "默认线路就是 USB")
        XCTAssertFalse(LineCheck.samePhone(route: Route(interface: "en0", gateway: "192.168.1.1"), interface: usb.interface, gateway: usb.gateway), "Wi‑Fi 是别的网络")
        XCTAssertFalse(LineCheck.samePhone(route: Route(interface: "en0", gateway: nil), interface: usb.interface, gateway: usb.gateway))
    }

    /// 2026-12-14：Wi‑Fi 还连着这台手机的热点时，检查先显示通过，点启动才被拒绝。现在检查这一步就不通过。
    func testUSBCheckFailsWhenWiFiIsTheSamePhone() async {
        let check = await LineCheck.usb(links: [(interface: "en7", gateway: "172.20.10.1")], region: nil,
                                        route: Route(interface: "en0", gateway: "172.20.10.1"))
        XCTAssertEqual(check.problem, LineCheck.samePhoneDetail)
        XCTAssertNil(check.address, "没去读出口")
        XCTAssertFalse(check.usable(for: .usb, now: Date()))
    }

    /// 一起出现的新出口里有一个查不到运营商，就不能跟着另一个被放行。
    func testUnknownExitIsNeverSameLine() {
        let known = ExitGroup.Item(address: "198.51.100.1", asn: "AS64500", country: "SG")
        XCTAssertTrue(ExitGroup(items: [known]).sameLine(asn: "AS64500", country: "SG"))
        for other in [ExitGroup.Item(address: "203.0.113.1"), .init(address: "203.0.113.1", asn: "AS64500"), .init(address: "203.0.113.1", asn: "AS64501", country: "SG")] {
            XCTAssertFalse(ExitGroup(items: [known, other]).sameLine(asn: "AS64500", country: "SG"))
        }
        XCTAssertFalse(ExitGroup().sameLine(asn: "AS64500", country: "SG"))
    }

    /// 对方不读、不发或慢慢发，后台都按时放弃；正常收发的大回复要完整。
    func testControlPeerNeverHangs() throws {
        func pair() -> (Int32, Int32) { var fds: [Int32] = [0, 0]; XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds), 0); return (fds[0], fds[1]) }
        func seconds(_ work: () -> Void) -> Double { let start = ContinuousClock.now; work(); return start.duration(to: .now) / .seconds(1) }
        let big = Data(repeating: 120, count: 200_000)

        let (a, b) = pair()
        XCTAssertLessThan(seconds { XCTAssertFalse(ControlPeer.send(a, big, within: .milliseconds(300))) }, 2)
        XCTAssertLessThan(seconds { XCTAssertNil(ControlPeer.readLine(a, within: .milliseconds(300))) }, 2)
        close(a); close(b)

        let (c, d) = pair()
        let slow = expectation(description: "慢慢发")
        DispatchQueue.global().async { for _ in 0..<10 { usleep(100_000); _ = "x".withCString { write(d, $0, 1) } }; slow.fulfill() }
        XCTAssertLessThan(seconds { XCTAssertNil(ControlPeer.readLine(c, within: .milliseconds(300))) }, 0.9)
        wait(for: [slow], timeout: 5)
        close(c); close(d)

        let (e, f) = pair()
        let whole = expectation(description: "读完整")
        DispatchQueue.global().async {
            var total = 0, buffer = [UInt8](repeating: 0, count: 4096)
            while total < big.count { let n = read(f, &buffer, buffer.count); if n <= 0 { break }; total += n }
            XCTAssertEqual(total, big.count); whole.fulfill()
        }
        XCTAssertTrue(ControlPeer.send(e, big))
        wait(for: [whole], timeout: 5)
        XCTAssertTrue(ControlPeer.send(f, Data("hi\n".utf8)))
        XCTAssertEqual(ControlPeer.readLine(e), Data("hi\n".utf8))
        close(e); close(f)
    }
}
