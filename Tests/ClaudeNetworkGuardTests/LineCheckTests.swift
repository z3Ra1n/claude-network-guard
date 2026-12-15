import XCTest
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
}
