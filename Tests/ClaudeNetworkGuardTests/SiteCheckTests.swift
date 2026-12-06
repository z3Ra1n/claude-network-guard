import XCTest
@testable import ClaudeNetworkGuard

/// 运营商会轮换出口：在检测网站上读到的是组里另一个出口，也算看过这条线路，可以认可。
@MainActor
final class SiteCheckTests: XCTestCase {
    func testSiteSeenAcceptsAnyExitInCheckedGroup() {
        let session = GuardSession()
        var check = LineCheck(mode: .usb, date: Date(), address: "198.51.100.7")
        check.addresses = ["198.51.100.7", "198.51.100.9"]
        session.preview(mode: .usb, check: check)
        XCTAssertFalse(session.siteSeen)
        XCTAssertNil(session.approvable)

        session.siteOpened("198.51.100.9", line: "iPhone USB")
        XCTAssertTrue(session.siteSeen, "组里另一个出口也算看过")
        XCTAssertEqual(session.approvable, "198.51.100.7")

        session.siteOpened("203.0.113.5", line: "iPhone USB")
        XCTAssertFalse(session.siteSeen, "组外的出口不算")
        XCTAssertNil(session.approvable)
    }
}
