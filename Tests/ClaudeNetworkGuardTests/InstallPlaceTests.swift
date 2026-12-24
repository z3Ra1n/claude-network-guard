import XCTest
@testable import ClaudeNetworkGuard

final class InstallPlaceTests: XCTestCase {
    /// 只去掉自带小工具和脚本上的下载标记，别的文件不动；普通文件夹不算只读。
    func testClearsDownloadMarkOnlyFromBundledTools() throws {
        let bundle = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let tools = bundle.appendingPathComponent("Contents/MacOS"), scripts = bundle.appendingPathComponent("Contents/Resources")
        for folder in [tools, scripts] { try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true) }
        defer { try? FileManager.default.removeItem(at: bundle) }
        let tool = tools.appendingPathComponent("guardwatch").path, script = scripts.appendingPathComponent("guard-shell.sh").path, other = bundle.appendingPathComponent("Contents/Info.plist").path
        func marked(_ path: String) -> Bool { getxattr(path, "com.apple.quarantine", nil, 0, 0, 0) >= 0 }
        for path in [tool, script, other] {
            XCTAssertTrue(FileManager.default.createFile(atPath: path, contents: Data("x".utf8)))
            let mark = Array("0083;00000000;Safari;".utf8)
            try XCTSkipUnless(setxattr(path, "com.apple.quarantine", mark, mark.count, 0, 0) == 0, "这里不让设置下载标记")
        }
        XCTAssertTrue(marked(tool))
        InstallPlace.clearDownloadMark(in: bundle)
        XCTAssertFalse(marked(tool))
        XCTAssertFalse(marked(script))
        XCTAssertTrue(marked(other))
        XCTAssertFalse(InstallPlace.isReadOnly(bundle))
    }
}
