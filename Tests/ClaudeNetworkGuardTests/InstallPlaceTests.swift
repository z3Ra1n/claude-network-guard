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

    /// 点「安装组件」时交给系统执行的那句话，参数要一个不差地传到脚本。这里去掉要密码的部分再执行。
    func testAdminScriptPassesArgumentsUnchanged() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("Guard's \"测试\" \\ $HOME \(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let script = folder.appendingPathComponent("install component.sh")
        try "printf '%s|' \"$0\" \"$@\"".write(to: script, atomically: true, encoding: .utf8)
        let arguments = [script.path, folder.path, "501", "0.9.3-6"], suffix = " with administrator privileges"
        let source = IsolationModel.adminScript(arguments)
        XCTAssertTrue(source.hasSuffix(suffix))
        let result = await NativeDiagnostics.command("/usr/bin/osascript", ["-e", String(source.dropLast(suffix.count))], timeout: 20)
        XCTAssertEqual(result?.status, 0)
        XCTAssertEqual(result?.text.trimmingCharacters(in: .newlines), arguments.map { $0 + "|" }.joined())
    }
}
