import AnisetteKit
import Crypto
import Foundation
import Testing
@testable import SideSign

// Registers a throwaway anisette identity with Apple. No Apple ID is involved.
struct ProbeTests {
    @Test func probe() async throws {
        let variant = ProcessInfo.processInfo.environment["PROBE"] ?? ""
        let manager = AnisetteDataManager()
        try await manager.setupFromRemote(serverSourceURL: URL(string: "https://servers.sidestore.io/servers.json")!)
        let libs = manager.libsDir.path
        let prov = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: prov, withIntermediateDirectories: true)

        let id = UUID()
        let bytes = withUnsafeBytes(of: id.uuid) { Array($0) }
        let lu = SHA256.hash(data: Data(bytes)).map { String(format: "%02x", $0) }.joined()
        let macInfo = AnisetteConstants.defaultClientInfo.replacingOccurrences(of: "<macOS;", with: "<Mac OS X;")

        var h: [String: String]
        if variant == "iloader" {
            h = ["X-Mme-Client-Info": "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
                 "User-Agent": "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0",
                 "Content-Type": "text/x-xml-plist", "Accept": "text/x-xml-plist",
                 "X-Apple-I-MD-LU": lu, "X-Mme-Device-Id": id.uuidString.lowercased()]
        } else {
            h = AnisetteHeadersDTO.toDictionary(from: .defaultHeaders.with { $0.deviceID = id.uuidString; $0.date = Date() })
            if variant != "current" { h["X-Mme-Client-Info"] = macInfo }
            if variant == "label+serial+lu" || variant == "all" { h["X-Apple-I-SRL-NO"] = "C02000000000"; h["X-Apple-I-MD-LU"] = lu }
        }
        if variant == "iloader" || variant == "all" {
            h["X-Apple-I-SRL-NO"] = "C02000000000"
            h["X-Apple-Client-App-Name"] = "Xcode"
            h["X-Apple-I-Client-Bundle-Id"] = "com.apple.dt.Xcode"
            h["X-Xcode-Version"] = "27.0 (27A5218g)"
            h["X-Apple-App-Info"] = "com.apple.gs.xcode.auth"
        }

        func call(_ name: String, _ url: String, _ request: [String: Any]?) async throws -> [String: Any]? {
            var r = URLRequest(url: URL(string: url)!)
            for (k, v) in h { r.setValue(v, forHTTPHeaderField: k) }
            if let request {
                r.httpMethod = "POST"
                r.httpBody = try PropertyListSerialization.data(fromPropertyList: ["Header": [String: Any](), "Request": request], format: .xml, options: 0)
            }
            let (data, resp) = try await URLSession.shared.data(for: r)
            let code = (resp as? HTTPURLResponse)?.statusCode ?? -1
            let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
            let status = (plist?["Response"] as? [String: Any])?["Status"] ?? plist?["Status"] ?? ""
            print("PROBE [\(variant)] \(name) HTTP \(code) status=\("\(status)".replacingOccurrences(of: "\n", with: " "))")
            if plist == nil { print("PROBE [\(variant)] body=\(String(decoding: data.prefix(200), as: UTF8.self))") }
            return code == 200 ? plist : nil
        }

        let urls = try #require(try await call("lookup", "https://gsa.apple.com/grandslam/GsService2/lookup", nil)?["urls"] as? [String: String])
        let start = try #require(try await call("start", urls["midStartProvisioning"]!, [:])?["Response"] as? [String: Any])
        let spim = [UInt8](Data(base64Encoded: start["spim"] as! String)!)
        let uc = UnicornAnisetteDataProvider()
        let s = try uc.startProvision(libDir: libs, provisioningDir: prov.path, identifier: bytes, spim: spim)
        guard let end = try await call("finish", urls["midFinishProvisioning"]!, ["cpim": s.cpim.base64EncodedString()])?["Response"] as? [String: Any],
              let ptm = (end["ptm"] as? String).flatMap({ Data(base64Encoded: $0) }), let tk = (end["tk"] as? String).flatMap({ Data(base64Encoded: $0) }) else {
            do { _ = try uc.startProvision(libDir: libs, provisioningDir: prov.path, identifier: bytes, spim: spim); print("PROBE [\(variant)] second start OK") }
            catch { print("PROBE [\(variant)] second start: \(error.localizedDescription)") }
            Issue.record("refused"); return
        }
        let adi = try uc.endProvision(libDir: libs, provisioningDir: prov.path, identifier: bytes, session: s.session, ptm: [UInt8](ptm), tk: [UInt8](tk))
        let headers = try uc.getAnisetteHeaders(libDir: libs, provisioningDir: prov.path, identifier: bytes, adiPb: [UInt8](adi))
        print("PROBE [\(variant)] PROVISIONED adi.pb=\(adi.count) bytes, otp=\(headers.oneTimePassword.count) chars")
    }
}
