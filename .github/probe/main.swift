import AnisetteKit
import Crypto
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import SideSign

// Talks to Apple with throwaway identities only. No real Apple ID is involved.
struct Missing: Error {}
func need<T>(_ v: T?) throws -> T { guard let v else { throw Missing() }; return v }

func probeVariant(_ variant: String) async throws {
        let manager = AnisetteDataManager()
        try await manager.setupFromRemote(serverSourceURL: URL(string: "https://servers.sidestore.io/servers.json")!, fallbackODAURL: URL(string: "https://zzz.haus/oda.json")!)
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

        let urls = try need(try await call("lookup", "https://gsa.apple.com/grandslam/GsService2/lookup", nil)?["urls"] as? [String: String])
        let start = try need(try await call("start", urls["midStartProvisioning"]!, [:])?["Response"] as? [String: Any])
        let spim = [UInt8](Data(base64Encoded: start["spim"] as! String)!)
        let uc = UnicornAnisetteDataProvider()
        let s = try uc.startProvision(libDir: libs, provisioningDir: prov.path, identifier: bytes, spim: spim)
        guard let end = try await call("finish", urls["midFinishProvisioning"]!, ["cpim": s.cpim.base64EncodedString()])?["Response"] as? [String: Any],
              let ptm = (end["ptm"] as? String).flatMap({ Data(base64Encoded: $0) }), let tk = (end["tk"] as? String).flatMap({ Data(base64Encoded: $0) }) else {
            do { _ = try uc.startProvision(libDir: libs, provisioningDir: prov.path, identifier: bytes, spim: spim); print("PROBE [\(variant)] second start OK") }
            catch { print("PROBE [\(variant)] second start: \(error.localizedDescription)") }
            return
        }
        let adi = try uc.endProvision(libDir: libs, provisioningDir: prov.path, identifier: bytes, session: s.session, ptm: [UInt8](ptm), tk: [UInt8](tk))
        let headers = try uc.getAnisetteHeaders(libDir: libs, provisioningDir: prov.path, identifier: bytes, adiPb: [UInt8](adi))
        print("PROBE [\(variant)] PROVISIONED adi.pb=\(adi.count) bytes, otp=\(headers.oneTimePassword.count) chars")
    }

func probeLibrary(remote: URL?) async throws {
    let tag = remote?.host ?? "on-device"
    let base = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let manager = AnisetteDataManager(baseDirectory: base)
    let source = URL(string: "https://servers.sidestore.io/servers.json")!
    let mode: AnisetteMode = remote.map { .remote(server: $0) } ?? .remoteODA(sourceURL: source, fallbackURL: URL(string: "https://zzz.haus/oda.json")!)
    if let remote {
        let (d, _) = try await URLSession.shared.data(from: remote.appendingPathComponent("v3/client_info"))
        print("PROBE server [\(tag)] reports \(String(decoding: d.prefix(300), as: UTF8.self))")
    }
    let id = UUID()
    let (first, blob) = try await manager.fetchAnisetteData(mode: mode, identifier: id)
    print("PROBE library [\(tag)] REGISTERED adi.pb=\(blob?.count ?? 0) serial=\(first.serialNumber) info=\(first.clientInfo)")
    let fresh = AnisetteDataManager(baseDirectory: base)
    let (second, again) = try await fresh.fetchAnisetteData(mode: mode, identifier: id, existingAdiBlob: blob)
    print("PROBE library [\(tag)] reuse sameMachine=\(first.machineID == second.machineID) registeredAgain=\(again != nil)")
    do {
        _ = try await DeveloperPortal.shared.authenticate(appleID: "probe-\(UUID().uuidString.prefix(8))@example.invalid", password: UUID().uuidString, anisetteData: second, xcodeVersion: "27.0 (27A5218g)")
        print("PROBE signin [\(tag)] unexpectedly succeeded")
    } catch { print("PROBE signin [\(tag)] \(String(describing: error).prefix(300))") }
}

func probeFailover() async throws {
    let manager = AnisetteDataManager(baseDirectory: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString))
    let servers = ["https://ani.sidestore.io", "https://new.ani.sidestore.io", "https://mac-ani.jkcoxson.com"].map { URL(string: $0)! }
    let (data, blob) = try await manager.fetchAnisetteDataWithFailover(servers: servers, startIndex: 2, identifier: UUID(), onSuccess: { print("PROBE failover from default used \($0)") })
    print("PROBE failover otp=\(data.oneTimePassword.count) adi=\(blob?.count ?? 0)")
    for attempt in 0..<3 {
        do {
            _ = try await manager.fetchAnisetteDataWithFailover(servers: servers, startIndex: 0, identifier: UUID(), newIdentifier: { UUID() }, onSuccess: { print("PROBE new ID per server #\(attempt) used \($0)") })
        } catch { print("PROBE new ID per server #\(attempt) FAILED \(error.localizedDescription)") }
    }
    // How long the same identifier stays refused after an unfinished start.
    for wait in [5, 20, 40] {
        let id = UUID()
        _ = try? await manager.fetchAnisetteDataWithFailover(servers: [servers[1]], identifier: id)
        try await Task.sleep(nanoseconds: UInt64(wait) * 1_000_000_000)
        do {
            _ = try await manager.fetchAnisetteDataWithFailover(servers: [servers[2]], identifier: id)
            print("PROBE same ID after \(wait)s accepted")
        } catch { print("PROBE same ID after \(wait)s FAILED \(error.localizedDescription)") }
    }
}

let arg = CommandLine.arguments.dropFirst().first ?? "library"
do {
    if arg == "failover" { try await probeFailover() }
    else if arg == "library" { try await probeLibrary(remote: nil) }
    else if arg.hasPrefix("https://") { try await probeLibrary(remote: URL(string: arg)!) }
    else { try await probeVariant(arg) }
} catch { print("PROBE [\(arg)] FAILED \(error) | \(error.localizedDescription)") }
