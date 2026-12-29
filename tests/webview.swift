// macOS QA only. Use the disposable localhost identity from kelp_qa.py.
import AppKit
import WebKit

@MainActor
final class Probe: NSObject, WKNavigationDelegate {
    let url: URL
    let leaf: Data
    let view: WKWebView
    let menuOnly = CommandLine.arguments.count == 7
    var phase = CommandLine.arguments.last == "resume" ? 2 : 0

    init(url: URL, leaf: Data) {
        self.url = url
        self.leaf = leaf
        let config = WKWebViewConfiguration()
        if menuOnly {
            guard #available(macOS 14.0, *) else { exit(9) }
            config.websiteDataStore = WKWebsiteDataStore(forIdentifier: UUID(uuidString: CommandLine.arguments[5])!)
        } else {
            config.websiteDataStore = .nonPersistent()
        }
        view = WKWebView(frame: NSRect(x: 0, y: 0, width: 360, height: 520), configuration: config)
        super.init()
        view.navigationDelegate = self
    }

    func start() {
        view.load(URLRequest(url: url))
    }

    func webView(_ webView: WKWebView, didReceive challenge: URLAuthenticationChallenge,
                 completionHandler: @escaping @MainActor (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let space = challenge.protectionSpace
        guard space.host == "localhost", space.port == url.port,
              let trust = space.serverTrust,
              let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let cert = chain.first, SecCertificateCopyData(cert) as Data == leaf else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        guard let current = view.url, current.host == url.host, current.port == url.port else { exit(2) }
        if current.path == url.path {
            if phase == 0 {
                phase = 1
                view.evaluateJavaScript("""
                const form = document.querySelector('form');
                form.elements.growId.value = \(menuOnly) ? 'MenuQaTester' : 'Qa' + crypto.randomUUID().replaceAll('-', '').slice(0,12);
                form.elements.password.value = crypto.randomUUID();
                form.requestSubmit(form.querySelector('[value="reg"]'));
                """) { _, error in if error != nil { exit(3) } }
            }
            return
        }
        guard current.path == "/player/growid/login/validate" else { exit(4) }
        view.evaluateJavaScript("""
        (() => {
          const data = JSON.parse(document.body.innerText);
          return data.status === "success" && !document.cookie.includes("__Host-nemo") ? data.token : null;
        })()
        """) { value, _ in
            guard let token = value as? String, (1...128).contains(token.utf8.count) else { exit(5) }
            // The admission ticket travels only through stdin.
            let client = Process()
            client.executableURL = URL(fileURLWithPath: CommandLine.arguments[3])
            client.arguments = [CommandLine.arguments[4], self.menuOnly ? "logon" : "world"]
            let pipe = Pipe()
            client.standardInput = pipe
            do { try client.run() } catch { exit(7) }
            pipe.fileHandleForWriting.write(Data(token.utf8))
            pipe.fileHandleForWriting.closeFile()
            client.waitUntilExit()
            guard client.terminationStatus == 0 else { exit(8) }
            if self.menuOnly {
                print(self.phase == 1 ? "Verified GrowID at first menu" : "Verified GrowID at menu after WebKit restart")
                DispatchQueue.main.asyncAfter(deadline: .now() + 1) { exit(0) }
            } else if self.phase == 1 {
                self.phase = 2
                self.start()
            } else {
                print("WKWebView registration and automatic saved login through ENet world spawn passed")
                exit(0)
            }
        }
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.prohibited)
if CommandLine.arguments.count == 7 && CommandLine.arguments[6] == "cleanup" {
    guard #available(macOS 14.0, *) else { exit(9) }
    // Initialize WebKit in the removal process without opening the saved store.
    let temporaryConfig = WKWebViewConfiguration()
    temporaryConfig.websiteDataStore = .nonPersistent()
    let disposableView = WKWebView(frame: .zero, configuration: temporaryConfig)
    DispatchQueue.main.async {
        _ = disposableView.url
        WKWebsiteDataStore.remove(forIdentifier: UUID(uuidString: CommandLine.arguments[5])!) { error in
            if let error { print(error.localizedDescription); exit(10) }
            print("QA store removed")
            DispatchQueue.main.async { exit(0) }
        }
    }
    app.run()
}
let target = URL(string: CommandLine.arguments[1])!
precondition(target.scheme == "https" && target.host == "localhost" && target.port != nil)
let probe = Probe(url: target.appendingPathComponent("player/login/dashboard"),
                  leaf: try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[2])))
DispatchQueue.main.asyncAfter(deadline: .now() + 52) { exit(6) }
probe.start()
app.run()
