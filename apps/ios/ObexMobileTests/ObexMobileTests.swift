import XCTest
@testable import ObexMobile

final class ObexMobileTests: XCTestCase {
    private let validPin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    func testPairingInviteParsesValidAndDuplicateQueryKeys() throws {
        let v4 = try PairingInvite.parse("obex://pair?host=127.0.0.1:19443&pin=sha256:\(validPin)&token=tok1")
        XCTAssertEqual(v4.host, "127.0.0.1:19443")
        XCTAssertEqual(v4.spkiPinHex, validPin)
        XCTAssertEqual(v4.token, "tok1")

        let v6 = try PairingInvite.parse("obex://pair?host=%5B::1%5D:9443&pin=\(validPin)&token=tok2")
        XCTAssertEqual(v6.host, "[::1]:9443")

        let dup = try PairingInvite.parse("obex://pair?host=first.example:9443&host=second.example:9443&pin=sha256:\(validPin)&token=tok3")
        XCTAssertEqual(dup.host, "first.example:9443")
    }

    func testPairingInviteRejectsSpoofedHostsAndInvalidPins() {
        let badURIs = [
            "obex://pair?host=127.0.0.1:19443@evil.example:9443&pin=sha256:\(validPin)&token=t",
            "obex://pair?host=127.0.0.1:19443%40evil.example:9443&pin=sha256:\(validPin)&token=t",
            "obex://pair?host=evil.example:9443/path&pin=sha256:\(validPin)&token=t",
            "obex://pair?host=evil.example&pin=sha256:\(validPin)&token=t",
            "obex://pair?host=evil.example:70000&pin=sha256:\(validPin)&token=t",
            "obex://pair?host=evil.example:9443&pin=sha256:short&token=t",
            "obex://pair?host=evil.example:9443&pin=sha256:\(String(repeating: "g", count: 64))&token=t",
            "https://pair?host=evil.example:9443&pin=sha256:\(validPin)&token=t",
        ]
        for raw in badURIs {
            XCTAssertThrowsError(try PairingInvite.parse(raw), "expected reject for \(raw)")
        }
    }

    func testInventoryParserHandlesAutoAndNonStringMetadata() {
        let state: [String: Any] = [
            "assets": [
                [
                    "id": "kr-1",
                    "name": "api-jwt",
                    "scope": "repo:billing",
                    "location": "billing/api-jwt.obex-keyring.json",
                    "currentAlg": "RS256",
                    "connector": "keyring-file",
                    "metadata": [
                        "kind": "key",
                        "rotation": "auto",
                        "label": "api-jwt",
                        "count": 2,
                    ],
                ],
                [
                    "id": "kr-2",
                    "name": "session-aead",
                    "scope": "repo:billing",
                    "location": "billing/session.obex-keyring.json",
                    "currentAlg": "aes-256-gcm",
                    "connector": "keyring-file",
                    "metadata": [
                        "kind": "key",
                        "rotation": "auto",
                        "label": "session-aead",
                    ],
                ],
            ],
            "plan": [
                "byAsset": [
                    "kr-1": ["targetAlg": "EdDSA", "automated": true],
                ],
            ],
        ]
        let items = InventoryParser.parse(state: state)
        XCTAssertEqual(items.count, 2)
        XCTAssertTrue(items[0].needsAction)
        XCTAssertTrue(items[0].canAutoRotate)
        XCTAssertEqual(items[0].targetAlg, "EdDSA")
        XCTAssertFalse(items[1].needsAction)
        XCTAssertTrue(items[1].canAutoRotate)
    }
}
