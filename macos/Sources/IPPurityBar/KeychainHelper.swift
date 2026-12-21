import Foundation
import Security

struct StoredCredentials: Codable {
    var abuseIPDBKey: String = ""
    var scamalyticsURL: String = ""
    var scamalyticsKey: String = ""
    var ipqsKey: String = ""

    var isEmpty: Bool {
        abuseIPDBKey.isEmpty && scamalyticsURL.isEmpty && scamalyticsKey.isEmpty && ipqsKey.isEmpty
    }
}

enum KeychainHelper {
    private static let service = "local.ip-purity-check.bar"
    private static let bundleAccount = "credentials"

    /// 返回 nil 表示读取钥匙串失败（如用户拒绝授权或钥匙串锁定），调用方不应据此覆盖清空原有记录。
    /// 返回空 StoredCredentials 表示记录尚不存在（errSecItemNotFound）或解码为空。
    static func loadCredentials() -> StoredCredentials? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: bundleAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return StoredCredentials()
        }
        guard status == errSecSuccess,
              let data = item as? Data,
              let decoded = try? JSONDecoder().decode(StoredCredentials.self, from: data)
        else {
            return nil
        }
        return decoded
    }

    @discardableResult
    static func saveCredentials(_ creds: StoredCredentials) -> OSStatus {
        let normalized = StoredCredentials(
            abuseIPDBKey: creds.abuseIPDBKey.trimmingCharacters(in: .whitespacesAndNewlines),
            scamalyticsURL: creds.scamalyticsURL.trimmingCharacters(in: .whitespacesAndNewlines),
            scamalyticsKey: creds.scamalyticsKey.trimmingCharacters(in: .whitespacesAndNewlines),
            ipqsKey: creds.ipqsKey.trimmingCharacters(in: .whitespacesAndNewlines)
        )
        if normalized.isEmpty {
            return delete(account: bundleAccount)
        }
        guard let data = try? JSONEncoder().encode(normalized),
              let json = String(data: data, encoding: .utf8)
        else {
            return errSecParam
        }
        return set(json, account: bundleAccount)
    }

    @discardableResult
    private static func set(_ value: String, account: String) -> OSStatus {
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        guard let data = value.data(using: .utf8) else { return errSecParam }
        let updateAttrs: [String: Any] = [kSecValueData as String: data]
        let status = SecItemUpdate(baseQuery as CFDictionary, updateAttrs as CFDictionary)
        if status == errSecItemNotFound {
            var addQuery = baseQuery
            addQuery[kSecValueData as String] = data
            return SecItemAdd(addQuery as CFDictionary, nil)
        }
        return status
    }

    @discardableResult
    private static func delete(account: String) -> OSStatus {
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(baseQuery as CFDictionary)
        return status == errSecItemNotFound ? errSecSuccess : status
    }
}
