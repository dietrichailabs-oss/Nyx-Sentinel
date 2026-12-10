// Nyx Sentinel experimental isolated-lab WFP backend. No custom driver.
// Build with the Windows SDK. Do not run on a production host.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <rpc.h>
#include <objbase.h>
#include <psapi.h>
#include <array>
#include <cstring>
#include <cstdio>
#include <memory>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <set>

struct Prefix {
    int family;
    unsigned length;
    std::array<unsigned char, 16> bytes{};
};
struct Rule {
    bool inbound; Prefix prefix; GUID key{}; UINT64 id = 0;
    std::vector<Prefix> additional{};
    const FWP_BYTE_BLOB* app_id = nullptr; // Only the opt-in country test path.
    size_t condition_size() const { return size() + (app_id == nullptr ? 0u : 1u); }
    size_t size() const { return 1 + additional.size(); }
    const Prefix& at(size_t i) const { return i == 0 ? prefix : additional.at(i-1); }
};
static SIZE_T private_bytes() {
    PROCESS_MEMORY_COUNTERS_EX memory{};
    memory.cb = sizeof(memory);
    if (!K32GetProcessMemoryInfo(GetCurrentProcess(),
            reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory), sizeof(memory)))
        throw std::runtime_error("probe process memory query failed");
    return memory.PrivateUsage;
}

static Prefix parse_prefix(const std::string& s) {
    auto slash = s.find('/');
    if (slash == std::string::npos || s.size() > 65 || s.find('/', slash+1) != std::string::npos)
        throw std::runtime_error("invalid CIDR");
    auto address = s.substr(0, slash), bits = s.substr(slash+1);
    if (bits.empty() || bits.size() > 3 || bits.find_first_not_of("0123456789") != std::string::npos)
        throw std::runtime_error("invalid prefix length");
    Prefix p{};
    p.family = address.find(':') == std::string::npos ? AF_INET : AF_INET6;
    p.length = static_cast<unsigned>(std::stoul(bits));
    unsigned maxbits = p.family == AF_INET ? 32 : 128;
    if (p.length > maxbits || InetPtonA(p.family, address.c_str(), p.bytes.data()) != 1)
        throw std::runtime_error("invalid IP network");
    for (unsigned i = p.length; i < maxbits; ++i)
        if (p.bytes[i/8] & (0x80u >> (i%8))) throw std::runtime_error("noncanonical host bits");
    return p;
}
static bool overlaps(const Prefix& a, const Prefix& b) {
    if (a.family != b.family) return false;
    unsigned n = a.length < b.length ? a.length : b.length;
    for (unsigned i = 0; i < n; ++i)
        if ((a.bytes[i/8] ^ b.bytes[i/8]) & (0x80u >> (i%8))) return false;
    return true;
}
static void check_block(const Prefix& p) {
    // Defense in depth: only small, globally routable trial blocks. The
    // administrator must also approve the planner's full essential inventory.
    if (p.length < (p.family == AF_INET ? 8u : 28u)) throw std::runtime_error("broad CIDR");
    static const char* protected_ranges[] = {
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
        "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
        "::/128", "::1/128", "::ffff:0:0/96", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32"
    };
    for (auto text : protected_ranges)
        if (overlaps(p, parse_prefix(text))) throw std::runtime_error("protected network overlap");
    if (p.family == AF_INET6 && (p.bytes[0] & 0xe0u) != 0x20u)
        throw std::runtime_error("IPv6 lab trial requires global unicast");
}
static void check(DWORD e, const char* operation) {
    if (e != ERROR_SUCCESS) {
        std::cerr << operation << " failed: 0x" << std::hex << e << std::dec << '\n';
        throw std::runtime_error(operation);
    }
}
struct Session {
    HANDLE handle = nullptr;
    bool transaction = false;
    ~Session() {
        if (handle) {
            if (transaction) FwpmTransactionAbort0(handle);
            DWORD e = FwpmEngineClose0(handle);
            if (e != ERROR_SUCCESS) std::cerr << "Session close reported an error; process exit triggers dynamic cleanup\n";
        }
    }
};
// WFP-owned memory has a separate allocator. A successful lookup with a
// null result is uncertainty, not absence. Only type-specific NOT_FOUND
// codes prove absence in the read transaction.
struct WfpFree {
    template<typename T> void operator()(T* value) const noexcept {
        void* memory = value;
        if (memory) FwpmFreeMemory0(&memory);
    }
};
static std::string key_text(const GUID& key) {
    char text[37]{};
    const int n = std::snprintf(text, sizeof(text),
        "%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        static_cast<unsigned long>(key.Data1), unsigned(key.Data2), unsigned(key.Data3),
        unsigned(key.Data4[0]), unsigned(key.Data4[1]), unsigned(key.Data4[2]),
        unsigned(key.Data4[3]), unsigned(key.Data4[4]), unsigned(key.Data4[5]),
        unsigned(key.Data4[6]), unsigned(key.Data4[7]));
    if (n != 36) throw std::runtime_error("GUID serialization failed");
    return text;
}
static void require_absence(HANDLE engine, const GUID& sublayer, const std::vector<Rule>& rules) {
    for (const auto& rule : rules) {
        FWPM_FILTER0* raw = nullptr;
        DWORD result = FwpmFilterGetByKey0(engine, &rule.key, &raw);
        std::unique_ptr<FWPM_FILTER0, WfpFree> filter(raw);
        if (result != static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND) || filter)
            throw std::runtime_error("filter absence not established");
    }
    FWPM_SUBLAYER0* raw = nullptr;
    DWORD result = FwpmSubLayerGetByKey0(engine, &sublayer, &raw);
    std::unique_ptr<FWPM_SUBLAYER0, WfpFree> layer(raw);
    if (result != static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND) || layer)
        throw std::runtime_error("sublayer absence not established");
}
static const GUID& rule_layer(const Rule& rule) {
    if (rule.prefix.family == AF_INET)
        return rule.inbound ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 : FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    return rule.inbound ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 : FWPM_LAYER_ALE_AUTH_CONNECT_V6;
}
static UINT32 v4_address(const Prefix& p) {
    return (UINT32(p.bytes[0]) << 24) | (UINT32(p.bytes[1]) << 16) |
           (UINT32(p.bytes[2]) << 8) | p.bytes[3];
}
static UINT32 v4_mask(const Prefix& p) {
    return p.length ? (0xffffffffu << (32-p.length)) : 0u;
}
static bool condition_matches(const FWPM_FILTER_CONDITION0& condition, const Prefix& p) {
    if (!IsEqualGUID(condition.fieldKey, FWPM_CONDITION_IP_REMOTE_ADDRESS) ||
        condition.matchType != FWP_MATCH_EQUAL) return false;
    const auto& value = condition.conditionValue;
    if (p.family == AF_INET)
        return value.type == FWP_V4_ADDR_MASK && value.v4AddrMask &&
            value.v4AddrMask->addr == v4_address(p) && value.v4AddrMask->mask == v4_mask(p);
    return value.type == FWP_V6_ADDR_MASK && value.v6AddrMask &&
        value.v6AddrMask->prefixLength == p.length &&
        std::memcmp(value.v6AddrMask->addr, p.bytes.data(), 16) == 0;
}
static bool app_matches(const FWPM_FILTER_CONDITION0& condition, const FWP_BYTE_BLOB& app) {
    const auto& value = condition.conditionValue;
    return IsEqualGUID(condition.fieldKey, FWPM_CONDITION_ALE_APP_ID) &&
        condition.matchType == FWP_MATCH_EQUAL && value.type == FWP_BYTE_BLOB_TYPE &&
        value.byteBlob && value.byteBlob->data && value.byteBlob->size == app.size &&
        std::memcmp(value.byteBlob->data, app.data, app.size) == 0;
}
static void verify_known_objects(HANDLE engine, const GUID& sublayer, const std::vector<Rule>& rules) {
    FWPM_SUBLAYER0* raw_layer = nullptr;
    DWORD result = FwpmSubLayerGetByKey0(engine, &sublayer, &raw_layer);
    std::unique_ptr<FWPM_SUBLAYER0, WfpFree> layer(raw_layer);
    check(result, "read back sublayer");
    if (!layer || !IsEqualGUID(layer->subLayerKey, sublayer) || layer->flags != 0 ||
        layer->providerKey || layer->providerData.size != 0 || layer->weight != 0x0100)
        throw std::runtime_error("sublayer readback mismatch");
    for (const auto& rule : rules) {
        FWPM_FILTER0* raw_filter = nullptr;
        result = FwpmFilterGetByKey0(engine, &rule.key, &raw_filter);
        std::unique_ptr<FWPM_FILTER0, WfpFree> filter(raw_filter);
        check(result, "read back filter");
        if (!filter || !IsEqualGUID(filter->filterKey, rule.key) || filter->filterId != rule.id ||
            !IsEqualGUID(filter->subLayerKey, sublayer) || !IsEqualGUID(filter->layerKey, rule_layer(rule)) ||
            filter->flags != 0 || filter->providerKey || filter->providerData.size != 0 ||
            filter->rawContext != 0 || filter->action.type != FWP_ACTION_BLOCK ||
            filter->numFilterConditions != rule.condition_size() || !filter->filterCondition)
            throw std::runtime_error("filter readback mismatch");
        // WFP may return conditions in a different order. Require a bijection,
        // never merely a matching count. Scoped trials also require the exact app ID.
        std::vector<bool> matched(rule.size(), false);
        bool app_seen = false;
        for (size_t i = 0; i < rule.condition_size(); ++i) {
            const auto& condition = filter->filterCondition[i];
            if (rule.app_id && !app_seen && app_matches(condition, *rule.app_id)) {
                app_seen = true;
                continue;
            }
            bool found = false;
            for (size_t j = 0; j < rule.size(); ++j) {
                if (!matched[j] && condition_matches(condition, rule.at(j))) {
                    matched[j] = true;
                    found = true;
                    break;
                }
            }
            if (!found) throw std::runtime_error("exact condition readback mismatch");
        }
        if (rule.app_id && !app_seen) throw std::runtime_error("scoped app readback missing");
    }
}
static void observe(const GUID& sublayer, const std::vector<Rule>& rules, bool absent) {
    // Separate non-owning session, read-only transaction; never deletes objects.
    Session observer;
    FWPM_SESSION0 session{};
    session.txnWaitTimeoutInMSec = 5000;
    check(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &observer.handle), "open observer");
    check(FwpmTransactionBegin0(observer.handle, FWPM_TXN_READ_ONLY), "begin read-only inventory");
    observer.transaction = true;
    if (absent) require_absence(observer.handle, sublayer, rules);
    else verify_known_objects(observer.handle, sublayer, rules);
    check(FwpmTransactionCommit0(observer.handle), "finish read-only inventory");
    observer.transaction = false;
    check(FwpmEngineClose0(observer.handle), "close observer");
    observer.handle = nullptr;
}
template<class Visitor>
static void with_rule_filter(const GUID& sublayer, const Rule& rule, Visitor visit) {
    FWPM_FILTER0 filter{};
    std::vector<FWPM_FILTER_CONDITION0> conditions(rule.condition_size());
    std::vector<FWP_V4_ADDR_AND_MASK> v4(rule.size());
    std::vector<FWP_V6_ADDR_AND_MASK> v6(rule.size());
    wchar_t title[] = L"Nyx Sentinel isolated trial block";
    filter.displayData.name = title;
    filter.filterKey = rule.key;
    filter.layerKey = rule_layer(rule);
    filter.subLayerKey = sublayer;
    filter.action.type = FWP_ACTION_BLOCK;
    filter.weight.type = FWP_EMPTY;
    filter.numFilterConditions = static_cast<UINT32>(rule.condition_size());
    filter.filterCondition = conditions.data();
    for (size_t i = 0; i < rule.size(); ++i) {
        auto& condition = conditions[i];
        condition.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        condition.matchType = FWP_MATCH_EQUAL;
        const Prefix& p = rule.at(i);
        if (p.family == AF_INET) {
            v4[i].addr = v4_address(p);
            v4[i].mask = v4_mask(p);
            condition.conditionValue.type = FWP_V4_ADDR_MASK;
            condition.conditionValue.v4AddrMask = &v4[i];
        } else {
            std::memcpy(v6[i].addr, p.bytes.data(), 16);
            v6[i].prefixLength = static_cast<UINT8>(p.length);
            condition.conditionValue.type = FWP_V6_ADDR_MASK;
            condition.conditionValue.v6AddrMask = &v6[i];
        }
    }
    if (rule.app_id) {
        auto& app = conditions.back(); // Keep every remote-address condition contiguous.
        app.fieldKey = FWPM_CONDITION_ALE_APP_ID;
        app.matchType = FWP_MATCH_EQUAL;
        app.conditionValue.type = FWP_BYTE_BLOB_TYPE;
        app.conditionValue.byteBlob = const_cast<FWP_BYTE_BLOB*>(rule.app_id);
    }
    // No permit, callout, boot-time, persistent, or clear-action-right flags.
    visit(filter);
}
static std::vector<Rule> parse_rules(std::istream& input, bool country, unsigned group_size,
        const FWP_BYTE_BLOB* app, unsigned& lease, size_t& condition_count) {
    if (country != (app != nullptr) || (group_size != 1 && group_size != 32) ||
        (country && group_size != 32))
        throw std::runtime_error("invalid scoped group construction");
    // Only the independent app-scoped experiment has a larger address
    // budget. Never accept its stream on an unscoped filter path.
    std::string magic, dir, text, extra;
    unsigned count = 0;
    if (!(input >> magic >> lease >> count) ||
        magic != (country ? "NYX_SENTINEL_COUNTRY_APP_V1" : "NYX_SENTINEL_LAB_V2") ||
        lease < 5 || lease > (country ? 60u : 300u) || count < 1 ||
        count > (country ? 65536u : 4096u))
        throw std::runtime_error("invalid bounded trial header");
    std::vector<Rule> rules;
    std::set<std::pair<std::string,std::string>> seen;
    for (unsigned i = 0; i < count; ++i) {
        if (!(input >> dir >> text) || (dir != "in" && dir != "out") || !seen.emplace(dir,text).second)
            throw std::runtime_error("invalid or duplicate rule");
        auto p = parse_prefix(text);
        check_block(p);
        const bool inbound = dir == "in";
        if (!rules.empty() && rules.back().inbound == inbound &&
            rules.back().prefix.family == p.family && rules.back().size() < group_size)
            rules.back().additional.push_back(p);
        else {
            rules.push_back({inbound, p});
            rules.back().app_id = app;
        }
    }
    if (input >> extra) throw std::runtime_error("trailing plan data");
    condition_count = 0;
    for (const auto& rule : rules) condition_count += rule.size();
    if (condition_count != count || rules.empty() || rules.size() > 4096)
        throw std::runtime_error("group inventory mismatch");
    return rules;
}
#ifndef NYX_WFP_READ_ONLY
static void add_rule(HANDLE engine, const GUID& sublayer, Rule& rule) {
    with_rule_filter(sublayer, rule, [&](FWPM_FILTER0& filter) {
        check(FwpmFilterAdd0(engine, &filter, nullptr, &rule.id), "FwpmFilterAdd0");
        if (!rule.id) throw std::runtime_error("invalid returned filter ID");
    });
}
static std::unique_ptr<FWP_BYTE_BLOB, WfpFree> approved_app_id(const wchar_t* path) {
    // Always require a dedicated lab app, never a browser, shell, or service.
    const std::wstring name(path);
    const size_t slash = name.find_last_of(L"\\");
    if (name.size() < 4 || name.size() >= MAX_PATH || name[1] != L':' ||
        name[2] != L'\\' || slash == std::wstring::npos ||
        name.find_first_of(L"/*?") != std::wstring::npos ||
        _wcsicmp(name.c_str() + slash + 1, L"nyx-sentinel-country-test-peer.exe") != 0)
        throw std::runtime_error("dedicated absolute test app required");
    auto attrs = GetFileAttributesW(path);
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
        throw std::runtime_error("expected ordinary test app file");
    FWP_BYTE_BLOB* raw = nullptr;
    auto result = FwpmGetAppIdFromFileName0(path, &raw);
    std::unique_ptr<FWP_BYTE_BLOB, WfpFree> app(raw);
    check(result, "resolve scoped test app");
    if (!app || !app->data || app->size == 0 || app->size > 8192)
        throw std::runtime_error("invalid scoped app identity");
    return app;
}
int wmain(int argc, wchar_t** argv) {
    try {
        if ((argc < 2 || argc > 5) || std::wstring(argv[1]) != L"--isolated-lab")
            throw std::runtime_error("manual isolated-lab confirmation required");
        const bool country = argc >= 4 && std::wstring(argv[2]) == L"--country-app-probe";
        const bool exact = argc == 5 && std::wstring(argv[4]) == L"--exact-prefixes";
        if ((argc >= 4 && !country) || (argc == 5 && !exact))
            throw std::runtime_error("unknown scoped trial mode");
        unsigned group_size = country && !exact ? 32u : 1u;
        const bool probe = argc >= 3;
        if (argc == 3) {
            const std::wstring mode(argv[2]);
            if (mode == L"--grouping-probe=32") group_size = 32;
            else if (mode != L"--grouping-probe=1")
                throw std::runtime_error("invalid grouping experiment");
        }
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2,2), &wsa) != 0) throw std::runtime_error("WSAStartup");
        std::unique_ptr<FWP_BYTE_BLOB, WfpFree> app;
        if (country) app = approved_app_id(argv[3]);
        unsigned lease = 0;
        size_t condition_count = 0;
        auto rules = parse_rules(std::cin, country, group_size, app.get(), lease, condition_count);
        const SIZE_T memory_before = probe ? private_bytes() : 0;
        Session engine;
        FWPM_SESSION0 session{};
        wchar_t session_name[] = L"Nyx Sentinel isolated lab dynamic session";
        session.displayData.name = session_name;
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.txnWaitTimeoutInMSec = 5000;
        check(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine.handle), "FwpmEngineOpen0");
        check(FwpmTransactionBegin0(engine.handle, 0), "FwpmTransactionBegin0");
        engine.transaction = true;
        FWPM_SUBLAYER0 layer{};
        if (FAILED(CoCreateGuid(&layer.subLayerKey))) throw std::runtime_error("CoCreateGuid");
        std::set<std::string> keys{key_text(layer.subLayerKey)};
        for (auto& rule : rules) {
            if (FAILED(CoCreateGuid(&rule.key)) || !keys.insert(key_text(rule.key)).second)
                throw std::runtime_error("filter key generation failed");
        }
        require_absence(engine.handle, layer.subLayerKey, rules);
        std::cout << "WFP_V2_SUBLAYER " << key_text(layer.subLayerKey) << '\n';
        for (const auto& rule : rules)
            std::cout << "WFP_V2_FILTER_KEY " << key_text(rule.key) << '\n';
        std::cout << std::flush;
        if (!std::cout) throw std::runtime_error("planned key evidence output failed before mutation");
        const ULONGLONG install_start = GetTickCount64();
        wchar_t layer_name[] = L"Nyx Sentinel isolated lab sublayer";
        layer.displayData.name = layer_name;
        layer.weight = 0x0100;
        check(FwpmSubLayerAdd0(engine.handle, &layer, nullptr), "FwpmSubLayerAdd0");
        std::set<UINT64> ids;
        for (auto& rule : rules) {
            if (country && GetTickCount64() - install_start >= 30000)
                throw std::runtime_error("scoped transaction install budget exhausted");
            add_rule(engine.handle, layer.subLayerKey, rule);
            if (!ids.insert(rule.id).second) throw std::runtime_error("duplicate returned filter ID");
        }
        if (country && GetTickCount64() - install_start >= 30000)
            throw std::runtime_error("scoped transaction exceeded install budget before commit");
        // Count verification time against the lease, rather than extending it.
        const ULONGLONG deadline = GetTickCount64() + ULONGLONG(lease) * 1000u;
        check(FwpmTransactionCommit0(engine.handle), "FwpmTransactionCommit0");
        engine.transaction = false;
        const ULONGLONG committed_at = GetTickCount64();
        observe(layer.subLayerKey, rules, false);
        if (probe) {
            std::cout << "WFP_GROUP_PROBE group_size=" << group_size
                      << " conditions=" << condition_count << " filters=" << rules.size()
                      << " install_ms=" << committed_at - install_start
                      << " readback_ms=" << GetTickCount64() - committed_at
                      << " helper_private_bytes_before=" << memory_before
                      << " helper_private_bytes_active=" << private_bytes()
                      << (country ? " scope=DEDICATED_TEST_APP" : "")
                      << " native_packet_equivalence=NOT_ESTABLISHED\n";
        }
        for (const auto& rule : rules)
            std::cout << "WFP_V2_FILTER_READBACK " << key_text(rule.key) << ' ' << rule.id << '\n';
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) throw std::runtime_error("lease elapsed during commit/inventory");
        std::cout << "WFP_V2_COMMITTED " << rules.size() << " lease=" << lease << "s\n" << std::flush;
        // Re-evaluate after output; do not add verification time to the lease.
        const ULONGLONG after_output = GetTickCount64();
        if (after_output < deadline) Sleep(static_cast<DWORD>(deadline - after_output));
        const ULONGLONG rollback_start = GetTickCount64();
        check(FwpmEngineClose0(engine.handle), "FwpmEngineClose0");
        engine.handle = nullptr;
        observe(layer.subLayerKey, rules, true);
        if (probe) {
            std::cout << "WFP_GROUP_PROBE close_and_absence_ms=" << GetTickCount64() - rollback_start
                      << " helper_private_bytes_after=" << private_bytes() << '\n';
        }
        WSACleanup();
        std::cout << "WFP_V2_ABSENT " << key_text(layer.subLayerKey) << ' ' << rules.size() << '\n';
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "TRIAL_STOP: " << e.what() << '\n';
        return 2;
    }
}

#else
// Hosted evidence target: write-capable trial entry point is not compiled.
// No filter, sublayer, provider, callout or firewall writes.
int main(int argc, char** argv) {
    try {
        const bool exact = argc == 2 && std::string(argv[1]) == "--validate-country-exact";
        const bool capacity = exact || (argc == 2 && std::string(argv[1]) == "--validate-country-payload");
        if (argc != 1 && !capacity) throw std::runtime_error("unknown read-only mode");
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2,2), &wsa) != 0) throw std::runtime_error("WSAStartup");
        if (capacity) {
            UINT8 identity[3]{0x4e,0x59,0x58};
            FWP_BYTE_BLOB app{3, identity}; // Synthetic, never handed to the engine.
            unsigned lease = 0;
            size_t count = 0;
            const auto rules = parse_rules(std::cin, true, exact ? 1u : 32u, &app, lease, count);
            if (exact && rules.size() != count) throw std::runtime_error("exact prefix count mismatch");
            const GUID dummy{};
            for (const auto& rule : rules)
                with_rule_filter(dummy, rule, [&](FWPM_FILTER0& filter) {
                    if (filter.numFilterConditions != rule.condition_size() ||
                        filter.action.type != FWP_ACTION_BLOCK || filter.flags ||
                        !app_matches(filter.filterCondition[rule.size()], app))
                        throw std::runtime_error("country scope construction refused");
                    for (size_t i = 0; i < rule.size(); ++i)
                        if (!condition_matches(filter.filterCondition[i], rule.at(i)))
                            throw std::runtime_error("country address construction refused");
                });
            WSACleanup();
            std::cout << "WFP_COUNTRY_CAPACITY_READ_ONLY conditions=" << count
                      << " filters=" << rules.size() << " engine_opened=NO native_classification=NOT_RUN\n";
            return 0;
        }
        Session engine;
        FWPM_SESSION0 session{};
        session.txnWaitTimeoutInMSec = 5000;
        check(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine.handle), "read-only open");
        check(FwpmTransactionBegin0(engine.handle, FWPM_TXN_READ_ONLY), "read-only transaction");
        engine.transaction = true;
        unsigned cases = 0, scoped = 0;
        for (bool inbound : {false,true}) for (int family : {AF_INET,AF_INET6}) {
            const char* first = family == AF_INET ? "8.8.8.0/24" : "2606:4700:1000::/48";
            const char* second = family == AF_INET ? "8.8.10.0/24" : "2606:4700:1002::/48";
            Rule rule{inbound, parse_prefix(first)};
            check_block(rule.prefix);
            auto extra = parse_prefix(second); check_block(extra);
            FWPM_LAYER0* raw = nullptr;
            check(FwpmLayerGetByKey0(engine.handle, &rule_layer(rule), &raw), "layer lookup");
            std::unique_ptr<FWPM_LAYER0,WfpFree> layer(raw);
            if (!layer || !IsEqualGUID(layer->layerKey, rule_layer(rule)) || !layer->field)
                throw std::runtime_error("layer metadata unavailable");
            bool remote = false, app_field = false;
            for (UINT32 i=0; i<layer->numFields; ++i) {
                const GUID* field = layer->field[i].fieldKey;
                remote |= field && IsEqualGUID(*field, FWPM_CONDITION_IP_REMOTE_ADDRESS);
                app_field |= field && IsEqualGUID(*field, FWPM_CONDITION_ALE_APP_ID);
            }
            if (!remote || !app_field) throw std::runtime_error("remote-address or scope condition unavailable");
            // Enumerate an existing bounded page at this layer. Emit count only.
            FWPM_FILTER_ENUM_TEMPLATE0 query{};
            query.layerKey = rule_layer(rule);
            query.enumType = FWP_FILTER_ENUM_FULLY_CONTAINED;
            query.actionMask = 0xffffffffu;
            HANDLE enumeration = nullptr;
            check(FwpmFilterCreateEnumHandle0(engine.handle, &query, &enumeration), "filter enum open");
            FWPM_FILTER0** rows = nullptr; UINT32 count = 0;
            DWORD result = FwpmFilterEnum0(engine.handle, enumeration, 64, &rows, &count);
            if (rows) { void* mem=rows; FwpmFreeMemory0(&mem); }
            check(FwpmFilterDestroyEnumHandle0(engine.handle, enumeration), "filter enum close");
            check(result, "filter enum");
            std::cout << "WFP_READ_LAYER " << (inbound?"in":"out") << " IPv" << (family==AF_INET?4:6)
                      << " enum_page_count=" << count << " (bounded, not total)\n";
            for (unsigned group : {1u,32u}) {
                rule.additional.clear();
                if (group==32) rule.additional.push_back(extra);
                GUID dummy{};
                with_rule_filter(dummy, rule, [&](FWPM_FILTER0& filter) {
                    if (!IsEqualGUID(filter.layerKey, rule_layer(rule)) ||
                        filter.action.type != FWP_ACTION_BLOCK || filter.flags ||
                        filter.numFilterConditions != rule.size() || !filter.filterCondition)
                        throw std::runtime_error("in-memory filter mismatch");
                    for (size_t i=0;i<rule.size();++i)
                        if (!condition_matches(filter.filterCondition[i],rule.at(i)))
                            throw std::runtime_error("in-memory address mismatch");
                    if (group==32 && condition_matches(filter.filterCondition[0],extra))
                        throw std::runtime_error("distinct prefix collapsed");
                });
                ++cases;
            }
            UINT8 mock_identity[3]{0x4e,0x59,0x58};
            UINT8 different_identity[3]{0x4e,0x59,0x59};
            FWP_BYTE_BLOB app{3, mock_identity}, different_app{3, different_identity};
            rule.app_id = &app;
            GUID dummy{};
            with_rule_filter(dummy, rule, [&](FWPM_FILTER0& filter) {
                if (filter.numFilterConditions != 3 ||
                    !condition_matches(filter.filterCondition[0], rule.prefix) ||
                    !condition_matches(filter.filterCondition[1], extra) ||
                    !app_matches(filter.filterCondition[2], app) ||
                    app_matches(filter.filterCondition[2], different_app))
                    throw std::runtime_error("in-memory app scope mismatch");
            });
            ++scoped;
        }
        unsigned refused=0;
        for (const char* bad : {"0.0.0.0/0","10.0.0.0/8","8.8.8.1/24","::/0","fe80::/64","2606:4700::/16"}) {
            try { check_block(parse_prefix(bad)); }
            catch (const std::runtime_error&) { ++refused; }
        }
        if (refused!=6 || cases!=8 || scoped!=4) throw std::runtime_error("local validation coverage mismatch");
        check(FwpmTransactionCommit0(engine.handle), "finish read-only transaction");
        engine.transaction=false;
        check(FwpmEngineClose0(engine.handle), "close read-only session");
        engine.handle=nullptr;
        WSACleanup();
        std::cout << "WFP_COUNTRY_APP_READ_ONLY scoped_conditions=4 native_classification=NOT_RUN mutation=NONE\n";
        std::cout << "WFP_READ_ONLY_PASS layers=4 construction=8 refused=6 native_classification=NOT_RUN mutation=NONE\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "WFP_READ_ONLY_STOP: " << e.what() << '\n';
        return 2;
    }
}
#endif
