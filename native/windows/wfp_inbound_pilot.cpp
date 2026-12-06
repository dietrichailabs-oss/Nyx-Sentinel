// Deliberate one-flow inbound IPv4/TCP pilot, separate from the desktop app.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <rpc.h>
#include <objbase.h>
#include <array>
#include <cstring>
#include <iostream>
#include <future>
#include <memory>
#include <stdexcept>
#include <string>

constexpr UINT16 Port = 47836;
constexpr DWORD LeaseMs = 30000;
static HANDLE stop_event = nullptr;

static void check(DWORD value, const char* operation) {
    if (value != ERROR_SUCCESS)
        throw std::runtime_error(std::string(operation) + " Windows code " + std::to_string(value));
}
struct Session {
    HANDLE value = nullptr;
    ~Session() { if (value) FwpmEngineClose0(value); }
    void open(bool dynamic) {
        FWPM_SESSION0 session{};
        session.txnWaitTimeoutInMSec = 2000;
        session.flags = dynamic ? FWPM_SESSION_FLAG_DYNAMIC : 0;
        check(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &value), "open WFP");
    }
    void close() {
        check(FwpmEngineClose0(value), "close WFP");
        value = nullptr;
    }
};
struct WfpFree {
    void operator()(void* p) const { if (p) FwpmFreeMemory0(&p); }
};
struct Winsock {
    Winsock() {
        WSADATA data{};
        check(static_cast<DWORD>(WSAStartup(MAKEWORD(2, 2), &data)), "Winsock startup");
    }
    ~Winsock() { WSACleanup(); }
};
struct Tcp {
    SOCKET value = INVALID_SOCKET;
    explicit Tcp(SOCKET s) : value(s) {
        if (s == INVALID_SOCKET) check(static_cast<DWORD>(WSAGetLastError()), "TCP socket");
    }
    ~Tcp() { if (value != INVALID_SOCKET) closesocket(value); }
    Tcp(const Tcp&) = delete;
    Tcp& operator=(const Tcp&) = delete;
};
struct StopSignal {
    StopSignal() {
        stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!stop_event) check(GetLastError(), "create stop event");
        if (!SetConsoleCtrlHandler(handle, TRUE)) {
            const auto code = GetLastError();
            CloseHandle(stop_event);
            stop_event = nullptr;
            check(code, "register console stop");
        }
    }
    ~StopSignal() {
        SetConsoleCtrlHandler(handle, FALSE);
        // Keep the handle alive until process exit so an in-flight handler cannot race CloseHandle.
    }
    static BOOL WINAPI handle(DWORD type) {
        if (type != CTRL_C_EVENT && type != CTRL_BREAK_EVENT) return FALSE;
        SetEvent(stop_event);
        return TRUE;
    }
};

static UINT32 private_v4(const wchar_t* text) {
    IN_ADDR a{};
    if (InetPtonW(AF_INET, text, &a) != 1) throw std::runtime_error("expected literal IPv4");
    const UINT32 ip = ntohl(a.S_un.S_addr);
    const bool private_range = (ip >> 24) == 10 || (ip >> 20) == 0xac1 || (ip >> 16) == 0xc0a8;
    if (!private_range || (ip & 255) == 0 || (ip & 255) == 255)
        throw std::runtime_error("expected a private unicast test host");
    return ip;
}
static sockaddr_in address(UINT32 ip, UINT16 port) {
    sockaddr_in out{};
    out.sin_family = AF_INET;
    out.sin_addr.S_un.S_addr = htonl(ip);
    out.sin_port = htons(port);
    return out;
}
static void bind_address(SOCKET s, UINT32 local, UINT16 port) {
    const auto addr = address(local, port);
    if (bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR)
        check(static_cast<DWORD>(WSAGetLastError()), "bind exact local address");
}
static std::wstring self_path() {
    std::wstring path(32768, L'\0');
    const DWORD n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (n == 0 || n >= path.size()) throw std::runtime_error("cannot resolve own executable");
    path.resize(n);
    return path;
}
static GUID new_key() {
    GUID key{};
    if (FAILED(CoCreateGuid(&key))) throw std::runtime_error("GUID generation failed");
    return key;
}
static std::wstring guid_text(const GUID& guid) {
    wchar_t result[39]{};
    if (!StringFromGUID2(guid, result, 39)) throw std::runtime_error("GUID formatting failed");
    return result;
}

constexpr UINT32 PilotRangeMask = 0xfffffffc;  // one /30 only

struct Rule {
    std::array<FWPM_FILTER_CONDITION0, 5> conditions{};
    FWPM_FILTER0 filter{};
    FWP_V4_ADDR_AND_MASK remote_range{};
    Rule(UINT32 local, UINT32 peer, FWP_BYTE_BLOB* app, GUID key, GUID layer,
         bool outbound = false, bool range = false) {
        for (auto& c : conditions) c.matchType = FWP_MATCH_EQUAL;
        conditions[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
        conditions[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
        conditions[0].conditionValue.byteBlob = app;
        conditions[1].fieldKey = FWPM_CONDITION_IP_LOCAL_ADDRESS;
        conditions[2].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        conditions[1].conditionValue.type = conditions[2].conditionValue.type = FWP_UINT32;
        conditions[1].conditionValue.uint32 = local;
        conditions[2].conditionValue.uint32 = peer;
        if (range) {
            const auto network = peer & PilotRangeMask;
            if (!outbound || (local & PilotRangeMask) == network ||
                peer == network || peer == (network | ~PilotRangeMask))
                throw std::runtime_error("requires a /30 containing the peer host but not the local host");
            remote_range = {network, PilotRangeMask};
            conditions[2].conditionValue.type = FWP_V4_ADDR_MASK;
            conditions[2].conditionValue.v4AddrMask = &remote_range;
        }
        conditions[3].fieldKey = outbound ? FWPM_CONDITION_IP_REMOTE_PORT : FWPM_CONDITION_IP_LOCAL_PORT;
        conditions[3].conditionValue.type = FWP_UINT16;
        conditions[3].conditionValue.uint16 = Port;
        conditions[4].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        conditions[4].conditionValue.type = FWP_UINT8;
        conditions[4].conditionValue.uint8 = IPPROTO_TCP;
        filter.filterKey = key;
        filter.layerKey = outbound ? FWPM_LAYER_ALE_AUTH_CONNECT_V4 : FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
        filter.subLayerKey = layer;
        filter.action.type = FWP_ACTION_BLOCK;
        filter.weight.type = FWP_EMPTY;
        filter.numFilterConditions = static_cast<UINT32>(conditions.size());
        filter.filterCondition = conditions.data();
    }
    Rule(const Rule&) = delete;
    Rule& operator=(const Rule&) = delete;
    static bool matches(const FWPM_FILTER_CONDITION0& a, const FWPM_FILTER_CONDITION0& b) {
        const auto& x = a.conditionValue;
        const auto& y = b.conditionValue;
        if (!IsEqualGUID(a.fieldKey, b.fieldKey) || a.matchType != b.matchType || x.type != y.type)
            return false;
        switch (x.type) {
        case FWP_UINT8: return x.uint8 == y.uint8;
        case FWP_UINT16: return x.uint16 == y.uint16;
        case FWP_UINT32: return x.uint32 == y.uint32;
        case FWP_V4_ADDR_MASK:
            return x.v4AddrMask && y.v4AddrMask && x.v4AddrMask->addr == y.v4AddrMask->addr &&
                x.v4AddrMask->mask == y.v4AddrMask->mask;
        case FWP_BYTE_BLOB_TYPE:
            return x.byteBlob && y.byteBlob && x.byteBlob->size > 0 &&
                x.byteBlob->size == y.byteBlob->size && x.byteBlob->data && y.byteBlob->data &&
                std::memcmp(x.byteBlob->data, y.byteBlob->data, x.byteBlob->size) == 0;
        default: return false;
        }
    }
    bool verified(const FWPM_FILTER0& readback) const {
        if (!IsEqualGUID(filter.filterKey, readback.filterKey) ||
            !IsEqualGUID(filter.layerKey, readback.layerKey) ||
            !IsEqualGUID(filter.subLayerKey, readback.subLayerKey) ||
            readback.action.type != FWP_ACTION_BLOCK || !readback.filterCondition ||
            readback.numFilterConditions != filter.numFilterConditions ||
            (readback.flags & (FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_BOOTTIME | FWPM_FILTER_FLAG_DISABLED)))
            return false;
        for (const auto& wanted : conditions) {
            unsigned found = 0;
            for (UINT32 i = 0; i < readback.numFilterConditions; ++i)
                if (matches(wanted, readback.filterCondition[i])) ++found;
            if (found != 1) return false;
        }
        return true;
    }
};
static std::unique_ptr<FWP_BYTE_BLOB, WfpFree> app_id() {
    FWP_BYTE_BLOB* raw = nullptr;
    check(FwpmGetAppIdFromFileName0(self_path().c_str(), &raw), "resolve own application ID");
    std::unique_ptr<FWP_BYTE_BLOB, WfpFree> app(raw);
    if (!app || !app->size || !app->data) throw std::runtime_error("empty own application ID");
    return app;
}
static void assert_absent(const GUID& key, const GUID& layer) {
    Session observer;
    observer.open(false);
    FWPM_FILTER0* f = nullptr;
    const auto f_result = FwpmFilterGetByKey0(observer.value, &key, &f);
    std::unique_ptr<FWPM_FILTER0, WfpFree> filters(f);
    FWPM_SUBLAYER0* s = nullptr;
    const auto s_result = FwpmSubLayerGetByKey0(observer.value, &layer, &s);
    std::unique_ptr<FWPM_SUBLAYER0, WfpFree> layers(s);
    if (f_result != FWP_E_FILTER_NOT_FOUND || s_result != FWP_E_SUBLAYER_NOT_FOUND)
        throw std::runtime_error("independent cleanup readback not confirmed");
    observer.close();
}
template<class WhileActive>
static bool run_block(UINT32 local, UINT32 peer, bool outbound, WhileActive while_active,
                      bool range = false, HANDLE off = nullptr) {
    StopSignal cancel;
    const auto app = app_id();
    const auto layer = new_key();
    const auto key = new_key();
    std::wcout << L"PLANNED filter=" << guid_text(key) << L" sublayer=" << guid_text(layer) << std::endl;
    Session owner;
    owner.open(true);
    check(FwpmTransactionBegin0(owner.value, 0), "begin install transaction");
    wchar_t name[] = L"Nyx Sentinel scoped pilot";
    FWPM_SUBLAYER0 sub{};
    sub.subLayerKey = layer;
    sub.displayData.name = name;
    sub.weight = 0x7fff;
    check(FwpmSubLayerAdd0(owner.value, &sub, nullptr), "add dynamic sublayer");
    Rule rule(local, peer, app.get(), key, layer, outbound, range);
    rule.filter.displayData.name = name;
    UINT64 id = 0;
    check(FwpmFilterAdd0(owner.value, &rule.filter, nullptr, &id), "add one scoped filter");
    FWPM_FILTER0* raw = nullptr;
    check(FwpmFilterGetByKey0(owner.value, &key, &raw), "read back proposed filter");
    std::unique_ptr<FWPM_FILTER0, WfpFree> found(raw);
    if (!found || found->filterId != id || !rule.verified(*found))
        throw std::runtime_error("proposed filter did not match exactly");
    if (WaitForSingleObject(stop_event, 0) != WAIT_TIMEOUT ||
        (off && WaitForSingleObject(off, 0) != WAIT_TIMEOUT)) {
        check(FwpmTransactionAbort0(owner.value), "abort canceled filter");
        owner.close();
        assert_absent(key, layer);
        return false;
    }
    check(FwpmTransactionCommit0(owner.value), "commit scoped filter");
    std::wcout << L"ACTIVE filter_id=" << id << (range ? L" scope=outbound_private_ipv4_slash30" :
        outbound ? L" scope=outbound_two_bounded_probes" : L" lease_seconds=30") << std::endl;
    bool result = false;
    try {
        result = while_active();
    } catch (...) {
        owner.close();
        assert_absent(key, layer);
        std::wcout << L"CLEANUP_CONFIRMED own_filter_and_sublayer_absent" << std::endl;
        throw;
    }
    owner.close();
    assert_absent(key, layer);
    std::wcout << L"CLEANUP_CONFIRMED own_filter_and_sublayer_absent" << std::endl;
    return result;
}
#ifndef NYX_AUTO_OUTBOUND
static int block(UINT32 local, UINT32 peer) {
    return run_block(local, peer, false, [] {
        const auto wait = WaitForSingleObject(stop_event, LeaseMs);
        return wait == WAIT_TIMEOUT || wait == WAIT_OBJECT_0;
    }) ? 0 : 2;
}
static bool ipv4_assigned(UINT32 local) {
    Tcp s(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    bind_address(s.value, local, 0);
    return true;
}
static int listen_once(UINT32 local, UINT32 peer, const wchar_t* token) {
    const std::wstring nonce(token);
    if (nonce.size() != 32 || nonce.find_first_not_of(L"0123456789abcdef") != std::wstring::npos)
        throw std::runtime_error("expected 32 lowercase hex characters");
    Tcp server(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    const BOOL exclusive = TRUE;
    if (setsockopt(server.value, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) == SOCKET_ERROR)
        check(static_cast<DWORD>(WSAGetLastError()), "require exclusive listener");
    bind_address(server.value, local, Port);
    if (listen(server.value, 1) == SOCKET_ERROR)
        check(static_cast<DWORD>(WSAGetLastError()), "start test listener");
    std::wcout << L"READY port=" << Port << std::endl;
    fd_set readers{};
    FD_ZERO(&readers);
    FD_SET(server.value, &readers);
    timeval limit{8, 0};
    const int gate = select(0, &readers, nullptr, nullptr, &limit);
    if (gate == 0) { std::wcout << L"NO_DELIVERY" << std::endl; return 3; }
    if (gate == SOCKET_ERROR) check(static_cast<DWORD>(WSAGetLastError()), "wait for test connection");
    sockaddr_in remote{};
    int size = sizeof(remote);
    Tcp connection(accept(server.value, reinterpret_cast<sockaddr*>(&remote), &size));
    if (remote.sin_family != AF_INET || ntohl(remote.sin_addr.S_un.S_addr) != peer)
        throw std::runtime_error("unexpected peer");
    const std::string expected = "NYX-WFP-PROBE/1 " + std::string(nonce.begin(), nonce.end());
    std::string got;
    const ULONGLONG deadline = GetTickCount64() + 2000;
    while (got.size() <= expected.size()) {
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) throw std::runtime_error("test payload timeout");
        const DWORD timeout = static_cast<DWORD>(deadline - now);
        if (setsockopt(connection.value, SOL_SOCKET, SO_RCVTIMEO,
                       reinterpret_cast<const char*>(&timeout), sizeof(timeout)) == SOCKET_ERROR)
            check(static_cast<DWORD>(WSAGetLastError()), "bound test payload reads");
        char buf[64]{};
        const int n = recv(connection.value, buf, sizeof(buf), 0);
        if (n == 0) break;
        if (n == SOCKET_ERROR) check(static_cast<DWORD>(WSAGetLastError()), "receive test payload");
        got.append(buf, static_cast<size_t>(n));
    }
    if (got != expected) throw std::runtime_error("test payload did not match");
    std::wcout << L"DELIVERED" << std::endl;
    return 0;
}
static void self_test() {
    bool rejected = false;
    try { (void)private_v4(L"8.8.8.8"); } catch (const std::runtime_error&) { rejected = true; }
    if (!rejected || private_v4(L"192.168.10.2") != 0xc0a80a02 ||
        private_v4(L"172.31.0.2") != 0xac1f0002)
        throw std::runtime_error("address contract failed");
    UINT8 bytes[] = {1, 2};
    FWP_BYTE_BLOB fake{2, bytes};
    Rule rule(0xc0a80a02, 0xc0a80a03, &fake, new_key(), new_key());
    if (!IsEqualGUID(rule.filter.layerKey, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4)
        || !rule.verified(rule.filter)) throw std::runtime_error("filter contract failed");
    auto altered = rule.conditions;
    auto readback = rule.filter;
    readback.filterCondition = altered.data();
    altered[2] = altered[1];
    if (rule.verified(readback)) throw std::runtime_error("duplicate condition accepted");
    readback.filterCondition = rule.conditions.data();
    readback.flags = FWPM_FILTER_FLAG_PERSISTENT;
    if (rule.verified(readback)) throw std::runtime_error("persistent rule accepted");
}
int wmain(int argc, wchar_t** argv) {
    try {
        Winsock init;
        if (argc == 2 && std::wstring(argv[1]) == L"--self-test") {
            self_test();
            std::wcout << L"SELF_TEST_PASS engine_not_opened firewall_unchanged" << std::endl;
            return 0;
        }
        if (argc < 4 || argc > 5) throw std::runtime_error("usage: --check LOCAL PEER | --listen LOCAL PEER NONCE | --block LOCAL PEER");
        const std::wstring mode(argv[1]);
        const auto local = private_v4(argv[2]);
        const auto peer = private_v4(argv[3]);
        if (local == peer) throw std::runtime_error("local address and peer must differ");
        if (mode == L"--listen" && argc == 5) return listen_once(local, peer, argv[4]);
        if (argc != 4 || (mode != L"--check" && mode != L"--block"))
            throw std::runtime_error("invalid mode or arguments");
        ipv4_assigned(local);
        if (mode == L"--block") return block(local, peer);
        (void)app_id();
        std::wcout << L"SCOPE_READY IPv4 inbound TCP local_port=47836 app=self lease_seconds=30 firewall_unchanged" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "STOP: " << e.what() << '\n';
        return 2;
    }
}

#else
#include "wfp_auto_outbound.inc"
#endif
