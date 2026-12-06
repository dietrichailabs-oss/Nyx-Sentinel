// Outbound automation: byte-for-byte echo over one test and one control port.
constexpr UINT16 Control = 47837;
constexpr size_t Payload = 43;
enum class Result { Echo, ConnectDenied, Other };

static void make_nonblocking(SOCKET s) {
    u_long on = 1;
    if (ioctlsocket(s, FIONBIO, &on) == SOCKET_ERROR)
        check(static_cast<DWORD>(WSAGetLastError()), "nonblocking socket");
}
static int wait_socket(SOCKET s, bool write, const ULONGLONG deadline) {
    const auto now = GetTickCount64();
    if (now >= deadline) return 0;
    const auto ms = deadline - now;
    timeval tv{static_cast<long>(ms / 1000), static_cast<long>((ms % 1000) * 1000)};
    fd_set available{}, exceptional{};
    FD_ZERO(&available); FD_SET(s, &available);
    FD_ZERO(&exceptional); FD_SET(s, &exceptional);
    return select(0, write ? nullptr : &available, write ? &available : nullptr,
                  write ? &exceptional : nullptr, &tv);
}
static bool transfer(SOCKET s, char* data, size_t size, bool write, ULONGLONG deadline) {
    size_t done = 0;
    while (done < size) {
        if (wait_socket(s, write, deadline) <= 0) return false;
        const int remaining = static_cast<int>(size - done);
        const int n = write ? send(s, data + done, remaining, 0) : recv(s, data + done, remaining, 0);
        if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) continue;
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}
static Result probe(UINT32 local, UINT32 peer, UINT16 port) {
    Tcp s(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    bind_address(s.value, local, 0);
    make_nonblocking(s.value);
    const auto dest = address(peer, port);
    const auto deadline = GetTickCount64() + 1800;
    if (connect(s.value, reinterpret_cast<const sockaddr*>(&dest), sizeof(dest)) == SOCKET_ERROR) {
        int error = WSAGetLastError();
        if (error == WSAEWOULDBLOCK || error == WSAEINPROGRESS) {
            const int ready = wait_socket(s.value, true, deadline);
            if (ready == 0) return Result::ConnectDenied;
            int len = sizeof(error);
            if (ready < 0 || getsockopt(s.value, SOL_SOCKET, SO_ERROR,
                    reinterpret_cast<char*>(&error), &len) == SOCKET_ERROR) return Result::Other;
        }
        if (error == WSAEACCES || error == WSAETIMEDOUT) return Result::ConnectDenied;
        if (error != 0) return Result::Other;
    }
    const auto token = guid_text(new_key());
    std::string expected = "NYX2 " + std::string(token.begin(), token.end());
    std::array<char, Payload> response{};
    if (expected.size() != response.size() ||
        !transfer(s.value, expected.data(), expected.size(), true, deadline) ||
        !transfer(s.value, response.data(), response.size(), false, deadline)) return Result::Other;
    return std::memcmp(response.data(), expected.data(), response.size()) == 0 ? Result::Echo : Result::Other;
}
static void open_listener(SOCKET s, UINT32 local, UINT16 port) {
    const BOOL exclusive = TRUE;
    if (setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) == SOCKET_ERROR)
        check(static_cast<DWORD>(WSAGetLastError()), "require exclusive listener");
    bind_address(s, local, port);
    if (listen(s, 4) == SOCKET_ERROR) check(static_cast<DWORD>(WSAGetLastError()), "start listener");
    make_nonblocking(s);
}
static void echo_one(SOCKET listener, UINT32 peer) {
    sockaddr_in remote{};
    int len = sizeof(remote);
    const SOCKET raw = accept(listener, reinterpret_cast<sockaddr*>(&remote), &len);
    if (raw == INVALID_SOCKET) {
        if (WSAGetLastError() == WSAEWOULDBLOCK) return;
        check(static_cast<DWORD>(WSAGetLastError()), "accept peer");
    }
    Tcp s(raw);
    if (remote.sin_family != AF_INET || ntohl(remote.sin_addr.S_un.S_addr) != peer) return;
    make_nonblocking(s.value);
    std::array<char, Payload> data{};
    const auto deadline = GetTickCount64() + 1000;
    if (transfer(s.value, data.data(), data.size(), false, deadline) &&
        std::memcmp(data.data(), "NYX2 {", 6) == 0 && data.back() == '}')
        (void)transfer(s.value, data.data(), data.size(), true, deadline);
}
static void serve(UINT32 local, UINT32 peer) {
    StopSignal stop;
    Tcp test(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    Tcp ctrl(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    open_listener(test.value, local, Port);
    open_listener(ctrl.value, local, Control);
    std::cout << "PEER_READY (up to 3 minutes, Ctrl+C to stop)" << std::endl;
    const auto deadline = GetTickCount64() + 180000;
    while (GetTickCount64() < deadline && WaitForSingleObject(stop_event, 0) == WAIT_TIMEOUT) {
        fd_set set{};
        FD_ZERO(&set); FD_SET(test.value, &set); FD_SET(ctrl.value, &set);
        timeval timeout{0, 250000};
        const int n = select(0, &set, nullptr, nullptr, &timeout);
        if (n == SOCKET_ERROR) check(static_cast<DWORD>(WSAGetLastError()), "wait on peer listeners");
        if (n > 0) {
            if (FD_ISSET(test.value, &set)) echo_one(test.value, peer);
            if (FD_ISSET(ctrl.value, &set)) echo_one(ctrl.value, peer);
        }
    }
}
static void verify_loopback_exchange() {
    constexpr UINT32 loopback = 0x7f000001;
    Tcp listener(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    open_listener(listener.value, loopback, 0);
    sockaddr_in bound{};
    int size = sizeof(bound);
    if (getsockname(listener.value, reinterpret_cast<sockaddr*>(&bound), &size) == SOCKET_ERROR)
        check(static_cast<DWORD>(WSAGetLastError()), "get loopback port");
    auto responder = std::async(std::launch::async, [&] {
        if (wait_socket(listener.value, false, GetTickCount64() + 1800) <= 0)
            throw std::runtime_error("loopback listener timed out");
        echo_one(listener.value, loopback);
    });
    const auto result = probe(loopback, loopback, ntohs(bound.sin_port));
    responder.get();
    if (result != Result::Echo) throw std::runtime_error("loopback nonce echo failed");
}
static const char* result_text(Result value) {
    if (value == Result::Echo) return "DELIVERED";
    if (value == Result::ConnectDenied) return "CONNECT_DENIED_OR_TIMED_OUT";
    return "INCONCLUSIVE";
}
static bool phase(const char* label, UINT32 local, UINT32 peer, Result expect) {
    const auto t = probe(local, peer, Port);
    const auto c = probe(local, peer, Control);
    std::wcout << label << L" test=" << result_text(t) << L" control=" << result_text(c) << std::endl;
    return t == expect && c == Result::Echo;
}
static int run_automatic(UINT32 local, UINT32 peer) {
    if (!phase("BASELINE", local, peer, Result::Echo)) {
        std::wcout << L"STOP baseline not established; firewall unchanged" << std::endl;
        return 3;
    }
    const bool active = run_block(local, peer, true, [&] {
        const bool observed = phase("DURING", local, peer, Result::ConnectDenied);
        return observed && WaitForSingleObject(stop_event, 0) == WAIT_TIMEOUT;
    });
    const bool after = phase("AFTER", local, peer, Result::Echo);
    std::wcout << (active && after ? L"OUTBOUND_PILOT_PASS" : L"OUTBOUND_PILOT_INCONCLUSIVE") << std::endl;
    return active && after ? 0 : 4;
}
struct RangeEvent {
    HANDLE value;
    RangeEvent(const std::wstring& name, DWORD access) : value(OpenEventW(access, FALSE, name.c_str())) {
        if (!value) check(GetLastError(), "open desktop range event");
    }
    ~RangeEvent() { CloseHandle(value); }
    RangeEvent(const RangeEvent&) = delete;
    RangeEvent& operator=(const RangeEvent&) = delete;
};

static int run_range(UINT32 local, UINT32 peer, const std::wstring& nonce) {
    if (nonce.size() != 32 || nonce.find_first_not_of(L"0123456789abcdef") != std::wstring::npos)
        throw std::runtime_error("invalid desktop range session");
    const auto prefix = L"Local\\NyxSentinelRange-" + nonce;
    RangeEvent off(prefix + L"-off", SYNCHRONIZE);
    RangeEvent signal(prefix + L"-active", EVENT_MODIFY_STATE);
    UINT8 bytes[] = {1};
    FWP_BYTE_BLOB fake{1, bytes};
    // Reject unsafe endpoint geometry before touching the network or firewall.
    Rule validated(local, peer, &fake, GUID{}, GUID{}, true, true);
    if (WaitForSingleObject(off.value, 0) == WAIT_OBJECT_0) return 5;
    if (!phase("BASELINE", local, peer, Result::Echo)) return 3;
    const bool observed = run_block(local, peer, true, [&] {
        const auto deadline = GetTickCount64() + 20000;
        HANDLE stop[] = {off.value, stop_event};
        if (WaitForMultipleObjects(2, stop, FALSE, 0) != WAIT_TIMEOUT) return false;
        if (!phase("DURING", local, peer, Result::ConnectDenied)) return false;
        if (WaitForMultipleObjects(2, stop, FALSE, 0) != WAIT_TIMEOUT) return true;
        if (!SetEvent(signal.value)) check(GetLastError(), "publish verified range state");
        const auto now = GetTickCount64();
        const auto wait = WaitForMultipleObjects(2, stop, FALSE,
            now < deadline ? static_cast<DWORD>(deadline - now) : 0);
        if (!ResetEvent(signal.value)) check(GetLastError(), "clear verified range state");
        if (wait == WAIT_FAILED) check(GetLastError(), "wait for range off");
        return wait == WAIT_TIMEOUT || wait == WAIT_OBJECT_0 || wait == WAIT_OBJECT_0 + 1;
    }, true, off.value);
    if (!phase("AFTER", local, peer, Result::Echo)) return 4;
    if (observed) {
        std::wcout << L"OUTBOUND_RANGE_PILOT_PASS" << std::endl;
        return 0;
    }
    return WaitForSingleObject(off.value, 0) == WAIT_OBJECT_0 ? 5 : 4;
}

static void verify_range_shape(FWP_BYTE_BLOB* app) {
    constexpr UINT32 local = 0x0a000009, peer = 0x0a000006;
    Rule range(local, peer, app, new_key(), new_key(), true, true);
    if (!range.verified(range.filter) || range.remote_range.addr != 0x0a000004 ||
        range.remote_range.mask != PilotRangeMask ||
        !IsEqualGUID(range.filter.layerKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4) ||
        range.conditions[3].conditionValue.uint16 != Port)
        throw std::runtime_error("range filter scope mismatch");
    auto altered = range.conditions;
    auto readback = range.filter;
    readback.filterCondition = altered.data();
    FWP_V4_ADDR_AND_MASK bigger{0x0a000000, 0xfffffff0};
    altered[2].conditionValue.v4AddrMask = &bigger;
    if (range.verified(readback)) throw std::runtime_error("wider prefix accepted by scope check");
    bool rejected = false;
    try { Rule invalid(0x0a000005, peer, app, new_key(), new_key(), true, true); }
    catch (const std::runtime_error&) { rejected = true; }
    if (!rejected) throw std::runtime_error("range unexpectedly contains the local IP");
}
int wmain(int argc, wchar_t** argv) {
    try {
        Winsock init;
        if (argc == 2 && std::wstring(argv[1]) == L"--self-test") {
            UINT8 bytes[] = {1, 2};
            FWP_BYTE_BLOB fake{2, bytes};
            Rule rule(0xc0a84452, 0xc0a84445, &fake, new_key(), new_key(), true);
            if (!rule.verified(rule.filter) ||
                !IsEqualGUID(rule.filter.layerKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4) ||
                !IsEqualGUID(rule.conditions[3].fieldKey, FWPM_CONDITION_IP_REMOTE_PORT) ||
                rule.conditions[3].conditionValue.uint16 != Port)
                throw std::runtime_error("outbound scope mismatch");
            auto altered = rule.conditions;
            altered[3].conditionValue.uint16 = Control;
            auto readback = rule.filter;
            readback.filterCondition = altered.data();
            if (rule.verified(readback)) throw std::runtime_error("control port accepted by scope check");
            verify_loopback_exchange();
            std::wcout << L"SELF_TEST_PASS engine_not_opened firewall_unchanged" << std::endl;
            return 0;
        }
        if (argc == 2 && std::wstring(argv[1]) == L"--range-self-test") {
            UINT8 bytes[] = {1, 2};
            FWP_BYTE_BLOB fake{2, bytes};
            verify_range_shape(&fake);
            std::wcout << L"RANGE_SELF_TEST_PASS engine_not_opened firewall_unchanged" << std::endl;
            return 0;
        }
        if (argc != 4 && argc != 5) throw std::runtime_error("invalid pilot arguments");
        const auto local = private_v4(argv[2]);
        const auto peer = private_v4(argv[3]);
        if (local == peer) throw std::runtime_error("local address and peer must differ");
        const std::wstring mode(argv[1]);
        if (argc == 5 && mode == L"--range") return run_range(local, peer, argv[4]);
        if (argc != 4) throw std::runtime_error("invalid pilot arguments");
        if (mode == L"--peer") { serve(local, peer); return 0; }
        if (mode == L"--main") return run_automatic(local, peer);
        throw std::runtime_error("unknown mode");
    } catch (const std::exception& e) {
        std::cerr << "STOP: " << e.what() << '\n';
        return 2;
    }
}
