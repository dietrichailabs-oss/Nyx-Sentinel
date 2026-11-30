// Independent read-only known-key WFP inventory. No firewall mutation API.
// Isolated Windows engineering lab only; not a production recovery service.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>
#include <rpc.h>
#include <objbase.h>
#include <cstdio>
#include <iostream>
#include <memory>
#include <regex>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

struct Key { std::string text; GUID guid{}; };
static std::string line() {
    char buffer[128]{};
    if (!std::cin.getline(buffer, sizeof(buffer)) || std::cin.eof()) throw std::runtime_error("missing or oversized record");
    return std::string(buffer, static_cast<size_t>(std::cin.gcount() - 1));
}
static Key key(const std::string& text) {
    static const std::regex syntax("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    if (!std::regex_match(text, syntax) || text == "00000000-0000-0000-0000-000000000000")
        throw std::runtime_error("invalid key");
    std::wstring wide = L"{" + std::wstring(text.begin(), text.end()) + L"}";
    Key result{text};
    if (FAILED(CLSIDFromString(wide.c_str(), &result.guid))) throw std::runtime_error("GUID conversion failed");
    return result;
}
static void check(DWORD result, const char* operation) {
    if (result != ERROR_SUCCESS) {
        std::cerr << operation << " error 0x" << std::hex << result << '\n';
        throw std::runtime_error(operation);
    }
}
struct Session {
    HANDLE engine = nullptr;
    bool transaction = false;
    ~Session() {
        if (engine) {
            if (transaction) FwpmTransactionAbort0(engine);
            FwpmEngineClose0(engine);
        }
    }
};
struct WfpFree {
    template<typename T> void operator()(T* value) const noexcept {
        void* memory = value;
        if (memory) FwpmFreeMemory0(&memory);
    }
};
static bool present_filter(HANDLE engine, const Key& item) {
    FWPM_FILTER0* raw = nullptr;
    DWORD status = FwpmFilterGetByKey0(engine, &item.guid, &raw);
    std::unique_ptr<FWPM_FILTER0, WfpFree> value(raw);
    if (status == static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND) && !value) return false;
    check(status, "filter lookup");
    if (!value || !IsEqualGUID(value->filterKey, item.guid)) throw std::runtime_error("ambiguous filter lookup");
    return true;
}
static bool present_layer(HANDLE engine, const Key& item) {
    FWPM_SUBLAYER0* raw = nullptr;
    DWORD status = FwpmSubLayerGetByKey0(engine, &item.guid, &raw);
    std::unique_ptr<FWPM_SUBLAYER0, WfpFree> value(raw);
    if (status == static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND) && !value) return false;
    check(status, "sublayer lookup");
    if (!value || !IsEqualGUID(value->subLayerKey, item.guid)) throw std::runtime_error("ambiguous sublayer lookup");
    return true;
}
int main(int argc, char** argv) {
    try {
        if (argc != 2 || std::string(argv[1]) != "--isolated-lab") throw std::runtime_error("manual isolated-lab confirmation required");
        if (line() != "NYX_WFP_INVENTORY_V1") throw std::runtime_error("invalid protocol");
        auto count_text = line();
        if (!std::regex_match(count_text, std::regex("[1-9][0-9]{0,3}"))) throw std::runtime_error("invalid count");
        unsigned long count = std::stoul(count_text);
        if (count > 4096) throw std::runtime_error("too many keys");
        auto layer = key(line());
        std::set<std::string> seen{layer.text};
        std::vector<Key> filters;
        for (unsigned long i = 0; i < count; ++i) {
            auto item = key(line());
            if (!seen.insert(item.text).second) throw std::runtime_error("duplicate key");
            filters.push_back(item);
        }
        if (std::cin.peek() != std::char_traits<char>::eof() || std::cin.bad()) throw std::runtime_error("trailing input");
        Session owner;
        FWPM_SESSION0 session{};
        session.txnWaitTimeoutInMSec = 5000;
        check(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &owner.engine), "open observer");
        check(FwpmTransactionBegin0(owner.engine, FWPM_TXN_READ_ONLY), "begin read-only transaction");
        owner.transaction = true;
        bool layer_present = present_layer(owner.engine, layer);
        std::vector<bool> states;
        for (const auto& item : filters) states.push_back(present_filter(owner.engine, item));
        check(FwpmTransactionCommit0(owner.engine), "finish read-only transaction");
        owner.transaction = false;
        check(FwpmEngineClose0(owner.engine), "close observer");
        owner.engine = nullptr;
        bool any = layer_present;
        std::cout << "WFP_INV_V1_SUBLAYER " << layer.text << ' ' << (layer_present ? "PRESENT" : "ABSENT") << '\n';
        for (size_t i = 0; i < filters.size(); ++i) {
            any = any || states[i];
            std::cout << "WFP_INV_V1_FILTER " << filters[i].text << ' ' << (states[i] ? "PRESENT" : "ABSENT") << '\n';
        }
        std::cout << "WFP_INV_V1_COMPLETE " << count << '\n' << std::flush;
        if (!std::cout) return 2;
        return any ? 3 : 0;
    } catch (const std::exception& exc) {
        std::cerr << "INVENTORY_STOP: " << exc.what() << '\n';
        return 2;
    }
}
