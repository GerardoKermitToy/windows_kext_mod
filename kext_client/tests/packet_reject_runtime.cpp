// Bounded, Administrator-only rejection monitor. The default mode accepts ALE
// and blocks tagged NETWORK packets. --ale-inbound blocks receive/accept instead.
// No Update/ClearCache/filter reset is used by the test.
#include "PortmasterKext.h"
#include <windows.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>

int wmain(int argc, wchar_t** argv) {
    // Deliberately require an explicit duration; never leave a driver owner idle.
    const bool ale_inbound = argc == 6 && std::wstring(argv[5]) == L"--ale-inbound";
    if ((argc != 5 && !ale_inbound) || std::wstring(argv[1]) != L"--duration") {
        std::fprintf(stderr, "Usage: packet_reject_runtime --duration N DRIVER_PATH REMOTE_IP [--ale-inbound]\n");
        return 2;
    }
    const auto duration = std::wcstoul(argv[2], nullptr, 10);
    if (duration < 1 || duration > 180) return 2;
    std::string remote;
    if (!pmkext::NormalizeIpAddress(argv[4], remote)) return 2;
    pmkext::Driver driver;
    std::string error;
    if (!driver.Install(argv[3], error) || !driver.Open(error)) {
        std::fprintf(stderr, "ERROR %s\n", error.c_str());
        return 1;
    }
    std::atomic<bool> failed{false};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(duration);
    pmkext::Handlers handlers;
    handlers.on_connection = [&](const pmkext::Connection& c) {
        const bool scoped = c.RemoteIpString() == remote &&
            (c.local_port >= 46100 && c.local_port < 46200 ||
             c.remote_port >= 46100 && c.remote_port < 46200);
        constexpr char marker[] = "PM_BLOCK_TEST";
        const bool tagged = std::search(c.payload.begin(), c.payload.end(),
                                       marker, marker + sizeof(marker) - 1) != c.payload.end();
        const bool block = ale_inbound ? (c.direction == 1 && c.payload_layer == 4) :
                                         (c.payload_layer == 3 && tagged);
        const auto verdict = scoped ?
            (block ? pmkext::Verdict::Block : pmkext::Verdict::Accept) :
            pmkext::Verdict::PermanentAccept;
        std::string verdict_error;
        if (!driver.SendVerdict(c.id, verdict, verdict_error)) {
            std::fprintf(stderr, "ERROR verdict %s\n", verdict_error.c_str());
            failed = true;
        }
        if (scoped) {
            std::printf("CONN id=%llu direction=%u proto=%u layer=%u local=%u remote=%u verdict=%s payload=%s\n",
                static_cast<unsigned long long>(c.id), c.direction, c.protocol,
                c.payload_layer, c.local_port, c.remote_port,
                pmkext::ToString(verdict), c.PayloadHexString().c_str());
            std::fflush(stdout);
        }
    };
    handlers.on_log = [&](const pmkext::LogLine& log) {
        std::printf("LOG %s %s\n", pmkext::ToString(log.severity), log.message.c_str());
        std::fflush(stdout);
        if (log.severity >= pmkext::Severity::Warning) failed = true;
    };
    handlers.on_warning = [&](const std::string& warning) {
        std::fprintf(stderr, "ERROR %s\n", warning.c_str());
        failed = true;
    };
    handlers.on_poll = [&] {
        std::string poll_error;
        if (!driver.RequestLogs(poll_error)) failed = true;
        if (std::chrono::steady_clock::now() >= deadline) driver.Stop();
    };
    std::puts("READY");
    std::fflush(stdout);
    driver.Run(handlers, 100);
    driver.Cleanup();
    std::puts("CLEANUP");
    return failed ? 1 : 0;
}
