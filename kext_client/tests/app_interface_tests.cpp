#include "PortmasterKext.h"

#include <windows.h>
#include <fwpmu.h>

#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace pmkext {
struct DriverTestAccess {
    static bool Build(const std::wstring& path, uint64_t luid,
                      std::vector<uint8_t>& command, std::string& error) {
        return Driver::BuildAppInterfaceCommand(path, luid, command, error);
    }
    static bool BuildSourceV4(const std::wstring& path, const uint8_t source_ip[4],
                              std::vector<uint8_t>& command, std::string& error) {
        return Driver::BuildAppSourceV4Command(path, source_ip, command, error);
    }
    static bool BuildSourceV6(const std::wstring& path, const uint8_t source_ip[16],
                              std::vector<uint8_t>& command, std::string& error) {
        return Driver::BuildAppSourceV6Command(path, source_ip, command, error);
    }
};
} // namespace pmkext

namespace {
void Check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

uint32_t ReadU32Le(const uint8_t* bytes) {
    return static_cast<uint32_t>(bytes[0]) |
           (static_cast<uint32_t>(bytes[1]) << 8) |
           (static_cast<uint32_t>(bytes[2]) << 16) |
           (static_cast<uint32_t>(bytes[3]) << 24);
}

struct TestFile {
    std::wstring directory;
    std::wstring path;

    TestFile() {
        wchar_t temp[MAX_PATH] = {};
        Check(GetTempPathW(MAX_PATH, temp) != 0, "GetTempPathW");
        directory = std::wstring(temp) + L"pmkext-app-" + std::to_wstring(GetCurrentProcessId()) +
            L"-" + std::to_wstring(GetTickCount64()) + L"-Тест-应用";
        Check(CreateDirectoryW(directory.c_str(), nullptr) != 0, "CreateDirectoryW Unicode");
        path = directory + L"\\Приложение_é_🚀.exe";
        HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                  CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            RemoveDirectoryW(directory.c_str());
            throw std::runtime_error("CreateFileW Unicode");
        }
        CloseHandle(file);
    }
    ~TestFile() {
        DeleteFileW(path.c_str());
        RemoveDirectoryW(directory.c_str());
    }
};

std::vector<uint8_t> NativeAppId(const std::wstring& path) {
    FWP_BYTE_BLOB* app_id = nullptr;
    Check(FwpmGetAppIdFromFileName0(path.c_str(), &app_id) == ERROR_SUCCESS,
          "FwpmGetAppIdFromFileName0 Unicode");
    Check(app_id != nullptr && app_id->data != nullptr, "native app ID");
    std::vector<uint8_t> result(app_id->data, app_id->data + app_id->size);
    FwpmFreeMemory0(reinterpret_cast<void**>(&app_id));
    return result;
}

void CheckAppId(const std::vector<uint8_t>& command, size_t size_offset,
                const std::vector<uint8_t>& expected) {
    Check(command.size() >= size_offset + 4, "app ID header present");
    const uint32_t size = ReadU32Le(command.data() + size_offset);
    Check(size == expected.size(), "explicit app ID byte size");
    Check(command.size() == size_offset + 4 + size, "app ID payload length");
    Check(std::memcmp(command.data() + size_offset + 4, expected.data(), size) == 0,
          "wire app ID must match the native WFP Unicode blob byte-for-byte");
    Check(size >= sizeof(wchar_t) && command.back() == 0 && command[command.size() - 2] == 0,
          "native app ID has a UTF-16 NUL terminator");

    std::wstring native(size / sizeof(wchar_t), wchar_t{});
    std::memcpy(native.data(), command.data() + size_offset + 4, size);
    Check(native.starts_with(L"\\device\\"), "canonical native device path");
    Check(native.find(L"应用") != std::wstring::npos, "CJK survives canonicalization");
    Check(native.find(L"прил") != std::wstring::npos ||
          native.find(L"Прил") != std::wstring::npos, "Cyrillic survives canonicalization");
    Check(native.find(L"é") != std::wstring::npos, "accented Latin survives");
    Check(native.find(L"🚀") != std::wstring::npos, "UTF-16 surrogate pair survives");
}

void TestUnicodeCanonicalizationAndInterfaceWire() {
    TestFile file;
    std::string error;
    std::vector<uint8_t> command;
    constexpr uint64_t luid = 0xfedcba9876543210ULL;
    const std::vector<uint8_t> expected = NativeAppId(file.path);

    Check(pmkext::DriverTestAccess::Build(file.path, luid, command, error), error.c_str());
    Check(command[0] == 10, "interface command number");
    for (unsigned i = 0; i < 8; ++i) {
        Check(command[1 + i] == static_cast<uint8_t>(luid >> (i * 8)), "full-width LUID LE");
    }
    CheckAppId(command, 9, expected);

    std::wstring upper = file.path;
    CharUpperBuffW(upper.data(), static_cast<DWORD>(upper.size()));
    std::vector<uint8_t> uppercase;
    Check(pmkext::DriverTestAccess::Build(upper, luid, uppercase, error), error.c_str());
    Check(uppercase == command, "Unicode case variants resolve to the same app ID");

    std::vector<uint8_t> remove;
    Check(pmkext::DriverTestAccess::Build(file.path, 0, remove, error), error.c_str());
    for (unsigned i = 1; i <= 8; ++i) Check(remove[i] == 0, "zero LUID removal");
    CheckAppId(remove, 9, expected);
}

void TestSourceWireAndRemoval() {
    TestFile file;
    std::string error;
    const std::vector<uint8_t> expected = NativeAppId(file.path);
    const uint8_t ipv4[4] = {203, 0, 113, 27};
    const uint8_t ipv6[16] = {0x20, 0x01, 0x0d, 0xb8, 0x85, 0xa3, 0x00, 0x00,
                              0x00, 0x00, 0x8a, 0x2e, 0x03, 0x70, 0x73, 0x34};

    std::vector<uint8_t> v4;
    Check(pmkext::DriverTestAccess::BuildSourceV4(file.path, ipv4, v4, error), error.c_str());
    Check(v4[0] == 15 && v4.size() > 9, "IPv4 source command and header");
    Check(std::memcmp(v4.data() + 1, ipv4, sizeof(ipv4)) == 0,
          "IPv4 source address stays in raw network order");
    CheckAppId(v4, 5, expected);

    std::vector<uint8_t> v6;
    Check(pmkext::DriverTestAccess::BuildSourceV6(file.path, ipv6, v6, error), error.c_str());
    Check(v6[0] == 16 && v6.size() > 21, "IPv6 source command and header");
    Check(std::memcmp(v6.data() + 1, ipv6, sizeof(ipv6)) == 0,
          "IPv6 source address stays in raw network order");
    CheckAppId(v6, 17, expected);

    const uint8_t zero_v4[4] = {};
    const uint8_t zero_v6[16] = {};
    std::vector<uint8_t> remove_v4;
    std::vector<uint8_t> remove_v6;
    Check(pmkext::DriverTestAccess::BuildSourceV4(file.path, zero_v4, remove_v4, error), error.c_str());
    Check(pmkext::DriverTestAccess::BuildSourceV6(file.path, zero_v6, remove_v6, error), error.c_str());
    Check(std::memcmp(remove_v4.data() + 1, zero_v4, sizeof(zero_v4)) == 0,
          "zero IPv4 source removal payload");
    Check(std::memcmp(remove_v6.data() + 1, zero_v6, sizeof(zero_v6)) == 0,
          "zero IPv6 source removal payload");
    CheckAppId(remove_v4, 5, expected);
    CheckAppId(remove_v6, 17, expected);
}

void TestInvalidPathsNullPointersAndUnopenedDevice() {
    TestFile file;
    std::string error;
    const uint8_t ipv4[4] = {198, 51, 100, 9};
    const uint8_t ipv6[16] = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
                              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09};
    std::vector<uint8_t> command{1, 2, 3};

    Check(!pmkext::DriverTestAccess::Build(L"", 1, command, error), "reject empty path");
    Check(command.empty(), "clear interface command after invalid path");
    std::wstring embedded = L"C:\\valid.exe";
    embedded.push_back(wchar_t{});
    embedded += L"ignored.exe";
    Check(!pmkext::DriverTestAccess::BuildSourceV4(embedded, ipv4, command, error),
          "reject source path with embedded NUL");
    Check(command.empty(), "clear source command after invalid path");
    Check(!pmkext::DriverTestAccess::BuildSourceV4(file.path, nullptr, command, error),
          "reject null IPv4 source pointer");
    Check(command.empty(), "clear IPv4 command after null pointer");
    Check(!pmkext::DriverTestAccess::BuildSourceV6(file.path, nullptr, command, error),
          "reject null IPv6 source pointer");
    Check(command.empty(), "clear IPv6 command after null pointer");

    pmkext::Driver unopened;
    Check(!unopened.SetAppInterface(file.path, 1, error), "interface IOCTL must fail unopened");
    Check(!unopened.SetAppSourceV4(file.path, ipv4, error), "IPv4 source IOCTL must fail unopened");
    Check(!unopened.SetAppSourceV4(file.path, ipv4, error, true),
          "IPv4 source WriteFile must fail unopened");
    Check(!unopened.SetAppSourceV6(file.path, ipv6, error), "IPv6 source IOCTL must fail unopened");
    Check(!unopened.SetAppSourceV6(file.path, ipv6, error, true),
          "IPv6 source WriteFile must fail unopened");
    Check(!unopened.SetAppSourceV4(file.path, nullptr, error),
          "null IPv4 source API pointer must fail unopened");
    Check(!unopened.SetAppSourceV6(file.path, nullptr, error),
          "null IPv6 source API pointer must fail unopened");
}
} // namespace

int main() {
    try {
        TestUnicodeCanonicalizationAndInterfaceWire();
        TestSourceWireAndRemoval();
        TestInvalidPathsNullPointersAndUnopenedDevice();
        std::printf("PASS: Unicode app ID, interface, and source command tests\n");
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "FAIL: %s\n", e.what());
        return 1;
    }
}
