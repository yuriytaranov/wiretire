#pragma once

#include <windows.h>
#include <bcrypt.h>
#include <shellapi.h>
#include <shlobj.h>
#include <algorithm>
#include <cstdlib>
#include <cwctype>
#include <mutex>
#include <string>
#include <vector>

#include "json_mini.hpp"

namespace wt {

struct IpcResult {
    bool ok = false;
    int statusCode = 0;
    JVal json;
    std::wstring errorMsg;
};

class NamedPipeClient {
public:
    explicit NamedPipeClient(std::wstring explicitPipe = L"")
        : explicitPipe_(std::move(explicitPipe)) {}

    static std::wstring ExeDir() {
        wchar_t buf[MAX_PATH * 4] = {};
        DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH * 4 - 1);
        std::wstring full(buf, n);
        size_t pos = full.find_last_of(L"\\/");
        return pos == std::wstring::npos ? L"." : full.substr(0, pos);
    }

    static std::wstring SiblingWiretireExe() {
        std::wstring cand = ExeDir() + L"\\wiretire.exe";
        if (GetFileAttributesW(cand.c_str()) != INVALID_FILE_ATTRIBUTES) {
            return cand;
        }
        return L"wiretire.exe";
    }

    static std::wstring DefaultUserConfigDir() {
        wchar_t envBuf[2048] = {};
        if (GetEnvironmentVariableW(L"WIRETIRE_CONFIG_DIR", envBuf, 2047) > 0) {
            return envBuf;
        }
        if (GetEnvironmentVariableW(L"APPDATA", envBuf, 2047) > 0) {
            return std::wstring(envBuf) + L"\\WireTire\\default";
        }
        return L".wiretire";
    }

    static std::string Sha256HexPrefix6(const std::string& input) {
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        uint8_t digest[32] = {};
        if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
            BCryptHash(hAlg, nullptr, 0,
                       reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())),
                       static_cast<ULONG>(input.size()),
                       digest, sizeof(digest));
            BCryptCloseAlgorithmProvider(hAlg, 0);
        }
        char hex[16] = {};
        snprintf(hex, sizeof(hex), "%02x%02x%02x%02x%02x%02x",
                 digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]);
        return std::string(hex);
    }

    static std::wstring UserPipeForConfigDir(const std::wstring& cfgDir) {
        wchar_t fullBuf[2048] = {};
        DWORD n = GetFullPathNameW(cfgDir.c_str(), 2047, fullBuf, nullptr);
        std::wstring absPath = n > 0 ? std::wstring(fullBuf, n) : cfgDir;
        std::string utf8 = WideToUtf8(absPath);
        std::transform(utf8.begin(), utf8.end(), utf8.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return L"\\\\.\\pipe\\WireTireDaemon-" + Utf8ToWide(Sha256HexPrefix6(utf8));
    }

    static HANDLE TryOpenSinglePipe(const std::wstring& pipePath, DWORD& outErr) {
        outErr = ERROR_SUCCESS;
        for (int attempt = 0; attempt < 4; ++attempt) {
            HANDLE h = CreateFileW(pipePath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
            if (h != INVALID_HANDLE_VALUE) {
                return h;
            }
            outErr = GetLastError();
            if (outErr == ERROR_PIPE_BUSY) {
                WaitNamedPipeW(pipePath.c_str(), 250);
                continue;
            }
            break;
        }
        return INVALID_HANDLE_VALUE;
    }

    void EnsurePersistentServiceOnce() {
        if (!explicitPipe_.empty()) return;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (ensuredOnce_) return;
            ensuredOnce_ = true;
            lastEnsureTick_ = GetTickCount64();
        }
        const std::wstring sysPipe = L"\\\\.\\pipe\\WireTireDaemon";
        const std::wstring usrPipe = UserPipeForConfigDir(DefaultUserConfigDir());
        if (WaitNamedPipeW(sysPipe.c_str(), 80) || WaitNamedPipeW(usrPipe.c_str(), 80)) {
            return;
        }
        ForceStartLocalService();
    }

    void ForceStartLocalService() {
        const std::wstring sysPipe = L"\\\\.\\pipe\\WireTireDaemon";
        const std::wstring usrPipe = UserPipeForConfigDir(DefaultUserConfigDir());
        RunHiddenWiretireCommand(L"service ensure", 5000);
        if (WaitNamedPipeW(sysPipe.c_str(), 200) || WaitNamedPipeW(usrPipe.c_str(), 200)) {
            return;
        }
        // Direct fallback: spawn detached user-mode daemon right away if SCM/registry start did not raise a pipe yet.
        RunHiddenWiretireCommand(L"daemon --mode user", 0);
        for (int i = 0; i < 15; ++i) {
            if (WaitNamedPipeW(usrPipe.c_str(), 100) || WaitNamedPipeW(sysPipe.c_str(), 50)) {
                return;
            }
            Sleep(100);
        }
    }

    HANDLE OpenActivePipe(std::wstring& chosenPipe, DWORD& lastErr) {
        lastErr = ERROR_SUCCESS;
        if (!explicitPipe_.empty()) {
            chosenPipe = explicitPipe_;
            return TryOpenSinglePipe(chosenPipe, lastErr);
        }
        wchar_t envPipe[1024] = {};
        if (GetEnvironmentVariableW(L"WIRETIRE_IPC_ADDR", envPipe, 1023) > 0) {
            chosenPipe = envPipe;
            return TryOpenSinglePipe(chosenPipe, lastErr);
        }

        const std::wstring sysPipe = L"\\\\.\\pipe\\WireTireDaemon";
        const std::wstring usrPipe = UserPipeForConfigDir(DefaultUserConfigDir());

        HANDLE h = TryOpenSinglePipe(sysPipe, lastErr);
        if (h != INVALID_HANDLE_VALUE) {
            chosenPipe = sysPipe;
            return h;
        }
        DWORD usrErr = ERROR_SUCCESS;
        h = TryOpenSinglePipe(usrPipe, usrErr);
        if (h != INVALID_HANDLE_VALUE) {
            chosenPipe = usrPipe;
            lastErr = ERROR_SUCCESS;
            return h;
        }

        bool shouldEnsure = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            ULONGLONG now = GetTickCount64();
            if (now - lastEnsureTick_ >= 5000) {
                lastEnsureTick_ = now;
                ensuredOnce_ = true;
                shouldEnsure = true;
            }
        }
        if (shouldEnsure) {
            ForceStartLocalService();
            h = TryOpenSinglePipe(sysPipe, lastErr);
            if (h != INVALID_HANDLE_VALUE) {
                chosenPipe = sysPipe;
                return h;
            }
            h = TryOpenSinglePipe(usrPipe, usrErr);
            if (h != INVALID_HANDLE_VALUE) {
                chosenPipe = usrPipe;
                lastErr = ERROR_SUCCESS;
                return h;
            }
        }

        chosenPipe = sysPipe;
        if (lastErr == ERROR_FILE_NOT_FOUND && usrErr != ERROR_FILE_NOT_FOUND) {
            chosenPipe = usrPipe;
            lastErr = usrErr;
        }
        return INVALID_HANDLE_VALUE;
    }

    static bool RunHiddenWiretireCommand(const std::wstring& args, DWORD waitMs) {
        std::wstring exe = SiblingWiretireExe();
        std::wstring cmdLine = L"\"" + exe + L"\" " + args;
        STARTUPINFOW si = {};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi = {};
        std::vector<wchar_t> mutableCmd(cmdLine.begin(), cmdLine.end());
        mutableCmd.push_back(L'\0');
        if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE,
                            CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP, nullptr, nullptr, &si, &pi)) {
            return false;
        }
        if (waitMs > 0) {
            WaitForSingleObject(pi.hProcess, waitMs);
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return true;
    }

    /// Elevates via Windows UAC (`runas`) to install & start the system-wide Windows Service (`WireTireService` in services.msc),
    /// migrating the user's enrolled profile to `%ProgramData%\WireTire\client` if not enrolled there yet.
    static bool PromoteToSystemServiceWithUAC(HWND hwnd, const std::wstring& currentUserCfgDir) {
        std::wstring exe = SiblingWiretireExe();
        wchar_t progData[1024] = {};
        std::wstring sysCfg = L"C:\\ProgramData\\WireTire\\client";
        if (GetEnvironmentVariableW(L"ProgramData", progData, 1023) > 0) {
            sysCfg = std::wstring(progData) + L"\\WireTire\\client";
        }
        std::wstring params = L"/c mkdir \"" + sysCfg + L"\" 2>nul & ";
        if (!currentUserCfgDir.empty()) {
            params += L"if not exist \"" + sysCfg + L"\\profile.json\" (copy /y \"" + currentUserCfgDir + L"\\*.json\" \"" + sysCfg +
                      L"\\\" >nul 2>nul & copy /y \"" + currentUserCfgDir + L"\\*.crt\" \"" + sysCfg +
                      L"\\\" >nul 2>nul & copy /y \"" + currentUserCfgDir + L"\\*.key\" \"" + sysCfg + L"\\\" >nul 2>nul) & ";
        }
        params += L"\"" + exe + L"\" service install --mode system";

        SHELLEXECUTEINFOW sei = {};
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.hwnd = hwnd;
        sei.lpVerb = L"runas";
        sei.lpFile = L"cmd.exe";
        sei.lpParameters = params.c_str();
        sei.nShow = SW_HIDE;
        if (!ShellExecuteExW(&sei)) {
            return false;
        }
        DWORD code = 1;
        if (sei.hProcess) {
            WaitForSingleObject(sei.hProcess, 15000);
            GetExitCodeProcess(sei.hProcess, &code);
            CloseHandle(sei.hProcess);
        }
        if (code == 0) {
            RunHiddenWiretireCommand(L"service uninstall --mode user", 4000);
            return true;
        }
        return false;
    }

    IpcResult Request(const std::string& method, const std::string& path, const std::string& jsonBody = "") {
        IpcResult res;
        std::wstring pipePath;
        DWORD openErr = ERROR_SUCCESS;
        HANDLE hPipe = OpenActivePipe(pipePath, openErr);
        if (hPipe == INVALID_HANDLE_VALUE) {
            res.errorMsg = L"Служба WireTire недоступна (" + pipePath + L", код " + std::to_wstring(openErr) + L")";
            return res;
        }

        // Keep HTTP/1.1 connection alive until the client finishes reading Content-Length / chunked body,
        // preventing early server DisconnectNamedPipe races.
        std::string req = method + " " + path + " HTTP/1.1\r\nHost: ipc\r\nConnection: keep-alive\r\n";
        if (!jsonBody.empty()) {
            req += "Content-Type: application/json\r\nContent-Length: " + std::to_string(jsonBody.size()) + "\r\n";
        }
        req += "\r\n" + jsonBody;

        DWORD totalSent = 0;
        while (totalSent < req.size()) {
            DWORD written = 0;
            if (!WriteFile(hPipe, req.data() + totalSent, static_cast<DWORD>(req.size() - totalSent), &written, nullptr) || written == 0) {
                DWORD werr = GetLastError();
                CloseHandle(hPipe);
                res.errorMsg = L"Ошибка отправки команды в Named Pipe (код " + std::to_wstring(werr) + L")";
                return res;
            }
            totalSent += written;
        }

        std::string rawResp;
        char buf[16384];
        size_t hdrEnd = std::string::npos;
        long long contentLength = -1;
        bool isChunked = false;

        while (true) {
            DWORD got = 0;
            BOOL ok = ReadFile(hPipe, buf, sizeof(buf), &got, nullptr);
            if (got > 0) {
                rawResp.append(buf, got);
                if (hdrEnd == std::string::npos) {
                    hdrEnd = rawResp.find("\r\n\r\n");
                    if (hdrEnd != std::string::npos) {
                        std::string hdrLower = rawResp.substr(0, hdrEnd);
                        std::transform(hdrLower.begin(), hdrLower.end(), hdrLower.begin(),
                                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                        contentLength = ParseContentLength(hdrLower);
                        isChunked = (hdrLower.find("transfer-encoding: chunked") != std::string::npos);
                    }
                }
                if (hdrEnd != std::string::npos) {
                    size_t bodyStart = hdrEnd + 4;
                    if (contentLength >= 0 && rawResp.size() >= bodyStart + static_cast<size_t>(contentLength)) {
                        break;
                    }
                    if (isChunked && IsChunkedComplete(rawResp, bodyStart)) {
                        break;
                    }
                }
            }
            if (!ok || got == 0) {
                break;
            }
        }
        CloseHandle(hPipe);

        if (hdrEnd == std::string::npos) {
            hdrEnd = rawResp.find("\r\n\r\n");
        }
        if (hdrEnd == std::string::npos) {
            res.errorMsg = L"Пустой или некорректный ответ службы WireTire (" + std::to_wstring(rawResp.size()) + L" байт)";
            return res;
        }
        std::string hdr = rawResp.substr(0, hdrEnd);
        std::string body = rawResp.substr(hdrEnd + 4);
        if (contentLength >= 0 && body.size() > static_cast<size_t>(contentLength)) {
            body.resize(static_cast<size_t>(contentLength));
        }

        size_t sp1 = hdr.find(' ');
        if (sp1 != std::string::npos) {
            res.statusCode = std::atoi(hdr.c_str() + sp1 + 1);
        }

        if (isChunked) {
            body = DecodeChunked(body);
        }

        res.json = ParseJson(body);
        if (res.statusCode >= 200 && res.statusCode < 300) {
            res.ok = true;
        } else {
            std::string errUtf8 = res.json.str("error");
            res.errorMsg = errUtf8.empty() ? (L"HTTP " + std::to_wstring(res.statusCode)) : Utf8ToWide(errUtf8);
        }
        return res;
    }

private:
    std::wstring explicitPipe_;
    std::mutex mu_;
    bool ensuredOnce_ = false;
    ULONGLONG lastEnsureTick_ = 0;

    static long long ParseContentLength(const std::string& hdrLower) {
        const std::string key = "content-length:";
        size_t pos = hdrLower.find(key);
        if (pos == std::string::npos) return -1;
        pos += key.size();
        while (pos < hdrLower.size() && (hdrLower[pos] == ' ' || hdrLower[pos] == '\t')) ++pos;
        size_t end = hdrLower.find("\r\n", pos);
        std::string val = hdrLower.substr(pos, end == std::string::npos ? std::string::npos : (end - pos));
        if (val.empty()) return -1;
        return std::strtoll(val.c_str(), nullptr, 10);
    }

    static bool IsChunkedComplete(const std::string& raw, size_t pos) {
        while (pos < raw.size()) {
            size_t lineEnd = raw.find("\r\n", pos);
            if (lineEnd == std::string::npos) return false;
            std::string hexStr = raw.substr(pos, lineEnd - pos);
            size_t semi = hexStr.find(';');
            if (semi != std::string::npos) hexStr.resize(semi);
            if (hexStr.empty()) return false;
            char* endPtr = nullptr;
            unsigned long long chunkLen = std::strtoull(hexStr.c_str(), &endPtr, 16);
            if (endPtr == hexStr.c_str()) return false;
            size_t dataStart = lineEnd + 2;
            if (chunkLen == 0) {
                return raw.size() >= dataStart + 2 && raw.compare(dataStart, 2, "\r\n") == 0;
            }
            size_t nextChunk = dataStart + static_cast<size_t>(chunkLen) + 2;
            if (raw.size() < nextChunk) return false;
            pos = nextChunk;
        }
        return false;
    }

    static std::string DecodeChunked(const std::string& in) {
        std::string out;
        size_t pos = 0;
        while (pos < in.size()) {
            size_t lineEnd = in.find("\r\n", pos);
            if (lineEnd == std::string::npos) break;
            std::string hexStr = in.substr(pos, lineEnd - pos);
            size_t semi = hexStr.find(';');
            if (semi != std::string::npos) hexStr.resize(semi);
            size_t chunkLen = static_cast<size_t>(std::strtoull(hexStr.c_str(), nullptr, 16));
            if (chunkLen == 0) break;
            size_t start = lineEnd + 2;
            if (start >= in.size()) break;
            size_t take = std::min(chunkLen, in.size() - start);
            out.append(in, start, take);
            pos = start + take + 2;
        }
        return out;
    }
};

} // namespace wt
