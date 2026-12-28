#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <d2d1.h>
#include <dwmapi.h>
#include <dwrite.h>
#include <shellapi.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "json_mini.hpp"
#include "pipe_ipc.hpp"
#include "tray_icon.hpp"

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif
#ifndef DWMWA_WINDOW_CORNER_PREFERENCE
#define DWMWA_WINDOW_CORNER_PREFERENCE 33
#endif
#ifndef DWMWA_CAPTION_COLOR
#define DWMWA_CAPTION_COLOR 35
#endif

#ifndef WIRETIRE_APP_VERSION
#define WIRETIRE_APP_VERSION "1.0.0"
#endif

namespace wt {

constexpr UINT WM_WT_TRAY       = WM_APP + 10;
constexpr UINT WM_WT_OPEN_IPC   = WM_APP + 11;
constexpr UINT WM_WT_STATE_SYNC = WM_APP + 12;
constexpr UINT WM_WT_BANNER     = WM_APP + 13;

constexpr int CMD_TRAY_SETTINGS       = 1001;
constexpr int CMD_TRAY_TOGGLE_PRIMARY = 1002;
constexpr int CMD_TRAY_UPDATE_OPEN    = 1003;
constexpr int CMD_TRAY_QUIT           = 1099;
constexpr int CMD_TRAY_ROUTE_BASE     = 2000; // + idx*10 + (1=system, 2=socks5, 3=disconnect)

enum class ScreenKind {
    Routes = 0,
    Editor,
    MyDevices,
    RouteDetail,
    DeviceSettings,
    OwnerHome,
    OwnerNodes,
    OwnerCluster,
    OwnerDevices,
    OwnerUsers,
    OwnerInvites,
    OwnerGrants,
    OwnerDiagnostics
};

struct HitZone {
    D2D1_RECT_F rect;
    std::function<void()> onClick;
    std::function<void(POINT)> onRightClick;
};

struct EditorDraft {
    std::string routeId;
    std::string name;
    bool titleAuto = true;
    std::string entryId;
    std::vector<std::string> relays;
    std::string exitId;
    bool dirty = false;
    bool initialized = false;
};

static D2D1_COLOR_F HexColor(uint32_t rgb, float a = 1.0f) {
    return D2D1::ColorF(((rgb >> 16) & 0xFF) / 255.0f,
                        ((rgb >> 8) & 0xFF) / 255.0f,
                        (rgb & 0xFF) / 255.0f, a);
}

class WireTireWinApp {
public:
    WireTireWinApp(HINSTANCE hInst, std::wstring explicitPipe, std::string initialOpen, bool noTray)
        : hInst_(hInst), ipc_(std::move(explicitPipe)), initialOpen_(std::move(initialOpen)), noTray_(noTray) {
        char hostBuf[128] = {};
        DWORD sz = sizeof(hostBuf) - 1;
        if (GetComputerNameA(hostBuf, &sz) && sz > 0) {
            std::string h(hostBuf, sz);
            std::string slug;
            for (unsigned char c : h) {
                if (std::isalnum(c)) slug.push_back(static_cast<char>(std::tolower(c)));
                else if (c == '-' || c == ' ' || c == '_') slug.push_back('-');
            }
            if (!slug.empty()) enrollDeviceName_ = slug;
        }
    }

    ~WireTireWinApp() {
        DiscardDeviceResources();
        if (fmtTitle_) fmtTitle_->Release();
        if (fmtSection_) fmtSection_->Release();
        if (fmtBody_) fmtBody_->Release();
        if (fmtBodyBold_) fmtBodyBold_->Release();
        if (fmtSmall_) fmtSmall_->Release();
        if (fmtMono_) fmtMono_->Release();
        if (dwrite_) dwrite_->Release();
        if (d2dFactory_) d2dFactory_->Release();
        if (hTrayIcon_) DestroyIcon(hTrayIcon_);
    }

    int Run() {
        INITCOMMONCONTROLSEX icc = {sizeof(icc), ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES};
        InitCommonControlsEx(&icc);

        if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &d2dFactory_))) return 1;
        if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                                       reinterpret_cast<IUnknown**>(&dwrite_)))) return 1;
        InitTextFormats();

        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(wc);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = StaticWndProc;
        wc.hInstance = hInst_;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(hInst_, MAKEINTRESOURCEW(1));
        wc.hIconSm = static_cast<HICON>(LoadImageW(hInst_, MAKEINTRESOURCEW(1), IMAGE_ICON,
                                                   GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0));
        wc.lpszClassName = L"WireTireNativeWindowClass";
        RegisterClassExW(&wc);

        UINT dpi = 96;
        if (HDC hdc = GetDC(nullptr)) {
            dpi = static_cast<UINT>(GetDeviceCaps(hdc, LOGPIXELSX));
            ReleaseDC(nullptr, hdc);
        }
        float scale = dpi / 96.0f;
        int winW = static_cast<int>(480 * scale);
        int winH = static_cast<int>(690 * scale);
        int posX = (GetSystemMetrics(SM_CXSCREEN) - winW) / 2;
        int posY = (GetSystemMetrics(SM_CYSCREEN) - winH) / 2;

        hwnd_ = CreateWindowExW(
            0, wc.lpszClassName, L"WireTire",
            WS_OVERLAPPEDWINDOW,
            std::max(0, posX), std::max(0, posY), winW, winH,
            nullptr, nullptr, hInst_, this
        );
        if (!hwnd_) return 1;

        ApplyWindows11DarkChrome(hwnd_);

        if (!noTray_) {
            InstallTrayIcon();
        }

        if (!initialOpen_.empty() || noTray_) {
            OpenMainWindow(initialOpen_);
        }

        StartPollingThread();
        SetTimer(hwnd_, 1, 1500, nullptr);

        MSG msg;
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        stopping_ = true;
        RemoveTrayIcon();
        return 0;
    }

private:
    HINSTANCE hInst_ = nullptr;
    HWND hwnd_ = nullptr;
    NamedPipeClient ipc_;
    std::string initialOpen_;
    bool noTray_ = false;
    bool stopping_ = false;

    // Direct2D / DirectWrite resources
    ID2D1Factory* d2dFactory_ = nullptr;
    ID2D1HwndRenderTarget* rt_ = nullptr;
    ID2D1SolidColorBrush* brush_ = nullptr;
    IDWriteFactory* dwrite_ = nullptr;
    IDWriteTextFormat* fmtTitle_ = nullptr;
    IDWriteTextFormat* fmtSection_ = nullptr;
    IDWriteTextFormat* fmtBody_ = nullptr;
    IDWriteTextFormat* fmtBodyBold_ = nullptr;
    IDWriteTextFormat* fmtSmall_ = nullptr;
    IDWriteTextFormat* fmtMono_ = nullptr;

    // Tray state
    NOTIFYICONDATAW nid_ = {};
    bool trayAdded_ = false;
    HICON hTrayIcon_ = nullptr;
    TrayVisualState lastTrayState_ = static_cast<TrayVisualState>(-1);
    bool lastLightTaskbar_ = false;

    // State & Navigation
    std::mutex stateMu_;
    bool hasState_ = false;
    JVal state_;
    std::wstring initError_;
    int connectAttempts_ = 0;
    ScreenKind screen_ = ScreenKind::Routes;
    std::string detailRouteId_;
    bool showTechDetails_ = false;
    JVal routeCheckReport_;
    bool checkingRoute_ = false;
    mutable std::mutex busyMu_;
    std::set<std::string> busyRoutes_;
    std::atomic<bool> pollInFlight_{false};
    std::map<std::string, std::string> prefModes_;

    // Editor draft
    EditorDraft draft_;

    // Enrollment state
    std::string inviteInput_;
    JVal invitePreview_;
    bool fpConfirmed_ = false;
    std::string enrollDeviceName_ = "windows-1";

    // Owner & self-device invite state
    std::string ownerInviteKind_ = "device";
    std::string ownerInviteUser_ = "owner";
    int ownerInviteTtl_ = 900;
    JVal createdInvite_;
    JVal selfDeviceInvite_;

    // Scroll & interaction
    float scrollY_ = 0.0f;
    float contentHeight_ = 0.0f;
    POINT mouseDip_ = {-1, -1};
    std::vector<HitZone> hits_;

    std::wstring bannerMsg_;
    bool bannerIsErr_ = false;
    ULONGLONG bannerUntilTick_ = 0;

    static void ApplyWindows11DarkChrome(HWND hwnd) {
        BOOL dark = TRUE;
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
        DWORD roundPref = 2; // DWMWCP_ROUND
        DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &roundPref, sizeof(roundPref));
        COLORREF capCol = RGB(0x0D, 0x13, 0x1C);
        DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, &capCol, sizeof(capCol));
    }

    void InitTextFormats() {
        auto makeFmt = [&](const wchar_t* family, float size, DWRITE_FONT_WEIGHT w, IDWriteTextFormat** out) {
            if (FAILED(dwrite_->CreateTextFormat(family, nullptr, w, DWRITE_FONT_STYLE_NORMAL,
                                                 DWRITE_FONT_STRETCH_NORMAL, size, L"ru-RU", out))) {
                dwrite_->CreateTextFormat(L"Segoe UI", nullptr, w, DWRITE_FONT_STYLE_NORMAL,
                                          DWRITE_FONT_STRETCH_NORMAL, size, L"en-US", out);
            }
            if (*out) {
                (*out)->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
            }
        };
        makeFmt(L"Segoe UI Variable Display", 23.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, &fmtTitle_);
        makeFmt(L"Segoe UI", 12.5f, DWRITE_FONT_WEIGHT_MEDIUM, &fmtSection_);
        makeFmt(L"Segoe UI", 14.5f, DWRITE_FONT_WEIGHT_NORMAL, &fmtBody_);
        makeFmt(L"Segoe UI", 14.8f, DWRITE_FONT_WEIGHT_SEMI_BOLD, &fmtBodyBold_);
        makeFmt(L"Segoe UI", 12.2f, DWRITE_FONT_WEIGHT_NORMAL, &fmtSmall_);
        makeFmt(L"Consolas", 12.2f, DWRITE_FONT_WEIGHT_NORMAL, &fmtMono_);
        if (fmtSmall_) fmtSmall_->SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
        if (fmtMono_) fmtMono_->SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
    }

    void EnsureDeviceResources() {
        if (rt_) return;
        RECT rc = {};
        GetClientRect(hwnd_, &rc);
        D2D1_SIZE_U sz = D2D1::SizeU(std::max<LONG>(1, rc.right - rc.left), std::max<LONG>(1, rc.bottom - rc.top));
        if (SUCCEEDED(d2dFactory_->CreateHwndRenderTarget(
                D2D1::RenderTargetProperties(),
                D2D1::HwndRenderTargetProperties(hwnd_, sz),
                &rt_))) {
            UINT dpi = GetDpiForWindow(hwnd_);
            if (dpi == 0) dpi = 96;
            rt_->SetDpi(static_cast<FLOAT>(dpi), static_cast<FLOAT>(dpi));
            rt_->CreateSolidColorBrush(HexColor(0xF3F6FA), &brush_);
        }
    }

    void DiscardDeviceResources() {
        if (brush_) { brush_->Release(); brush_ = nullptr; }
        if (rt_) { rt_->Release(); rt_ = nullptr; }
    }

    float WindowDpiScale() const {
        UINT dpi = hwnd_ ? GetDpiForWindow(hwnd_) : 96;
        return (dpi > 0 ? static_cast<float>(dpi) : 96.0f) / 96.0f;
    }

    bool IsRouteBusy(const std::string& key) const {
        std::lock_guard<std::mutex> lk(busyMu_);
        return busyRoutes_.count(key) > 0;
    }

    void SetRouteBusy(const std::string& key, bool busy) {
        std::lock_guard<std::mutex> lk(busyMu_);
        if (busy) busyRoutes_.insert(key);
        else busyRoutes_.erase(key);
    }

    // --- State & Tray Logic ---

    void StartPollingThread() {
        bool expected = false;
        if (!pollInFlight_.compare_exchange_strong(expected, true)) return;
        AsyncIpc([this]() {
            struct Guard { std::atomic<bool>& f; ~Guard() { f.store(false); } } g{pollInFlight_};
            ipc_.EnsurePersistentServiceOnce();
            return ipc_.Request("GET", "/v1/desktop/state");
        }, true);
    }

    void AsyncIpc(std::function<IpcResult()> work, bool isStateFetch = false) {
        HWND targetHwnd = hwnd_;
        std::thread([this, targetHwnd, work = std::move(work), isStateFetch]() {
            IpcResult res = work();
            if (stopping_) return;
            if (isStateFetch) {
                if (res.ok) {
                    {
                        std::lock_guard<std::mutex> lk(stateMu_);
                        state_ = std::move(res.json);
                        hasState_ = true;
                        initError_.clear();
                    }
                    PostMessageW(targetHwnd, WM_WT_STATE_SYNC, 0, 0);
                } else {
                    {
                        std::lock_guard<std::mutex> lk(stateMu_);
                        initError_ = res.errorMsg;
                        ++connectAttempts_;
                    }
                    PostMessageW(targetHwnd, WM_WT_STATE_SYNC, 0, 0);
                }
            } else {
                if (!res.ok && !res.errorMsg.empty()) {
                    ShowBannerAsync(res.errorMsg, true);
                }
                IpcResult st = ipc_.Request("GET", "/v1/desktop/state");
                if (st.ok) {
                    {
                        std::lock_guard<std::mutex> lk(stateMu_);
                        state_ = std::move(st.json);
                        hasState_ = true;
                    }
                    PostMessageW(targetHwnd, WM_WT_STATE_SYNC, 0, 0);
                }
            }
        }).detach();
    }

    void ShowBanner(const std::wstring& msg, bool isErr = false) {
        bannerMsg_ = msg;
        bannerIsErr_ = isErr;
        bannerUntilTick_ = GetTickCount64() + 4500;
        InvalidateRect(hwnd_, nullptr, FALSE);
    }

    void ShowBannerAsync(const std::wstring& msg, bool isErr) {
        auto* heapStr = new std::wstring(msg);
        PostMessageW(hwnd_, WM_WT_BANNER, isErr ? 1 : 0, reinterpret_cast<LPARAM>(heapStr));
    }

    JVal SnapshotState() {
        std::lock_guard<std::mutex> lk(stateMu_);
        return state_;
    }

    TrayVisualState ComputeTrayState(const JVal& st) const {
        for (const auto& r : st.list("routes")) {
            if (r.str("mode") == "system") {
                std::string vs = r.str("vpn_state", "off");
                if (vs == "connected") return TrayVisualState::SystemVpnActive;
                if (vs != "off") return TrayVisualState::SystemVpnTransition;
            }
        }
        return TrayVisualState::Standard;
    }

    void InstallTrayIcon() {
        lastLightTaskbar_ = IsWindowsTaskbarLightTheme();
        hTrayIcon_ = CreateTrayStateIcon(TrayVisualState::Standard);
        lastTrayState_ = TrayVisualState::Standard;
        nid_.cbSize = sizeof(nid_);
        nid_.hWnd = hwnd_;
        nid_.uID = 1;
        nid_.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid_.uCallbackMessage = WM_WT_TRAY;
        nid_.hIcon = hTrayIcon_;
        wcsncpy_s(nid_.szTip, L"WireTire", _TRUNCATE);
        trayAdded_ = Shell_NotifyIconW(NIM_ADD, &nid_) != FALSE;
    }

    void UpdateTrayIcon(const JVal& st) {
        if (!trayAdded_) return;
        TrayVisualState desired = ComputeTrayState(st);
        bool lightNow = IsWindowsTaskbarLightTheme();
        if (desired == lastTrayState_ && lightNow == lastLightTaskbar_) return;
        HICON nextIcon = CreateTrayStateIcon(desired);
        if (!nextIcon) return;
        HICON old = hTrayIcon_;
        hTrayIcon_ = nextIcon;
        lastTrayState_ = desired;
        lastLightTaskbar_ = lightNow;
        nid_.hIcon = hTrayIcon_;
        nid_.uFlags = NIF_ICON | NIF_TIP;
        Shell_NotifyIconW(NIM_MODIFY, &nid_);
        if (old) DestroyIcon(old);
    }

    void RemoveTrayIcon() {
        if (trayAdded_) {
            Shell_NotifyIconW(NIM_DELETE, &nid_);
            trayAdded_ = false;
        }
    }

    std::string NodeLabel(const JVal& st, const std::string& nodeId) const {
        if (nodeId.empty()) return "—";
        for (const auto& n : st.list("nodes")) {
            if (n.str("node_id") == nodeId) {
                std::string lbl = n.str("label");
                return lbl.empty() ? nodeId : lbl;
            }
        }
        return nodeId;
    }

    bool IsNodeEntryUnreachable(const JVal& st, const std::string& nodeId) const {
        if (nodeId.empty()) return false;
        for (const auto& n : st.list("nodes")) {
            if (n.str("node_id") == nodeId) {
                return n.boolean("entry_unreachable");
            }
        }
        return false;
    }

    std::string RouteEntryNodeId(const JVal& r) const {
        const auto& rels = r.list("relays");
        if (!rels.empty() && !rels[0].s.empty()) return rels[0].s;
        return r.str("exit_id");
    }

    int EffectiveSocksPort(const JVal& st, const JVal& route) const {
        int p = static_cast<int>(route.i64("socks_port", 0));
        if (p > 0) return p;
        std::string myId = route.str("route_id");
        std::set<int> used;
        for (const auto& r : st.list("routes")) {
            int sp = static_cast<int>(r.i64("socks_port", 0));
            if (sp > 0 && r.str("route_id") != myId) used.insert(sp);
        }
        int cand = 23480;
        while (used.count(cand)) ++cand;
        return cand;
    }

    const JVal* FindPrimaryRoute(const JVal& st) const {
        const auto& routes = st.list("routes");
        std::string pid = st.str("primary_system_route_id");
        if (!pid.empty()) {
            for (const auto& r : routes) {
                if (r.str("route_id") == pid) return &r;
            }
        }
        for (const auto& r : routes) {
            if (r.boolean("is_primary_system")) return &r;
        }
        std::string activeSys = st.str("system_vpn_route_id");
        if (!activeSys.empty()) {
            for (const auto& r : routes) {
                if (r.str("route_id") == activeSys) return &r;
            }
        }
        return nullptr;
    }

    void SetPrimaryRoute(const std::string& routeId) {
        std::string key = routeId.empty() ? "_primary" : routeId;
        SetRouteBusy(key, true);
        InvalidateRect(hwnd_, nullptr, FALSE);
        std::string body = "{\"route_id\":\"" + JsonEscape(routeId) + "\"}";
        AsyncIpc([this, key, body]() {
            auto r = ipc_.Request("POST", "/v1/desktop/route/primary", body);
            SetRouteBusy(key, false);
            return r;
        });
    }

    std::string PreferredMode(const JVal& st, const JVal& route) const {
        bool canSys = st.boolean("can_system_vpn");
        std::string rid = route.str("route_id");
        auto it = prefModes_.find(rid);
        if (it != prefModes_.end()) {
            if (it->second == "system" && canSys) return "system";
            if (it->second == "socks5") return "socks5";
        }
        std::string am = route.str("autostart_mode");
        if (am == "socks5") return "socks5";
        if (am == "system" && canSys) return "system";
        // Default route toggle on desktop switches/starts System VPN when available (matching Android/macOS
        // route switch expectation), unless the route was explicitly configured for SOCKS5.
        if (canSys && route.i64("socks_port", 0) == 0) {
            return "system";
        }
        if (canSys && st.str("system_vpn_route_id").empty()) {
            return "system";
        }
        return "socks5";
    }

    // --- Route Editor Auto-Naming (1:1 Android & macOS: NL → SG) ---

    std::string AutoTitleForDraft(const JVal& st) const {
        std::vector<std::string> path;
        if (!draft_.entryId.empty()) path.push_back(draft_.entryId);
        for (const auto& r : draft_.relays) if (!r.empty()) path.push_back(r);
        if (!draft_.exitId.empty()) path.push_back(draft_.exitId);
        if (path.empty()) return "";
        std::string out;
        for (size_t i = 0; i < path.size(); ++i) {
            if (i > 0) out += " \xE2\x86\x92 "; // " → "
            out += NodeLabel(st, path[i]);
        }
        if (out.size() > 80) out.resize(80);
        return out;
    }

    void SyncDraftAutoTitle(const JVal& st) {
        if (!draft_.titleAuto && !draft_.name.empty()) return;
        draft_.name = AutoTitleForDraft(st);
        draft_.titleAuto = true;
    }

    void InitBlankDraft(const JVal& st) {
        std::vector<std::string> relays, exits;
        for (const auto& n : st.list("nodes")) {
            if (!n.boolean("enabled")) continue;
            if (n.boolean("can_relay")) relays.push_back(n.str("node_id"));
            if (n.boolean("can_exit")) exits.push_back(n.str("node_id"));
        }
        std::string entry = relays.empty() ? "" : relays.front();
        std::string exitId;
        for (const auto& ex : exits) {
            if (ex != entry) { exitId = ex; break; }
        }
        if (exitId.empty() && !exits.empty()) {
            exitId = exits.front();
            if (entry == exitId) entry.clear();
        }
        draft_ = EditorDraft{"", "", true, entry, {}, exitId, false, true};
        draft_.name = AutoTitleForDraft(st);
    }

    void LoadRouteIntoEditor(const JVal& st, const JVal& r) {
        std::vector<std::string> rels;
        for (const auto& x : r.list("relays")) if (!x.s.empty()) rels.push_back(x.s);
        draft_.routeId = r.str("route_id");
        draft_.name = r.str("name");
        draft_.entryId = rels.empty() ? "" : rels.front();
        draft_.relays.clear();
        for (size_t i = 1; i < rels.size(); ++i) draft_.relays.push_back(rels[i]);
        draft_.exitId = r.str("exit_id");
        draft_.dirty = false;
        draft_.initialized = true;
        std::string autoName = AutoTitleForDraft(st);
        draft_.titleAuto = draft_.name.empty() || draft_.name == autoName;
        if (draft_.name.empty()) draft_.name = autoName;
        SetScreen(ScreenKind::Editor);
    }

    void SetScreen(ScreenKind s) {
        screen_ = s;
        scrollY_ = 0.0f;
        InvalidateRect(hwnd_, nullptr, FALSE);
    }

    void OpenMainWindow(const std::string& target) {
        JVal st = SnapshotState();
        bool isOwner = st.boolean("is_owner") && st.str("control_state") != "revoked";
        bool canEdit = (st.boolean("can_edit_routes") || isOwner) && st.str("control_state") != "revoked";
        if (target == "settings" || target == "device") SetScreen(ScreenKind::DeviceSettings);
        else if (target == "network" && isOwner) SetScreen(ScreenKind::OwnerHome);
        else if (target == "editor" && canEdit) SetScreen(ScreenKind::Editor);
        else if (target == "routes") SetScreen(ScreenKind::Routes);

        ShowWindow(hwnd_, SW_SHOWNORMAL);
        SetForegroundWindow(hwnd_);
    }

    // --- Actions ---

    void ConnectRouteSystem(const JVal& st, const std::string& routeId) {
        if (!st.boolean("can_system_vpn")) {
            ShowBanner(L"Для основного VPN Windows требуется системная служба", true);
            return;
        }
        prefModes_[routeId] = "system";
        std::string curSys = st.str("system_vpn_route_id");
        bool rep = !curSys.empty() && curSys != routeId;
        SetRouteBusy(routeId, true);
        InvalidateRect(hwnd_, nullptr, FALSE);
        // Use a short 450ms initial wait_timeout so UI switches stay responsive and cancellable at any moment.
        std::string body = "{\"route_ref\":\"" + JsonEscape(routeId) + "\",\"mode\":\"system\",\"replace\":" + (rep ? "true" : "false") + ",\"wait_timeout\":450000000}";
        AsyncIpc([this, routeId, body]() {
            auto r = ipc_.Request("POST", "/v1/connect", body);
            SetRouteBusy(routeId, false);
            return r;
        });
    }

    void ConnectRouteSocks(const std::string& routeId, int port) {
        prefModes_[routeId] = "socks5";
        SetRouteBusy(routeId, true);
        InvalidateRect(hwnd_, nullptr, FALSE);
        std::string body = "{\"route_ref\":\"" + JsonEscape(routeId) + "\",\"mode\":\"socks5\",\"socks_port\":" + std::to_string(port) + ",\"wait_timeout\":450000000}";
        AsyncIpc([this, routeId, body]() {
            auto r = ipc_.Request("POST", "/v1/connect", body);
            SetRouteBusy(routeId, false);
            return r;
        });
    }

    void DisconnectRoute(const std::string& routeId) {
        SetRouteBusy(routeId, true);
        InvalidateRect(hwnd_, nullptr, FALSE);
        std::string body = "{\"route_ref\":\"" + JsonEscape(routeId) + "\"}";
        AsyncIpc([this, routeId, body]() {
            auto r = ipc_.Request("POST", "/v1/disconnect", body);
            SetRouteBusy(routeId, false);
            return r;
        });
    }

    void ToggleRoutePrimary(const JVal& st, const JVal& r) {
        std::string rid = r.str("route_id");
        if (IsRouteBusy(rid)) return;
        bool active = r.str("mode", "off") != "off" && r.str("vpn_state", "off") != "off";
        if (active) {
            DisconnectRoute(rid);
        } else {
            // Connecting from the main route switch when user wants VPN: if no SOCKS5 session is requested,
            // switch/start System VPN cleanly (with replace=true if another System VPN was active).
            if (PreferredMode(st, r) == "system" && st.boolean("can_system_vpn")) {
                ConnectRouteSystem(st, rid);
            } else {
                ConnectRouteSocks(rid, EffectiveSocksPort(st, r));
            }
        }
    }

    void ConfirmAndDeleteRoute(const std::string& routeId, const std::string& routeTitle) {
        std::wstring q = L"Удалить маршрут «" + Utf8ToWide(routeTitle.empty() ? routeId : routeTitle) + L"»?";
        if (MessageBoxW(hwnd_, q.c_str(), L"Удаление маршрута", MB_ICONWARNING | MB_YESNO) != IDYES) return;
        std::string body = "{\"route_id\":\"" + JsonEscape(routeId) + "\"}";
        if (draft_.routeId == routeId) draft_.initialized = false;
        if (screen_ == ScreenKind::RouteDetail && detailRouteId_ == routeId) {
            SetScreen(ScreenKind::Routes);
        }
        AsyncIpc([this, body]() {
            auto res = ipc_.Request("POST", "/v1/desktop/route/delete", body);
            if (res.ok) ShowBannerAsync(L"Маршрут удалён", false);
            return res;
        });
    }

    // --- Concise Tray Menu (Matches macOS 1:1) ---

    void ShowTrayPopupMenu() {
        JVal st = SnapshotState();
        HMENU hMenu = CreatePopupMenu();
        if (!hMenu) return;

        bool enrolled = st.boolean("enrolled");
        const auto& routes = st.list("routes");
        if (!enrolled) {
            AppendMenuW(hMenu, MF_STRING | MF_GRAYED, 0, L"Устройство не подключено");
            AppendMenuW(hMenu, MF_SEPARATOR, 0, nullptr);
        } else if (routes.empty()) {
            AppendMenuW(hMenu, MF_STRING | MF_GRAYED, 0, L"Нет маршрутов");
            AppendMenuW(hMenu, MF_SEPARATOR, 0, nullptr);
        } else {
            if (const JVal* prim = FindPrimaryRoute(st)) {
                std::string pName = prim->str("name");
                if (pName.empty()) pName = prim->str("route_id");
                bool pSysOn = prim->str("mode") == "system" && prim->str("vpn_state", "off") != "off";
                bool pSysConn = prim->str("mode") == "system" && prim->str("vpn_state") == "connected";
                UINT pFlags = MF_STRING | ((!pSysOn && !st.boolean("can_system_vpn")) ? MF_GRAYED : 0) | (pSysConn ? MF_CHECKED : 0);
                std::wstring pLbl = (pSysOn ? L"Отключить " : L"Подключить ") + Utf8ToWide(pName);
                AppendMenuW(hMenu, pFlags, CMD_TRAY_TOGGLE_PRIMARY, pLbl.c_str());
                AppendMenuW(hMenu, MF_SEPARATOR, 0, nullptr);
            }

            for (size_t i = 0; i < routes.size() && i < 50; ++i) {
                const auto& r = routes[i];
                HMENU sub = CreatePopupMenu();
                int base = CMD_TRAY_ROUTE_BASE + static_cast<int>(i) * 10;
                int port = EffectiveSocksPort(st, r);
                bool isConn = r.str("vpn_state") == "connected";
                std::string mode = r.str("mode", "off");

                UINT sysFlags = MF_STRING | (st.boolean("can_system_vpn") ? 0 : MF_GRAYED) | ((isConn && mode == "system") ? MF_CHECKED : 0);
                AppendMenuW(sub, sysFlags, base + 1, L"Основной VPN");

                UINT socksFlags = MF_STRING | ((isConn && mode == "socks5") ? MF_CHECKED : 0);
                std::wstring socksLbl = L"SOCKS5 :" + std::to_wstring(port);
                AppendMenuW(sub, socksFlags, base + 2, socksLbl.c_str());

                if (mode != "off" && r.str("vpn_state", "off") != "off") {
                    AppendMenuW(sub, MF_SEPARATOR, 0, nullptr);
                    AppendMenuW(sub, MF_STRING, base + 3, L"Отключить");
                }

                std::string name = r.str("name");
                if (name.empty()) name = r.str("route_id");
                std::wstring rowLbl = Utf8ToWide(name);
                UINT rowFlags = MF_POPUP;
                if (isConn) {
                    rowFlags |= MF_CHECKED;
                    rowLbl += (mode == "system") ? L"  · VPN" : (L"  · :" + std::to_wstring(port));
                }
                AppendMenuW(hMenu, rowFlags, reinterpret_cast<UINT_PTR>(sub), rowLbl.c_str());
            }
            AppendMenuW(hMenu, MF_SEPARATOR, 0, nullptr);
        }

        const JVal& upd = st.at("update");
        if (upd.boolean("show_banner") && !upd.str("latest_version").empty()) {
            std::wstring updLbl = L"Доступно обновление v" + upd.wstr("latest_version") + L"…";
            AppendMenuW(hMenu, MF_STRING, CMD_TRAY_UPDATE_OPEN, updLbl.c_str());
            AppendMenuW(hMenu, MF_SEPARATOR, 0, nullptr);
        }

        AppendMenuW(hMenu, MF_STRING, CMD_TRAY_SETTINGS, L"Настройки…");
        AppendMenuW(hMenu, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(hMenu, MF_STRING, CMD_TRAY_QUIT, L"Выход");

        POINT pt = {};
        GetCursorPos(&pt);
        SetForegroundWindow(hwnd_);
        TrackPopupMenu(hMenu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd_, nullptr);
        DestroyMenu(hMenu);
    }

    void HandleTrayCommand(int cmd) {
        if (cmd == CMD_TRAY_SETTINGS || cmd == CMD_TRAY_UPDATE_OPEN) {
            OpenMainWindow("routes");
            return;
        }
        if (cmd == CMD_TRAY_QUIT) {
            DestroyWindow(hwnd_);
            return;
        }
        if (cmd == CMD_TRAY_TOGGLE_PRIMARY) {
            JVal st = SnapshotState();
            if (const JVal* prim = FindPrimaryRoute(st)) {
                std::string pid = prim->str("route_id");
                bool pSysOn = prim->str("mode") == "system" && prim->str("vpn_state", "off") != "off";
                if (pSysOn) DisconnectRoute(pid);
                else ConnectRouteSystem(st, pid);
            }
            return;
        }
        if (cmd >= CMD_TRAY_ROUTE_BASE) {
            JVal st = SnapshotState();
            const auto& routes = st.list("routes");
            size_t idx = static_cast<size_t>((cmd - CMD_TRAY_ROUTE_BASE) / 10);
            int act = (cmd - CMD_TRAY_ROUTE_BASE) % 10;
            if (idx >= routes.size()) return;
            const auto& r = routes[idx];
            std::string rid = r.str("route_id");
            if (act == 1) ConnectRouteSystem(st, rid);
            else if (act == 2) ConnectRouteSocks(rid, EffectiveSocksPort(st, r));
            else if (act == 3) DisconnectRoute(rid);
        }
    }

    // --- Direct2D Drawing Primitives ---

    void FillRound(D2D1_RECT_F rc, float rad, D2D1_COLOR_F col) {
        brush_->SetColor(col);
        rt_->FillRoundedRectangle(D2D1::RoundedRect(rc, rad, rad), brush_);
    }

    void StrokeRound(D2D1_RECT_F rc, float rad, D2D1_COLOR_F col, float width = 1.0f) {
        brush_->SetColor(col);
        rt_->DrawRoundedRectangle(D2D1::RoundedRect(rc, rad, rad), brush_, width);
    }

    void FillCircle(float cx, float cy, float r, D2D1_COLOR_F col) {
        brush_->SetColor(col);
        rt_->FillEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy), r, r), brush_);
    }

    void StrokeCircle(float cx, float cy, float r, D2D1_COLOR_F col, float width = 2.0f) {
        brush_->SetColor(col);
        rt_->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy), r, r), brush_, width);
    }

    void DrawLine(float x0, float y0, float x1, float y1, D2D1_COLOR_F col, float width = 1.0f) {
        brush_->SetColor(col);
        rt_->DrawLine(D2D1::Point2F(x0, y0), D2D1::Point2F(x1, y1), brush_, width);
    }

    float MeasureTxtHeight(const std::wstring& txt, IDWriteTextFormat* fmt, float maxW, float minH = 28.0f) {
        if (!dwrite_ || !fmt || txt.empty() || maxW <= 1.0f) return minH;
        IDWriteTextLayout* layout = nullptr;
        HRESULT hr = dwrite_->CreateTextLayout(txt.c_str(), static_cast<UINT32>(txt.size()), fmt, maxW, 2000.0f, &layout);
        if (FAILED(hr) || !layout) return minH;
        DWRITE_TEXT_METRICS tm = {};
        hr = layout->GetMetrics(&tm);
        layout->Release();
        if (FAILED(hr)) return minH;
        return std::max(minH, tm.height + 16.0f);
    }

    void DrawTxt(const std::wstring& txt, IDWriteTextFormat* fmt, D2D1_RECT_F rc, D2D1_COLOR_F col,
                 DWRITE_TEXT_ALIGNMENT hAlign = DWRITE_TEXT_ALIGNMENT_LEADING,
                 DWRITE_PARAGRAPH_ALIGNMENT vAlign = DWRITE_PARAGRAPH_ALIGNMENT_CENTER) {
        if (!fmt || txt.empty()) return;
        fmt->SetTextAlignment(hAlign);
        fmt->SetParagraphAlignment(vAlign);
        brush_->SetColor(col);
        rt_->DrawTextW(txt.c_str(), static_cast<UINT32>(txt.size()), fmt, rc, brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    }

    bool IsHovered(const D2D1_RECT_F& rc) const {
        return mouseDip_.x >= rc.left && mouseDip_.x <= rc.right &&
               mouseDip_.y >= rc.top && mouseDip_.y <= rc.bottom;
    }

    void AddHit(D2D1_RECT_F rc, std::function<void()> fn, std::function<void(POINT)> rfn = nullptr) {
        hits_.push_back(HitZone{rc, std::move(fn), std::move(rfn)});
    }

    void DrawSwitch(float rightX, float centerY, bool isOn, bool disabled, std::function<void()> onToggle, bool mint = false) {
        D2D1_RECT_F rc = D2D1::RectF(rightX - 48.0f, centerY - 13.0f, rightX, centerY + 13.0f);
        D2D1_COLOR_F activeCol = mint ? HexColor(0x60E1B8) : HexColor(0x69D4FF);
        if (isOn) {
            FillRound(rc, 13.0f, disabled ? HexColor(0x3A586B) : activeCol);
            FillCircle(rc.right - 13.0f, centerY, 9.5f, HexColor(0x071520));
        } else {
            FillRound(rc, 13.0f, HexColor(0x2F3B4A));
            StrokeRound(rc, 13.0f, HexColor(0x6E7D8F), 1.3f);
            FillCircle(rc.left + 13.0f, centerY, 8.0f, HexColor(0xA2AFC2));
        }
        if (!disabled && onToggle) {
            AddHit(rc, std::move(onToggle));
        }
    }

    float DrawPillButton(float x, float y, float w, float h, const std::wstring& label,
                         std::function<void()> onClick, uint32_t kind = 0 /*0=primary,1=tonal,2=danger,3=secondary*/, bool disabled = false) {
        D2D1_RECT_F rc = D2D1::RectF(x, y, x + w, y + h);
        bool hov = !disabled && IsHovered(rc);
        D2D1_COLOR_F bg, fg;
        if (kind == 0) {
            bg = disabled ? HexColor(0x2C4E61) : (hov ? HexColor(0x82DCFF) : HexColor(0x69D4FF));
            fg = disabled ? HexColor(0x7A93A3) : HexColor(0x071520);
        } else if (kind == 1) {
            bg = hov ? HexColor(0x1E455E) : HexColor(0x16364A);
            fg = HexColor(0x69D4FF);
        } else if (kind == 2) {
            bg = hov ? HexColor(0x4A262B) : HexColor(0x371D22);
            fg = HexColor(0xFFAAA4);
        } else {
            bg = hov ? HexColor(0x223040) : HexColor(0x19232F);
            fg = HexColor(0xF3F6FA);
        }
        FillRound(rc, h * 0.5f, bg);
        if (kind == 3) StrokeRound(rc, h * 0.5f, HexColor(0x2B3543), 1.0f);
        DrawTxt(label, fmtBodyBold_, rc, fg, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
        if (!disabled && onClick) AddHit(rc, std::move(onClick));
        return y + h;
    }

    void DrawBrandIcon(float cx, float cy, float sz) {
        float half = sz * 0.5f;
        D2D1_RECT_F tile = D2D1::RectF(cx - half, cy - half, cx + half, cy + half);
        FillRound(tile, sz * 0.225f, HexColor(0x0E1723));
        StrokeRound(tile, sz * 0.225f, HexColor(0x69D4FF, 0.22f), 1.2f);
        StrokeCircle(cx, cy, sz * 0.31f, HexColor(0x69D4FF, 0.22f), 1.5f);
        auto mapX = [&](float x) { return tile.left + ((x - 14.0f) / 80.0f) * sz; };
        auto mapY = [&](float y) { return tile.top + ((y - 14.0f) / 80.0f) * sz; };
        const float pts[5][2] = {{34, 42}, {43, 63}, {54, 46}, {65, 63}, {74, 42}};
        for (int i = 0; i < 4; ++i) {
            D2D1_COLOR_F segCol = (i < 2) ? HexColor(0x69D4FF) : HexColor(0x60E1B8);
            DrawLine(mapX(pts[i][0]), mapY(pts[i][1]), mapX(pts[i + 1][0]), mapY(pts[i + 1][1]), segCol, sz * 0.065f);
        }
        FillCircle(mapX(34), mapY(42), sz * 0.052f, HexColor(0x69D4FF));
        FillCircle(mapX(34), mapY(42), sz * 0.022f, HexColor(0x0E1723));
        FillCircle(mapX(54), mapY(46), sz * 0.044f, HexColor(0x64DCDC));
        FillCircle(mapX(54), mapY(46), sz * 0.018f, HexColor(0x0E1723));
        FillCircle(mapX(74), mapY(42), sz * 0.085f, HexColor(0x60E1B8, 0.24f));
        FillCircle(mapX(74), mapY(42), sz * 0.053f, HexColor(0x60E1B8));
    }

    // --- Main Render Frame ---

    void Render() {
        EnsureDeviceResources();
        if (!rt_) return;

        hits_.clear();
        rt_->BeginDraw();
        rt_->Clear(HexColor(0x0D131C));

        D2D1_SIZE_F sz = rt_->GetSize();
        float pad = 18.0f;
        float w = sz.width - pad * 2.0f;
        float y = 16.0f - scrollY_;

        JVal st = SnapshotState();
        if (!hasState_) {
            std::wstring diagErr;
            int attempts = 0;
            {
                std::lock_guard<std::mutex> lk(stateMu_);
                diagErr = initError_;
                attempts = connectAttempts_;
            }
            float baseY = sz.height * 0.38f;
            DrawBrandIcon(sz.width * 0.5f, baseY, 58.0f);
            DrawTxt(L"Подключение к службе WireTire…", fmtBody_,
                    D2D1::RectF(pad, baseY + 42.0f, sz.width - pad, baseY + 70.0f),
                    HexColor(0xA2AFC2), DWRITE_TEXT_ALIGNMENT_CENTER);
            if (attempts >= 2) {
                if (!diagErr.empty()) {
                    DrawTxt(diagErr, fmtSmall_,
                            D2D1::RectF(pad + 16.0f, baseY + 74.0f, sz.width - pad - 16.0f, baseY + 118.0f),
                            HexColor(0x6E7C90), DWRITE_TEXT_ALIGNMENT_CENTER);
                }
                float btnW = std::min(220.0f, w);
                DrawPillButton((sz.width - btnW) * 0.5f, baseY + 126.0f, btnW, 38.0f, L"Запустить службу", [this]() {
                    AsyncIpc([this]() {
                        ipc_.ForceStartLocalService();
                        return ipc_.Request("GET", "/v1/desktop/state");
                    }, true);
                }, 1, false);
            }
            contentHeight_ = sz.height;
        } else if (!st.boolean("enrolled")) {
            y = RenderEnrollment(st, pad, y, w);
            float extraBottom = st.at("update").boolean("show_banner") ? 88.0f : 0.0f;
            contentHeight_ = (y + scrollY_) + 28.0f + extraBottom;
            RenderUpdateBottomOverlay(st, sz);
        } else {
            bool isOwner = st.boolean("is_owner") && st.str("control_state") != "revoked";
            bool canEdit = (st.boolean("can_edit_routes") || isOwner) && st.str("control_state") != "revoked";
            if (!isOwner && screen_ >= ScreenKind::OwnerHome) screen_ = ScreenKind::Routes;
            if (!canEdit && screen_ == ScreenKind::Editor) screen_ = ScreenKind::Routes;
            if (canEdit && !draft_.initialized) InitBlankDraft(st);

            y = RenderTopBarAndBanners(st, pad, y, w, isOwner, canEdit);

            switch (screen_) {
                case ScreenKind::Routes:         y = RenderRoutesScreen(st, pad, y, w, canEdit); break;
                case ScreenKind::Editor:         y = RenderEditorScreen(st, pad, y, w); break;
                case ScreenKind::MyDevices:      y = RenderMyDevicesScreen(st, pad, y, w, isOwner); break;
                case ScreenKind::RouteDetail:    y = RenderRouteDetailScreen(st, pad, y, w, canEdit); break;
                case ScreenKind::DeviceSettings: y = RenderDeviceScreen(st, pad, y, w, isOwner); break;
                case ScreenKind::OwnerHome:      y = RenderOwnerHome(st, pad, y, w); break;
                case ScreenKind::OwnerNodes:     y = RenderOwnerNodes(st, pad, y, w); break;
                case ScreenKind::OwnerCluster:   y = RenderOwnerCluster(st, pad, y, w); break;
                case ScreenKind::OwnerDevices:   y = RenderOwnerDevices(st, pad, y, w); break;
                case ScreenKind::OwnerUsers:     y = RenderOwnerUsers(st, pad, y, w); break;
                case ScreenKind::OwnerInvites:   y = RenderOwnerInvites(st, pad, y, w); break;
                case ScreenKind::OwnerGrants:    y = RenderOwnerGrants(st, pad, y, w); break;
                case ScreenKind::OwnerDiagnostics: y = RenderOwnerDiag(st, pad, y, w); break;
            }
            float extraBottom = st.at("update").boolean("show_banner") ? 88.0f : 0.0f;
            contentHeight_ = (y + scrollY_) + 32.0f + extraBottom;
            RenderUpdateBottomOverlay(st, sz);
        }

        if (rt_->EndDraw() == static_cast<HRESULT>(D2DERR_RECREATE_TARGET)) {
            DiscardDeviceResources();
        }
    }

    float RenderTopBarAndBanners(const JVal& st, float x, float y, float w, bool isOwner, bool canEdit) {
        bool isMain = (screen_ == ScreenKind::Routes || screen_ == ScreenKind::Editor || screen_ == ScreenKind::MyDevices);
        if (isMain) {
            std::wstring title = (screen_ == ScreenKind::Editor) ? L"Редактор"
                               : ((screen_ == ScreenKind::MyDevices) ? L"Устройства" : L"Маршруты");
            DrawTxt(title, fmtTitle_, D2D1::RectF(x, y, x + 150.0f, y + 36.0f), HexColor(0xF3F6FA));

            // Segmented switcher: Маршруты | [Редактор |] Устройства (visible to both regular user and owner!)
            struct SegItem { std::wstring label; ScreenKind kind; };
            std::vector<SegItem> tabs;
            tabs.push_back({L"Маршруты", ScreenKind::Routes});
            if (canEdit) tabs.push_back({L"Редактор", ScreenKind::Editor});
            tabs.push_back({L"Устройства", ScreenKind::MyDevices});

            float segW = canEdit ? 258.0f : 184.0f;
            D2D1_RECT_F seg = D2D1::RectF(x + w - 42.0f - segW, y + 3.0f, x + w - 42.0f, y + 33.0f);
            FillRound(seg, 15.0f, HexColor(0x19232F));
            float cellW = (seg.right - seg.left - 4.0f) / static_cast<float>(tabs.size());
            for (size_t i = 0; i < tabs.size(); ++i) {
                D2D1_RECT_F cell = D2D1::RectF(seg.left + 2.0f + i * cellW, seg.top + 2.0f,
                                               seg.left + 2.0f + (i + 1) * cellW, seg.bottom - 2.0f);
                bool active = (screen_ == tabs[i].kind);
                if (active) FillRound(cell, 13.0f, HexColor(0x16364A));
                DrawTxt(tabs[i].label, fmtSection_, cell, active ? HexColor(0x69D4FF) : HexColor(0xA2AFC2), DWRITE_TEXT_ALIGNMENT_CENTER);
                ScreenKind targetKind = tabs[i].kind;
                AddHit(cell, [this, targetKind]() { SetScreen(targetKind); });
            }

            // Overflow ⋮ button
            D2D1_RECT_F moreBtn = D2D1::RectF(x + w - 36.0f, y + 1.0f, x + w, y + 35.0f);
            if (IsHovered(moreBtn)) FillRound(moreBtn, 17.0f, HexColor(0x1F2B3A));
            DrawTxt(L"⋮", fmtTitle_, moreBtn, HexColor(0xF3F6FA), DWRITE_TEXT_ALIGNMENT_CENTER);
            AddHit(moreBtn, [this, isOwner, canEdit]() { ShowHeaderOverflowMenu(isOwner, canEdit); });
        } else {
            // Sub-screen with ← Back button
            D2D1_RECT_F backBtn = D2D1::RectF(x, y, x + 36.0f, y + 34.0f);
            if (IsHovered(backBtn)) FillRound(backBtn, 17.0f, HexColor(0x1F2B3A));
            DrawTxt(L"←", fmtTitle_, backBtn, HexColor(0xF3F6FA), DWRITE_TEXT_ALIGNMENT_CENTER);
            AddHit(backBtn, [this]() {
                if (screen_ > ScreenKind::OwnerHome) SetScreen(ScreenKind::OwnerHome);
                else SetScreen(ScreenKind::Routes);
            });

            std::wstring subTitle = L"Настройки";
            switch (screen_) {
                case ScreenKind::RouteDetail: subTitle = L"Сведения о маршруте"; break;
                case ScreenKind::DeviceSettings: subTitle = L"Устройство"; break;
                case ScreenKind::OwnerHome: subTitle = L"Управление сетью"; break;
                case ScreenKind::OwnerNodes: subTitle = L"Ноды"; break;
                case ScreenKind::OwnerCluster: subTitle = L"Состояние сети"; break;
                case ScreenKind::OwnerDevices: subTitle = L"Устройства"; break;
                case ScreenKind::OwnerUsers: subTitle = L"Пользователи и устройства"; break;
                case ScreenKind::OwnerInvites: subTitle = L"Приглашения и заявки"; break;
                case ScreenKind::OwnerGrants: subTitle = L"Права доступа"; break;
                case ScreenKind::OwnerDiagnostics: subTitle = L"Диагностика"; break;
                default: break;
            }
            DrawTxt(subTitle, fmtTitle_, D2D1::RectF(x + 42.0f, y, x + w, y + 36.0f), HexColor(0xF3F6FA));
        }
        y += 48.0f;

        // Status banners
        std::string ctrl = st.str("control_state");
        if (ctrl == "revoked") {
            D2D1_RECT_F b = D2D1::RectF(x, y, x + w, y + 96.0f);
            FillRound(b, 14.0f, HexColor(0xFFAAA4, 0.14f));
            DrawTxt(L"Сертификат устройства недействителен или доступ отозван (сеть пересоздана).", fmtSmall_,
                    D2D1::RectF(x + 14, y + 8, x + w - 14, y + 46), HexColor(0xFFAAA4));
            DrawPillButton(x + 14, y + 50, w - 28, 36.0f, L"Ввести новое приглашение", [this]() {
                PromptAndResetProfile();
            }, 2);
            y += 106.0f;
        } else if (ctrl == "unreachable" || ctrl == "degraded") {
            bool anyLive = false;
            for (const auto& r : st.list("routes")) if (r.str("vpn_state") == "connected") anyLive = true;
            D2D1_RECT_F b = D2D1::RectF(x, y, x + w, y + 42.0f);
            FillRound(b, 12.0f, HexColor(0xFFCF84, 0.14f));
            DrawTxt(anyLive ? L"Управление недоступно. Активные туннели работают." : L"Управление временно недоступно.",
                    fmtSmall_, D2D1::RectF(x + 12, y + 4, x + w - 12, y + 38), HexColor(0xFFCF84));
            y += 50.0f;
        }

        if (!bannerMsg_.empty() && GetTickCount64() < bannerUntilTick_) {
            D2D1_RECT_F b = D2D1::RectF(x, y, x + w, y + 38.0f);
            FillRound(b, 11.0f, bannerIsErr_ ? HexColor(0xFFAAA4, 0.15f) : HexColor(0x60E1B8, 0.15f));
            DrawTxt(bannerMsg_, fmtSmall_, D2D1::RectF(x + 12, y + 2, x + w - 12, y + 36),
                    bannerIsErr_ ? HexColor(0xFFAAA4) : HexColor(0x60E1B8));
            y += 46.0f;
        }
        return y;
    }

    void ShowHeaderOverflowMenu(bool isOwner, bool canEdit) {
        HMENU m = CreatePopupMenu();
        JVal snapForMenu = SnapshotState();
        if (screen_ == ScreenKind::Editor && canEdit) {
            AppendMenuW(m, MF_STRING, 10, L"Новый маршрут");
            const auto& routes = snapForMenu.list("routes");
            if (!routes.empty()) {
                HMENU openSub = CreatePopupMenu();
                for (size_t i = 0; i < routes.size() && i < 40; ++i) {
                    std::string nm = routes[i].str("name");
                    if (nm.empty()) nm = routes[i].str("route_id");
                    AppendMenuW(openSub, MF_STRING, 100 + static_cast<UINT_PTR>(i), Utf8ToWide(nm).c_str());
                }
                AppendMenuW(m, MF_POPUP, reinterpret_cast<UINT_PTR>(openSub), L"Открыть маршрут");
            }
            AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
        }
        if (isOwner) {
            AppendMenuW(m, MF_STRING, 1, L"Управление сетью…");
        }
        AppendMenuW(m, MF_STRING, 2, L"Устройство…");
        AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(m, MF_STRING, 3, L"Обновить");

        POINT pt = {};
        GetCursorPos(&pt);
        int cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd_, nullptr);
        DestroyMenu(m);

        JVal st = SnapshotState();
        if (cmd == 1 && isOwner) SetScreen(ScreenKind::OwnerHome);
        else if (cmd == 2) SetScreen(ScreenKind::DeviceSettings);
        else if (cmd == 3) AsyncIpc([this]() { return ipc_.Request("GET", "/v1/desktop/state?refresh=1"); }, true);
        else if (cmd == 10) { InitBlankDraft(st); InvalidateRect(hwnd_, nullptr, FALSE); }
        else if (cmd >= 100) {
            size_t idx = static_cast<size_t>(cmd - 100);
            const auto& routes = st.list("routes");
            if (idx < routes.size()) LoadRouteIntoEditor(st, routes[idx]);
        }
    }

    // 1. Routes Screen (1:1 Android & macOS calm list)
    float RenderRoutesScreen(const JVal& st, float x, float y, float w, bool canEdit) {
        const auto& routes = st.list("routes");
        if (routes.empty()) {
            D2D1_RECT_F card = D2D1::RectF(x, y, x + w, y + (canEdit ? 122.0f : 78.0f));
            FillRound(card, 18.0f, HexColor(0x19232F));
            DrawTxt(canEdit ? L"Маршруты ещё не созданы" : L"Вам пока не назначены маршруты",
                    fmtBody_, D2D1::RectF(x + 16, y + 16, x + w - 16, y + 48),
                    HexColor(0xA2AFC2), DWRITE_TEXT_ALIGNMENT_CENTER);
            if (canEdit) {
                DrawPillButton(x + w * 0.5f - 88.0f, y + 60.0f, 176.0f, 40.0f, L"Создать маршрут",
                               [this]() { SetScreen(ScreenKind::Editor); });
            }
            return card.bottom + 12.0f;
        }

        const float rowH = 60.0f;
        const JVal* prim = FindPrimaryRoute(st);
        std::string primId = prim ? prim->str("route_id") : "";

        if (prim) {
            DrawTxt(L"Основной VPN", fmtSection_, D2D1::RectF(x + 4, y, x + w, y + 20), HexColor(0xA2AFC2));
            y += 24.0f;

            std::string pName = prim->str("name");
            if (pName.empty()) pName = primId;
            std::string pMode = prim->str("mode", "off");
            std::string pVs = prim->str("vpn_state", "off");
            bool pSysOn = (pMode == "system" && pVs != "off");
            bool pSysConn = (pMode == "system" && pVs == "connected");
            bool pBusy = IsRouteBusy(primId);

            std::wstring pSub = L"Весь трафик Windows · отключено";
            D2D1_COLOR_F pCol = HexColor(0xA2AFC2);
            const JVal& pPe = prim->at("problem_edge");
            if (pBusy && !pSysOn) {
                pSub = L"Подключение…";
                pCol = HexColor(0xFFCF84);
            } else if (pSysOn && pPe.isObj()) {
                pSub = L"Нет связи · " + Utf8ToWide(NodeLabel(st, pPe.str("source"))) + L" → " + Utf8ToWide(NodeLabel(st, pPe.str("destination")));
                pCol = HexColor(0xFFAAA4);
            } else if (pMode == "system" && (pVs == "error" || pVs == "blocked")) {
                pSub = Utf8ToWide(prim->str("last_error", "Ошибка подключения"));
                pCol = HexColor(0xFFAAA4);
            } else if (pMode == "system" && pVs == "retrying") {
                std::string lerr = prim->str("last_error");
                pSub = lerr.empty() ? L"Повтор подключения…" : (L"Повтор подключения · " + Utf8ToWide(lerr));
                pCol = HexColor(0xFFCF84);
            } else if (pMode == "system" && (pVs == "connecting" || pVs == "verifying")) {
                pSub = L"Подключение…";
                pCol = HexColor(0xFFCF84);
            } else if (pSysConn) {
                pSub = L"Весь трафик Windows защищён";
                pCol = HexColor(0x60E1B8);
            } else if (IsNodeEntryUnreachable(st, RouteEntryNodeId(*prim))) {
                pSub = L"Недоступна для входа · " + Utf8ToWide(NodeLabel(st, RouteEntryNodeId(*prim)));
                pCol = HexColor(0xFFAAA4);
            } else if (!st.boolean("can_system_vpn")) {
                pSub = L"Отключено · требуется системная служба";
            } else if (pMode == "socks5" && pVs == "connected") {
                pSub = L"Основной VPN отключён · активен SOCKS5 :" + std::to_wstring(EffectiveSocksPort(st, *prim));
                pCol = HexColor(0x69D4FF);
            }

            D2D1_RECT_F heroCard = D2D1::RectF(x, y, x + w, y + 68.0f);
            FillRound(heroCard, 18.0f, HexColor(0x19232F));
            StrokeRound(heroCard, 18.0f, pSysConn ? HexColor(0x60E1B8, 0.50f) : HexColor(0x69D4FF, 0.30f), 1.2f);

            D2D1_RECT_F heroMain = D2D1::RectF(x + 16.0f, y + 6.0f, x + w - 166.0f, y + 62.0f);
            DrawTxt(Utf8ToWide(pName), fmtBodyBold_, D2D1::RectF(heroMain.left, y + 11.0f, heroMain.right, y + 35.0f),
                    pSysConn ? HexColor(0x60E1B8) : HexColor(0xF3F6FA));
            DrawTxt(pSub, fmtSmall_, D2D1::RectF(heroMain.left, y + 35.0f, heroMain.right, y + 56.0f), pCol);

            auto openPrimDetail = [this, primId]() {
                detailRouteId_ = primId;
                showTechDetails_ = false;
                routeCheckReport_ = JVal{};
                SetScreen(ScreenKind::RouteDetail);
            };
            auto primRightMenu = [this, primId, openPrimDetail](POINT pt) {
                HMENU cm = CreatePopupMenu();
                AppendMenuW(cm, MF_STRING, 1, L"Сведения…");
                AppendMenuW(cm, MF_STRING, 2, L"Убрать из основного VPN");
                int c = TrackPopupMenu(cm, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd_, nullptr);
                DestroyMenu(cm);
                if (c == 1) openPrimDetail();
                else if (c == 2) SetPrimaryRoute("");
            };
            AddHit(heroMain, openPrimDetail, primRightMenu);

            D2D1_RECT_F pInfoRc = D2D1::RectF(x + w - 158.0f, y + 18.0f, x + w - 126.0f, y + 50.0f);
            if (IsHovered(pInfoRc)) FillRound(pInfoRc, 16.0f, HexColor(0x253344));
            StrokeCircle((pInfoRc.left + pInfoRc.right) * 0.5f, (pInfoRc.top + pInfoRc.bottom) * 0.5f, 8.5f, HexColor(0xA2AFC2), 1.5f);
            DrawTxt(L"i", fmtSection_, pInfoRc, HexColor(0xA2AFC2), DWRITE_TEXT_ALIGNMENT_CENTER);
            AddHit(pInfoRc, openPrimDetail, primRightMenu);

            bool revoked = st.str("control_state") == "revoked";
            DrawPillButton(x + w - 118.0f, y + 16.0f, 104.0f, 36.0f,
                           pSysOn ? L"Отключить" : L"Подключить",
                           [this, st, primId, pSysOn]() {
                               if (pSysOn) DisconnectRoute(primId);
                               else ConnectRouteSystem(st, primId);
                           },
                           pSysOn ? 2 : 0,
                           pBusy || (revoked && !pSysOn));

            y = heroCard.bottom + 14.0f;
        }

        std::vector<JVal> otherRoutes;
        for (const auto& r : routes) {
            if (r.str("route_id") != primId) otherRoutes.push_back(r);
        }
        if (otherRoutes.empty()) {
            return y;
        }
        if (prim) {
            DrawTxt(L"Маршруты", fmtSection_, D2D1::RectF(x + 4, y, x + w, y + 20), HexColor(0xA2AFC2));
            y += 24.0f;
        }

        float totalH = rowH * otherRoutes.size();
        D2D1_RECT_F panel = D2D1::RectF(x, y, x + w, y + totalH);
        FillRound(panel, 18.0f, HexColor(0x19232F));

        for (size_t i = 0; i < otherRoutes.size(); ++i) {
            const auto& r = otherRoutes[i];
            float ry = y + i * rowH;
            D2D1_RECT_F rowRc = D2D1::RectF(x + 4.0f, ry + 2.0f, x + w - 4.0f, ry + rowH - 2.0f);
            if (IsHovered(rowRc)) FillRound(rowRc, 12.0f, HexColor(0x1F2B3A));
            if (i > 0) DrawLine(x + 16.0f, ry, x + w - 16.0f, ry, HexColor(0x2B3543));

            std::string rid = r.str("route_id");
            std::string name = r.str("name");
            if (name.empty()) name = rid;
            std::string mode = r.str("mode", "off");
            std::string vs = r.str("vpn_state", "off");
            bool isActive = mode != "off" && vs != "off";
            bool isConn = isActive && vs == "connected";
            bool isBusy = IsRouteBusy(rid);

            std::wstring sub;
            D2D1_COLOR_F subCol = HexColor(0xA2AFC2);
            const JVal& pe = r.at("problem_edge");
            if (isBusy && !isActive) {
                sub = L"Подключение…";
                subCol = HexColor(0xFFCF84);
            } else if (isActive && pe.isObj()) {
                sub = L"Нет связи · " + Utf8ToWide(NodeLabel(st, pe.str("source"))) + L" → " + Utf8ToWide(NodeLabel(st, pe.str("destination")));
                subCol = HexColor(0xFFAAA4);
            } else if (vs == "error" || vs == "blocked") {
                sub = Utf8ToWide(r.str("last_error", "Ошибка подключения"));
                subCol = HexColor(0xFFAAA4);
            } else if (vs == "retrying") {
                std::string lerr = r.str("last_error");
                sub = lerr.empty() ? L"Повтор подключения…" : (L"Повтор подключения · " + Utf8ToWide(lerr));
                subCol = HexColor(0xFFCF84);
            } else if (vs == "connecting" || vs == "verifying") {
                sub = L"Подключение…";
                subCol = HexColor(0xFFCF84);
            } else if (isConn && mode == "system") {
                sub = L"Основной VPN";
                subCol = HexColor(0x60E1B8);
            } else if (isConn && mode == "socks5") {
                sub = L"SOCKS5 · 127.0.0.1:" + std::to_wstring(EffectiveSocksPort(st, r));
                subCol = HexColor(0x69D4FF);
            } else if (IsNodeEntryUnreachable(st, RouteEntryNodeId(r))) {
                sub = L"Недоступна для входа · " + Utf8ToWide(NodeLabel(st, RouteEntryNodeId(r)));
                subCol = HexColor(0xFFAAA4);
            } else if (r.boolean("autostart")) {
                sub = r.str("autostart_mode") == "system"
                    ? L"Автозапуск · Основной VPN"
                    : (L"Автозапуск · SOCKS5 :" + std::to_wstring(EffectiveSocksPort(st, r)));
            }

            D2D1_RECT_F mainClick = D2D1::RectF(x + 14.0f, ry + 4.0f, x + w - 104.0f, ry + rowH - 4.0f);
            if (sub.empty()) {
                DrawTxt(Utf8ToWide(name), fmtBodyBold_, mainClick, isConn ? HexColor(0x69D4FF) : HexColor(0xF3F6FA));
            } else {
                DrawTxt(Utf8ToWide(name), fmtBodyBold_, D2D1::RectF(mainClick.left, ry + 9.0f, mainClick.right, ry + 32.0f),
                        isConn ? HexColor(0x69D4FF) : HexColor(0xF3F6FA));
                DrawTxt(sub, fmtSmall_, D2D1::RectF(mainClick.left, ry + 32.0f, mainClick.right, ry + 52.0f), subCol);
            }

            auto openDetail = [this, rid]() {
                detailRouteId_ = rid;
                showTechDetails_ = false;
                routeCheckReport_ = JVal{};
                SetScreen(ScreenKind::RouteDetail);
            };
            auto rightMenu = [this, st, r, rid, name, canEdit, openDetail](POINT pt) {
                HMENU cm = CreatePopupMenu();
                AppendMenuW(cm, MF_STRING, 1, L"Сведения…");
                if (st.boolean("can_system_vpn")) {
                    AppendMenuW(cm, MF_STRING, 5, L"Подключить весь трафик Windows");
                }
                AppendMenuW(cm, MF_STRING, 6, (L"Подключить SOCKS5 (127.0.0.1:" + std::to_wstring(EffectiveSocksPort(st, r)) + L")").c_str());
                AppendMenuW(cm, MF_STRING, 4, L"Назначить основным VPN");
                if (canEdit) {
                    AppendMenuW(cm, MF_STRING, 2, L"Редактировать");
                    AppendMenuW(cm, MF_SEPARATOR, 0, nullptr);
                    AppendMenuW(cm, MF_STRING, 3, L"Удалить маршрут…");
                }
                int c = TrackPopupMenu(cm, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd_, nullptr);
                DestroyMenu(cm);
                if (c == 1) openDetail();
                else if (c == 5) ConnectRouteSystem(st, rid);
                else if (c == 6) ConnectRouteSocks(rid, EffectiveSocksPort(st, r));
                else if (c == 4) SetPrimaryRoute(rid);
                else if (c == 2) LoadRouteIntoEditor(st, r);
                else if (c == 3) ConfirmAndDeleteRoute(rid, name);
            };
            AddHit(mainClick, openDetail, rightMenu);

            // ⓘ button
            D2D1_RECT_F infoRc = D2D1::RectF(x + w - 98.0f, ry + 14.0f, x + w - 66.0f, ry + 46.0f);
            if (IsHovered(infoRc)) FillRound(infoRc, 16.0f, HexColor(0x253344));
            StrokeCircle((infoRc.left + infoRc.right) * 0.5f, (infoRc.top + infoRc.bottom) * 0.5f, 8.5f, HexColor(0xA2AFC2), 1.5f);
            DrawTxt(L"i", fmtSection_, infoRc, HexColor(0xA2AFC2), DWRITE_TEXT_ALIGNMENT_CENTER);
            AddHit(infoRc, openDetail, rightMenu);

            // Pill Switch
            bool revoked = st.str("control_state") == "revoked";
            DrawSwitch(x + w - 14.0f, ry + rowH * 0.5f, isActive, isBusy || (revoked && !isActive),
                       [this, st, r]() { ToggleRoutePrimary(st, r); });
        }
        return panel.bottom + 14.0f;
    }

    // 2. Route Detail Screen (ⓘ — Hop Path + System VPN / SOCKS5 / Autostart + Actions)
    float RenderRouteDetailScreen(const JVal& st, float x, float y, float w, bool canEdit) {
        JVal route;
        for (const auto& r : st.list("routes")) {
            if (r.str("route_id") == detailRouteId_) { route = r; break; }
        }
        if (route.isNull()) {
            SetScreen(ScreenKind::Routes);
            return y;
        }
        std::string rid = route.str("route_id");
        std::string name = route.str("name");
        if (name.empty()) name = rid;
        std::string mode = route.str("mode", "off");
        std::string vs = route.str("vpn_state", "off");
        bool isSys = mode == "system" && vs != "off";
        bool isSocks = mode == "socks5" && vs != "off";
        bool isActive = isSys || isSocks;
        bool isBusy = IsRouteBusy(rid);
        int sport = EffectiveSocksPort(st, route);

        // Hop path card
        std::vector<std::pair<std::string, std::wstring>> hops;
        const auto& rels = route.list("relays");
        if (rels.empty()) {
            hops.push_back({route.str("exit_id"), L"Вход / Выход"});
        } else {
            for (size_t i = 0; i < rels.size(); ++i) {
                hops.push_back({rels[i].s, i == 0 ? L"Вход" : L"Транзит"});
            }
            hops.push_back({route.str("exit_id"), L"Выход"});
        }
        std::string lastErr = route.str("last_error");
        bool showErrRow = !lastErr.empty() && (vs == "error" || vs == "blocked" || vs == "retrying");
        float hopCardH = 54.0f + hops.size() * 32.0f + (showErrRow ? 34.0f : 0.0f);
        FillRound(D2D1::RectF(x, y, x + w, y + hopCardH), 18.0f, HexColor(0x19232F));
        DrawTxt(Utf8ToWide(name), fmtBodyBold_, D2D1::RectF(x + 16, y + 10, x + w - 160, y + 36), HexColor(0xF3F6FA));

        std::wstring stTxt = L"Отключено";
        D2D1_COLOR_F stCol = HexColor(0xA2AFC2);
        if (vs == "connected" && isSys) { stTxt = L"● Основной VPN"; stCol = HexColor(0x60E1B8); }
        else if (vs == "connected" && isSocks) { stTxt = L"● SOCKS5 :" + std::to_wstring(sport); stCol = HexColor(0x69D4FF); }
        else if (vs == "error" || vs == "blocked") { stTxt = L"Ошибка"; stCol = HexColor(0xFFAAA4); }
        else if (vs == "retrying") { stTxt = L"Повтор…"; stCol = HexColor(0xFFCF84); }
        else if (isActive || isBusy) { stTxt = L"Подключение…"; stCol = HexColor(0xFFCF84); }
        DrawTxt(stTxt, fmtSection_, D2D1::RectF(x + w - 160, y + 10, x + w - 16, y + 36), stCol, DWRITE_TEXT_ALIGNMENT_TRAILING);

        float hy = y + 44.0f;
        for (size_t i = 0; i < hops.size(); ++i) {
            bool isEx = (i + 1 == hops.size());
            if (i > 0) DrawLine(x + 23.0f, hy - 10.0f, x + 23.0f, hy + 4.0f, HexColor(0x35506B), 2.0f);
            if (isEx) FillCircle(x + 23.0f, hy + 11.0f, 5.5f, HexColor(0x69D4FF));
            else StrokeCircle(x + 23.0f, hy + 11.0f, 5.0f, HexColor(0x69D4FF), 2.0f);
            DrawTxt(Utf8ToWide(NodeLabel(st, hops[i].first)), fmtBodyBold_,
                    D2D1::RectF(x + 38, hy, x + w - 100, hy + 24), isEx ? HexColor(0x69D4FF) : HexColor(0xF3F6FA));
            DrawTxt(hops[i].second, fmtSmall_, D2D1::RectF(x + w - 100, hy + 2, x + w - 16, hy + 22),
                    HexColor(0xA2AFC2), DWRITE_TEXT_ALIGNMENT_TRAILING);
            hy += 30.0f;
        }
        if (showErrRow) {
            DrawTxt(Utf8ToWide(lastErr), fmtSmall_, D2D1::RectF(x + 16, hy + 2, x + w - 16, hy + 30), HexColor(0xFFAAA4));
        }
        y += hopCardH + 14.0f;

        // Desktop Connection Modes Card
        bool canSys = st.boolean("can_system_vpn");
        const JVal* curPrim = FindPrimaryRoute(st);
        bool isDesignatedPrim = (curPrim && curPrim->str("route_id") == rid);
        D2D1_RECT_F modeCard = D2D1::RectF(x, y, x + w, y + 246.0f);
        FillRound(modeCard, 18.0f, HexColor(0x19232F));

        // Row 0: Designate as Primary VPN
        DrawTxt(L"Назначить основным VPN", fmtBodyBold_, D2D1::RectF(x + 16, y + 10, x + w - 80, y + 32), HexColor(0xF3F6FA));
        DrawTxt(L"Выделять вверху списка и первым пунктом в меню трея",
                fmtSmall_, D2D1::RectF(x + 16, y + 32, x + w - 80, y + 52), HexColor(0xA2AFC2));
        DrawSwitch(x + w - 16.0f, y + 30.0f, isDesignatedPrim, isBusy, [this, rid, isDesignatedPrim]() {
            SetPrimaryRoute(isDesignatedPrim ? "" : rid);
        }, true);
        DrawLine(x + 16, y + 60, x + w - 16, y + 60, HexColor(0x2B3543));

        // Row 1: Connect System VPN
        float r1y = y + 60.0f;
        DrawTxt(L"Подключить весь трафик Windows", fmtBodyBold_, D2D1::RectF(x + 16, r1y + 10, x + w - 80, r1y + 32), HexColor(0xF3F6FA));
        DrawTxt(canSys ? L"Весь трафик Windows (Wintun)" : L"Требуется системная служба Windows",
                fmtSmall_, D2D1::RectF(x + 16, r1y + 32, x + w - 80, r1y + 52), HexColor(0xA2AFC2));
        DrawSwitch(x + w - 16.0f, r1y + 30.0f, isSys, !canSys || isBusy, [this, st, rid, isSys]() {
            if (isSys) DisconnectRoute(rid);
            else ConnectRouteSystem(st, rid);
        }, true);
        DrawLine(x + 16, r1y + 60, x + w - 16, r1y + 60, HexColor(0x2B3543));

        // Row 2: SOCKS5 Proxy + port edit + copy
        DrawTxt(L"SOCKS5 прокси", fmtBodyBold_, D2D1::RectF(x + 16, r1y + 68, x + w - 80, r1y + 90), HexColor(0xF3F6FA));
        D2D1_RECT_F portBtn = D2D1::RectF(x + 16, r1y + 93, x + 152, r1y + 118);
        FillRound(portBtn, 8.0f, HexColor(0x111B27));
        StrokeRound(portBtn, 8.0f, HexColor(0x2B3543));
        DrawTxt(L"127.0.0.1:" + std::to_wstring(sport) + L" ✎", fmtMono_,
                D2D1::RectF(portBtn.left + 8, portBtn.top + 3, portBtn.right - 4, portBtn.bottom), HexColor(0x69D4FF));
        AddHit(portBtn, [this, st, route, rid, sport, isSocks]() {
            std::wstring val = std::to_wstring(sport);
            if (PromptTextDialog(hwnd_, L"Порт SOCKS5", L"Локальный порт 127.0.0.1 (1024–65535):", val)) {
                int np = std::atoi(WideToUtf8(val).c_str());
                if (np < 1024 || np > 65535) {
                    ShowBanner(L"Укажите порт от 1024 до 65535", true);
                    return;
                }
                if (isSocks) {
                    ConnectRouteSocks(rid, np);
                } else {
                    std::string am = route.str("autostart_mode", PreferredMode(st, route));
                    std::string body = "{\"route_ref\":\"" + JsonEscape(rid) + "\",\"socks_port\":" + std::to_string(np) +
                                       ",\"autostart\":" + (route.boolean("autostart") ? "true" : "false") +
                                       ",\"autostart_mode\":\"" + JsonEscape(am) + "\"}";
                    AsyncIpc([this, body, np]() {
                        auto res = ipc_.Request("POST", "/v1/binding/configure", body);
                        if (res.ok) ShowBannerAsync(L"Порт SOCKS5 сохранён: " + std::to_wstring(np), false);
                        return res;
                    });
                }
            }
        });

        D2D1_RECT_F copyBtn = D2D1::RectF(x + 160, r1y + 93, x + 248, r1y + 118);
        FillRound(copyBtn, 8.0f, HexColor(0x16364A));
        DrawTxt(L"Копировать", fmtSmall_, copyBtn, HexColor(0x69D4FF), DWRITE_TEXT_ALIGNMENT_CENTER);
        AddHit(copyBtn, [this, sport]() {
            std::wstring addr = L"127.0.0.1:" + std::to_wstring(sport);
            CopyTextToClipboard(hwnd_, addr);
            ShowBanner(L"Скопировано: " + addr);
        });

        DrawSwitch(x + w - 16.0f, r1y + 92.0f, isSocks, isBusy, [this, rid, sport, isSocks]() {
            if (isSocks) DisconnectRoute(rid);
            else ConnectRouteSocks(rid, sport);
        });
        DrawLine(x + 16, r1y + 126, x + w - 16, r1y + 126, HexColor(0x2B3543));

        // Row 3: Autostart
        bool autoOn = route.boolean("autostart");
        std::string autoMode = isActive ? mode : route.str("autostart_mode", PreferredMode(st, route));
        DrawTxt(L"Автозапуск при старте Windows", fmtBodyBold_, D2D1::RectF(x + 16, r1y + 134, x + w - 80, r1y + 156), HexColor(0xF3F6FA));
        DrawTxt(autoMode == "system" ? L"Как основной VPN" : (L"Как SOCKS5 (:" + std::to_wstring(sport) + L")"),
                fmtSmall_, D2D1::RectF(x + 16, r1y + 156, x + w - 80, r1y + 176), HexColor(0xA2AFC2));
        DrawSwitch(x + w - 16.0f, r1y + 156.0f, autoOn, isBusy, [this, rid, sport, autoOn, autoMode]() {
            std::string body = "{\"route_ref\":\"" + JsonEscape(rid) + "\",\"socks_port\":" + std::to_string(sport) +
                               ",\"autostart\":" + (!autoOn ? "true" : "false") +
                               ",\"autostart_mode\":\"" + JsonEscape(autoMode) + "\"}";
            AsyncIpc([this, body]() { return ipc_.Request("POST", "/v1/binding/configure", body); });
        });
        y = modeCard.bottom + 14.0f;

        // Actions Card
        y = DrawActionRow(x, y, w, checkingRoute_ ? L"Проверка маршрута…" : L"Проверить маршрут", false, [this, rid]() {
            if (checkingRoute_) return;
            checkingRoute_ = true;
            InvalidateRect(hwnd_, nullptr, FALSE);
            std::string body = "{\"route_ref\":\"" + JsonEscape(rid) + "\"}";
            AsyncIpc([this, body]() {
                auto res = ipc_.Request("POST", "/v1/route/check", body);
                checkingRoute_ = false;
                if (res.ok) routeCheckReport_ = res.json;
                return res;
            });
        });

        if (!routeCheckReport_.isNull() && routeCheckReport_.str("route_id") == rid) {
            const auto& hopsRep = routeCheckReport_.list("hops");
            float repH = 38.0f + hopsRep.size() * 24.0f;
            FillRound(D2D1::RectF(x, y, x + w, y + repH), 14.0f, HexColor(0x111B27));
            std::string awgRes = routeCheckReport_.str("awg_result");
            bool awgOk = (awgRes == "available" || awgRes == "ok");
            DrawTxt(L"Туннель AmneziaWG: " + Utf8ToWide(awgOk ? "Доступен" : awgRes), fmtSection_,
                    D2D1::RectF(x + 14, y + 8, x + w - 14, y + 30), awgOk ? HexColor(0x60E1B8) : HexColor(0xFFCF84));
            float ry = y + 32.0f;
            for (const auto& h : hopsRep) {
                std::string ures = h.str("udp_result");
                bool hopOk = (ures == "available" || ures == "ok");
                wchar_t line[160];
                swprintf(line, 160, L"%ls → %ls : %ls (%.1f мс)",
                         Utf8ToWide(NodeLabel(st, h.str("from"))).c_str(),
                         Utf8ToWide(NodeLabel(st, h.str("to"))).c_str(),
                         Utf8ToWide(hopOk ? "Доступно" : ures).c_str(),
                         h.f64("udp_rtt_ms", h.f64("control_rtt_ms", 0.0)));
                DrawTxt(line, fmtSmall_, D2D1::RectF(x + 14, ry, x + w - 14, ry + 22),
                        hopOk ? HexColor(0x60E1B8) : HexColor(0xFFAAA4));
                ry += 24.0f;
            }
            y += repH + 8.0f;
        }

        if (canEdit) {
            y = DrawActionRow(x, y, w, L"Редактировать", false, [this, st, route]() { LoadRouteIntoEditor(st, route); });
        }

        y = DrawActionRow(x, y, w, showTechDetails_ ? L"Скрыть технические данные" : L"Технические данные", false, [this]() {
            showTechDetails_ = !showTechDetails_;
            InvalidateRect(hwnd_, nullptr, FALSE);
        });

        if (showTechDetails_) {
            std::wstring tech = L"ID: " + Utf8ToWide(rid) +
                                L"\nВерсия: v" + std::to_wstring(std::max(route.i64("active_revision"), route.i64("latest_revision"))) +
                                (route.str("entry_endpoint").empty() ? L"" : (L"\nВход: " + Utf8ToWide(route.str("entry_endpoint")))) +
                                (route.str("tunnel_address").empty() ? L"" : (L"\nTUN: " + Utf8ToWide(route.str("tunnel_address")))) +
                                (route.str("dns_server").empty() ? L"" : (L"\nDNS: " + Utf8ToWide(route.str("dns_server"))));
            D2D1_RECT_F tb = D2D1::RectF(x, y, x + w, y + 96.0f);
            FillRound(tb, 14.0f, HexColor(0x111B27));
            DrawTxt(tech, fmtMono_, D2D1::RectF(x + 14, y + 8, x + w - 14, y + 88), HexColor(0xA2AFC2),
                    DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
            y += 104.0f;
        }

        if (canEdit) {
            y = DrawActionRow(x, y, w, L"Удалить маршрут…", true, [this, rid, name]() { ConfirmAndDeleteRoute(rid, name); });
        }
        return y;
    }

    float DrawActionRow(float x, float y, float w, const std::wstring& title, bool danger, std::function<void()> onClick) {
        D2D1_RECT_F rc = D2D1::RectF(x, y, x + w, y + 48.0f);
        FillRound(rc, 14.0f, IsHovered(rc) ? HexColor(0x1F2B3A) : HexColor(0x19232F));
        DrawTxt(title, fmtBody_, D2D1::RectF(x + 16, y, x + w - 34, y + 48),
                danger ? HexColor(0xFFAAA4) : HexColor(0xF3F6FA));
        if (!danger) DrawTxt(L"›", fmtTitle_, D2D1::RectF(x + w - 32, y - 2, x + w - 12, y + 46), HexColor(0xA2AFC2), DWRITE_TEXT_ALIGNMENT_CENTER);
        AddHit(rc, std::move(onClick));
        return y + 56.0f;
    }

    // 3. Route Editor Screen (Vertical Timeline + Automatic NL → SG naming)
    float RenderEditorScreen(const JVal& st, float x, float y, float w) {
        DrawTxt(L"Название", fmtSection_, D2D1::RectF(x + 4, y, x + w, y + 20), HexColor(0xA2AFC2));
        y += 24.0f;

        D2D1_RECT_F nameBox = D2D1::RectF(x, y, x + w, y + 48.0f);
        FillRound(nameBox, 15.0f, HexColor(0x19232F));
        if (IsHovered(nameBox)) StrokeRound(nameBox, 15.0f, HexColor(0x69D4FF, 0.45f));
        DrawTxt(draft_.name.empty() ? L"Нажмите, чтобы ввести название…" : Utf8ToWide(draft_.name),
                fmtBodyBold_, D2D1::RectF(x + 16, y, x + w - 40, y + 48),
                draft_.name.empty() ? HexColor(0x8392A7) : HexColor(0xF3F6FA));
        DrawTxt(L"✎", fmtBody_, D2D1::RectF(x + w - 36, y, x + w - 12, y + 48), HexColor(0xA2AFC2), DWRITE_TEXT_ALIGNMENT_CENTER);
        AddHit(nameBox, [this, st]() {
            std::wstring val = Utf8ToWide(draft_.name);
            if (PromptTextDialog(hwnd_, L"Название маршрута", L"Оставьте пустым для автоназвания по нодам (NL → SG):", val)) {
                std::string u8 = WideToUtf8(val);
                if (u8.size() > 50) u8.resize(50);
                draft_.name = u8;
                draft_.titleAuto = u8.empty();
                if (draft_.titleAuto) SyncDraftAutoTitle(st);
                draft_.dirty = true;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
        });
        y += 62.0f;

        // Vertical timeline: Entry -> intermediate relays -> + Добавить ноду -> Exit
        auto drawTimelineCard = [&](const std::wstring& role, const std::wstring& nodeTitle, bool isExit, std::function<void()> onClick) {
            float cy = y + 29.0f;
            if (isExit) {
                StrokeCircle(x + 14.0f, cy, 7.5f, HexColor(0x69D4FF), 2.0f);
                FillCircle(x + 14.0f, cy, 3.5f, HexColor(0x69D4FF));
            } else {
                StrokeCircle(x + 14.0f, cy, 6.0f, HexColor(0x69D4FF), 2.2f);
            }
            D2D1_RECT_F card = D2D1::RectF(x + 36.0f, y, x + w, y + 58.0f);
            FillRound(card, 16.0f, IsHovered(card) ? HexColor(0x1F2B3A) : HexColor(0x19232F));
            DrawTxt(role, fmtSmall_, D2D1::RectF(card.left + 15, y + 8, card.right - 34, y + 26), HexColor(0x8392A7));
            DrawTxt(nodeTitle, fmtBodyBold_, D2D1::RectF(card.left + 15, y + 26, card.right - 34, y + 52),
                    isExit ? HexColor(0x69D4FF) : HexColor(0xF3F6FA));
            DrawTxt(L"⌄", fmtBodyBold_, D2D1::RectF(card.right - 34, y, card.right - 12, y + 54), HexColor(0xA2AFC2), DWRITE_TEXT_ALIGNMENT_CENTER);
            AddHit(card, std::move(onClick));
            y += 66.0f;
        };

        // Entry
        std::string effectiveEntryId = draft_.entryId.empty() ? draft_.exitId : draft_.entryId;
        bool entryBlocked = !effectiveEntryId.empty() && IsNodeEntryUnreachable(st, effectiveEntryId);
        std::wstring entryLbl = draft_.entryId.empty() ? L"Прямой вход на выход" : Utf8ToWide(NodeLabel(st, draft_.entryId));
        if (entryBlocked) {
            entryLbl += L" · Недоступна для входа";
        }
        drawTimelineCard(L"Вход", entryLbl, false, [this, st]() { PickEntryPopup(st); });

        // Intermediate relays
        for (size_t i = 0; i < draft_.relays.size(); ++i) {
            DrawLine(x + 14.0f, y - 36.0f, x + 14.0f, y + 22.0f, HexColor(0x33465A), 2.0f);
            std::wstring role = L"Транзит " + std::to_wstring(i + 1);
            std::wstring nm = Utf8ToWide(NodeLabel(st, draft_.relays[i]));
            drawTimelineCard(role, nm, false, [this, st, i]() { EditRelayPopup(st, i); });
        }

        // "+ Добавить ноду" immediately before Exit
        DrawLine(x + 14.0f, y - 36.0f, x + 14.0f, y + 36.0f, HexColor(0x33465A), 2.0f);
        FillCircle(x + 14.0f, y + 18.0f, 13.0f, HexColor(0x16364A));
        DrawTxt(L"+", fmtBodyBold_, D2D1::RectF(x + 1.0f, y + 4.0f, x + 27.0f, y + 31.0f), HexColor(0x69D4FF), DWRITE_TEXT_ALIGNMENT_CENTER);
        D2D1_RECT_F addBtn = D2D1::RectF(x + 36.0f, y + 2.0f, x + 220.0f, y + 34.0f);
        DrawTxt(L"Добавить ноду", fmtBodyBold_, addBtn, HexColor(0x69D4FF));
        AddHit(addBtn, [this, st]() { AddRelayBeforeExitPopup(st); });
        y += 44.0f;

        // Exit
        std::wstring exitLbl = draft_.exitId.empty() ? L"Выберите выход" : Utf8ToWide(NodeLabel(st, draft_.exitId));
        drawTimelineCard(L"Выход", exitLbl, true, [this, st]() { PickExitPopup(st); });

        y += 14.0f;
        y = DrawPillButton(x, y, w, 48.0f, L"Сохранить", [this, st]() { SaveDraftRoute(st); });
        if (!draft_.routeId.empty()) {
            y += 10.0f;
            y = DrawPillButton(x, y, w, 42.0f, L"Удалить маршрут…",
                               [this]() { ConfirmAndDeleteRoute(draft_.routeId, draft_.name); }, 2);
        }
        return y;
    }

    void PickEntryPopup(const JVal& st) {
        HMENU m = CreatePopupMenu();
        std::set<std::string> blocked(draft_.relays.begin(), draft_.relays.end());
        if (!draft_.exitId.empty()) blocked.insert(draft_.exitId);

        if (draft_.relays.empty()) {
            AppendMenuW(m, MF_STRING | (draft_.entryId.empty() ? MF_CHECKED : 0), 1, L"Прямой вход на выход (без релея)");
            AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
        }
        std::vector<std::string> cands;
        for (const auto& n : st.list("nodes")) {
            if (n.boolean("enabled") && n.boolean("can_relay") && !blocked.count(n.str("node_id"))) {
                std::string nid = n.str("node_id");
                cands.push_back(nid);
                std::wstring itemTitle = Utf8ToWide(NodeLabel(st, nid));
                if (n.boolean("entry_unreachable")) {
                    itemTitle += L" (недоступна для входа)";
                }
                AppendMenuW(m, MF_STRING | (draft_.entryId == nid ? MF_CHECKED : 0),
                            10 + cands.size(), itemTitle.c_str());
            }
        }
        POINT pt = {}; GetCursorPos(&pt);
        int cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd_, nullptr);
        DestroyMenu(m);
        if (cmd == 1) {
            draft_.entryId.clear();
            SyncDraftAutoTitle(st);
            draft_.dirty = true;
            InvalidateRect(hwnd_, nullptr, FALSE);
        } else if (cmd > 10 && static_cast<size_t>(cmd - 11) < cands.size()) {
            draft_.entryId = cands[static_cast<size_t>(cmd - 11)];
            SyncDraftAutoTitle(st);
            draft_.dirty = true;
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
    }

    void AddRelayBeforeExitPopup(const JVal& st) {
        std::set<std::string> used(draft_.relays.begin(), draft_.relays.end());
        if (!draft_.entryId.empty()) used.insert(draft_.entryId);
        if (!draft_.exitId.empty()) used.insert(draft_.exitId);

        HMENU m = CreatePopupMenu();
        std::vector<std::string> cands;
        for (const auto& n : st.list("nodes")) {
            if (n.boolean("enabled") && n.boolean("can_relay") && !used.count(n.str("node_id"))) {
                std::string nid = n.str("node_id");
                cands.push_back(nid);
                AppendMenuW(m, MF_STRING, cands.size(), Utf8ToWide(NodeLabel(st, nid)).c_str());
            }
        }
        if (cands.empty()) {
            AppendMenuW(m, MF_STRING | MF_GRAYED, 0, L"Нет свободных релеев");
        }
        POINT pt = {}; GetCursorPos(&pt);
        int cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd_, nullptr);
        DestroyMenu(m);
        if (cmd >= 1 && static_cast<size_t>(cmd - 1) < cands.size()) {
            std::string chosen = cands[static_cast<size_t>(cmd - 1)];
            if (draft_.entryId.empty()) draft_.entryId = chosen;
            else draft_.relays.push_back(chosen);
            SyncDraftAutoTitle(st);
            draft_.dirty = true;
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
    }

    void EditRelayPopup(const JVal& st, size_t idx) {
        if (idx >= draft_.relays.size()) return;
        HMENU m = CreatePopupMenu();
        if (idx > 0 || !draft_.entryId.empty()) AppendMenuW(m, MF_STRING, 1, L"Выше по маршруту");
        if (idx + 1 < draft_.relays.size()) AppendMenuW(m, MF_STRING, 2, L"Ниже по маршруту");

        std::set<std::string> used(draft_.relays.begin(), draft_.relays.end());
        if (!draft_.entryId.empty()) used.insert(draft_.entryId);
        if (!draft_.exitId.empty()) used.insert(draft_.exitId);
        std::vector<std::string> repl;
        HMENU repSub = CreatePopupMenu();
        for (const auto& n : st.list("nodes")) {
            if (n.boolean("enabled") && n.boolean("can_relay") && !used.count(n.str("node_id"))) {
                repl.push_back(n.str("node_id"));
                AppendMenuW(repSub, MF_STRING, 100 + repl.size(), Utf8ToWide(NodeLabel(st, repl.back())).c_str());
            }
        }
        if (!repl.empty()) AppendMenuW(m, MF_POPUP, reinterpret_cast<UINT_PTR>(repSub), L"Заменить на…");
        else DestroyMenu(repSub);

        AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(m, MF_STRING, 3, L"Убрать из маршрута");

        POINT pt = {}; GetCursorPos(&pt);
        int cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd_, nullptr);
        DestroyMenu(m);
        if (cmd == 1) {
            if (idx == 0 && !draft_.entryId.empty()) std::swap(draft_.entryId, draft_.relays[0]);
            else if (idx > 0) std::swap(draft_.relays[idx], draft_.relays[idx - 1]);
            SyncDraftAutoTitle(st);
            draft_.dirty = true;
        } else if (cmd == 2 && idx + 1 < draft_.relays.size()) {
            std::swap(draft_.relays[idx], draft_.relays[idx + 1]);
            SyncDraftAutoTitle(st);
            draft_.dirty = true;
        } else if (cmd == 3) {
            draft_.relays.erase(draft_.relays.begin() + static_cast<ptrdiff_t>(idx));
            SyncDraftAutoTitle(st);
            draft_.dirty = true;
        } else if (cmd > 100 && static_cast<size_t>(cmd - 101) < repl.size()) {
            draft_.relays[idx] = repl[static_cast<size_t>(cmd - 101)];
            SyncDraftAutoTitle(st);
            draft_.dirty = true;
        }
        InvalidateRect(hwnd_, nullptr, FALSE);
    }

    void PickExitPopup(const JVal& st) {
        std::set<std::string> blocked(draft_.relays.begin(), draft_.relays.end());
        if (!draft_.entryId.empty()) blocked.insert(draft_.entryId);

        HMENU m = CreatePopupMenu();
        std::vector<std::string> cands;
        for (const auto& n : st.list("nodes")) {
            if (n.boolean("enabled") && n.boolean("can_exit") && !blocked.count(n.str("node_id"))) {
                std::string nid = n.str("node_id");
                cands.push_back(nid);
                AppendMenuW(m, MF_STRING | (draft_.exitId == nid ? MF_CHECKED : 0),
                            cands.size(), Utf8ToWide(NodeLabel(st, nid)).c_str());
            }
        }
        POINT pt = {}; GetCursorPos(&pt);
        int cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd_, nullptr);
        DestroyMenu(m);
        if (cmd >= 1 && static_cast<size_t>(cmd - 1) < cands.size()) {
            draft_.exitId = cands[static_cast<size_t>(cmd - 1)];
            SyncDraftAutoTitle(st);
            draft_.dirty = true;
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
    }

    void SaveDraftRoute(const JVal& st) {
        if (draft_.name.empty()) { ShowBanner(L"Укажите название маршрута", true); return; }
        if (draft_.exitId.empty()) { ShowBanner(L"Выберите выходную ноду", true); return; }

        bool isLive = false;
        if (!draft_.routeId.empty()) {
            for (const auto& r : st.list("routes")) {
                if (r.str("route_id") == draft_.routeId && r.str("mode", "off") != "off" && r.str("vpn_state", "off") != "off") {
                    isLive = true; break;
                }
            }
        }
        bool applyNow = false;
        if (isLive) {
            int ans = MessageBoxW(hwnd_,
                                  L"Маршрут сейчас активен.\nНажмите «Да», чтобы применить сразу, или «Нет», чтобы применить позже из панели ⓘ.",
                                  L"Применить изменения?", MB_ICONQUESTION | MB_YESNOCANCEL);
            if (ans == IDCANCEL) return;
            applyNow = (ans == IDYES);
        }

        std::vector<std::string> rels;
        if (!draft_.entryId.empty()) rels.push_back(draft_.entryId);
        rels.insert(rels.end(), draft_.relays.begin(), draft_.relays.end());

        std::string relJson = "[";
        for (size_t i = 0; i < rels.size(); ++i) {
            if (i > 0) relJson += ",";
            relJson += "\"" + JsonEscape(rels[i]) + "\"";
        }
        relJson += "]";

        std::string body = "{\"route_id\":\"" + JsonEscape(draft_.routeId) +
                           "\",\"name\":\"" + JsonEscape(draft_.name) +
                           "\",\"relays\":" + relJson +
                           ",\"exit_id\":\"" + JsonEscape(draft_.exitId) +
                           "\",\"allow_direct\":" + (rels.empty() ? "true" : "false") +
                           ",\"publish\":true,\"apply_now\":" + (applyNow ? "true" : "false") + "}";
        AsyncIpc([this, body, applyNow]() {
            auto res = ipc_.Request("POST", "/v1/desktop/route/save", body);
            if (res.ok) {
                draft_.dirty = false;
                ShowBannerAsync(applyNow ? L"Маршрут сохранён и применён" : L"Маршрут сохранён", false);
                PostMessageW(hwnd_, WM_WT_OPEN_IPC, 1 /*Routes*/, 0);
            }
            return res;
        });
    }

    // 3b. My Devices Tab (available to BOTH regular user certificate and owner!)
    float RenderMyDevicesScreen(const JVal& st, float x, float y, float w, bool isOwner) {
        std::string myUser = st.str("user_id");
        std::string curDev = st.str("device_id");

        y = DrawPillButton(x, y, w, 46.0f, L"+ Добавить моё устройство (QR-код)", [this]() {
            AsyncIpc([this]() {
                auto r = ipc_.Request("POST", "/v1/desktop/device/invite", "{\"ttl_sec\":900}");
                if (r.ok) selfDeviceInvite_ = r.json;
                return r;
            });
        }, 1);
        y += 14.0f;

        if (!selfDeviceInvite_.isNull()) {
            const auto& qrRows = selfDeviceInvite_.list("qr_rows");
            std::wstring uri = selfDeviceInvite_.wstr("invite_uri");
            if (!qrRows.empty()) {
                int n = static_cast<int>(qrRows.size());
                int quiet = 4;
                float mod = std::floor(260.0f / (n + quiet * 2));
                if (mod < 2.0f) mod = 2.0f;
                float boxSz = mod * (n + quiet * 2);
                float qx = x + (w - boxSz) * 0.5f;
                FillRound(D2D1::RectF(qx, y, qx + boxSz, y + boxSz), 12.0f, HexColor(0xFFFFFF));
                brush_->SetColor(HexColor(0x000000));
                for (int r = 0; r < n; ++r) {
                    const std::string& rowStr = qrRows[static_cast<size_t>(r)].s;
                    for (int c = 0; c < static_cast<int>(rowStr.size()); ++c) {
                        if (rowStr[static_cast<size_t>(c)] == '1') {
                            float mx = qx + (quiet + c) * mod;
                            float my = y + (quiet + r) * mod;
                            rt_->FillRectangle(D2D1::RectF(mx, my, mx + mod + 0.25f, my + mod + 0.25f), brush_);
                        }
                    }
                }
                y += boxSz + 10.0f;
            }
            DrawTxt(isOwner
                    ? L"Отсканируйте QR-код на новом устройстве, затем одобрите заявку ниже."
                    : L"Отсканируйте QR-код на новом устройстве — заявка поступит владельцу сети на одобрение.",
                    fmtSmall_, D2D1::RectF(x + 8, y, x + w - 8, y + 36), HexColor(0xA2AFC2), DWRITE_TEXT_ALIGNMENT_CENTER);
            y += 42.0f;

            float halfW = (w - 10.0f) * 0.5f;
            DrawPillButton(x, y, halfW, 40.0f, L"Скопировать код", [this, uri]() {
                CopyTextToClipboard(hwnd_, uri);
                ShowBanner(L"Код приглашения скопирован в буфер обмена");
            }, 1);
            y = DrawPillButton(x + halfW + 10.0f, y, halfW, 40.0f, L"Скрыть", [this]() {
                selfDeviceInvite_ = JVal{};
                InvalidateRect(hwnd_, nullptr, FALSE);
            }, 3);
            y += 16.0f;
        }

        if (isOwner && !st.at("owner").isNull()) {
            for (const auto& pe : st.at("owner").list("pending_enrollments")) {
                if (pe.str("kind") != "device" || pe.str("target_user_id") != myUser) continue;
                FillRound(D2D1::RectF(x, y, x + w, y + 112.0f), 16.0f, HexColor(0x19232F));
                DrawTxt(L"Моя заявка: " + pe.wstr("applicant_id"),
                        fmtBodyBold_, D2D1::RectF(x + 14, y + 8, x + w - 14, y + 32), HexColor(0xFFCF84));
                DrawTxt(pe.wstr("public_key_fingerprint"), fmtMono_,
                        D2D1::RectF(x + 14, y + 34, x + w - 14, y + 66), HexColor(0x60E1B8));
                std::string eid = pe.str("enrollment_id"), fp = pe.str("public_key_fingerprint");
                DrawPillButton(x + 14, y + 70, 190, 32, L"Подписать и одобрить", [this, eid, fp]() {
                    std::string b = "{\"enrollment_id\":\"" + JsonEscape(eid) + "\",\"fingerprint\":\"" + JsonEscape(fp) + "\"}";
                    AsyncIpc([this, b]() {
                        auto r = ipc_.Request("POST", "/v1/desktop/owner/enrollment/approve", b);
                        if (r.ok) ShowBannerAsync(L"Устройство одобрено", false);
                        return r;
                    });
                });
                y += 120.0f;
            }
        }

        const auto& devs = st.list("own_devices");
        std::vector<JVal> activeDevs, revokedDevs;
        for (const auto& d : devs) {
            if (d.str("state") == "active") activeDevs.push_back(d);
            else revokedDevs.push_back(d);
        }

        DrawTxt(L"Мои устройства (" + std::to_wstring(activeDevs.size()) + L")", fmtSection_,
                D2D1::RectF(x + 4, y, x + w, y + 20), HexColor(0x8392A7));
        y += 26.0f;

        if (activeDevs.empty()) {
            FillRound(D2D1::RectF(x, y, x + w, y + 44.0f), 14.0f, HexColor(0x19232F));
            DrawTxt(L"Нет активных устройств", fmtSmall_, D2D1::RectF(x + 16, y, x + w - 16, y + 44), HexColor(0x8392A7));
            y += 52.0f;
        }
        for (const auto& d : activeDevs) {
            std::string did = d.str("device_id");
            bool isSelf = (did == curDev);
            FillRound(D2D1::RectF(x, y, x + w, y + 58.0f), 16.0f, HexColor(0x19232F));
            DrawTxt(Utf8ToWide(did) + (isSelf ? L" (этот ПК)" : L""), fmtBodyBold_,
                    D2D1::RectF(x + 16, y + 8, x + w - 110, y + 32), isSelf ? HexColor(0x60E1B8) : HexColor(0xF3F6FA));
            DrawTxt(L"Активно", fmtSmall_,
                    D2D1::RectF(x + 16, y + 32, x + w - 110, y + 52), HexColor(0xA2AFC2));
            if (isOwner && !isSelf) {
                DrawPillButton(x + w - 98, y + 12, 84, 34, L"Отозвать", [this, did]() {
                    std::wstring q = L"Отозвать доступ вашего устройства «" + Utf8ToWide(did) + L"»?";
                    if (MessageBoxW(hwnd_, q.c_str(), L"Отзыв устройства", MB_ICONWARNING | MB_YESNO) == IDYES) {
                        std::string b = "{\"device_id\":\"" + JsonEscape(did) + "\"}";
                        AsyncIpc([this, b]() { return ipc_.Request("POST", "/v1/desktop/owner/device/revoke", b); });
                    }
                }, 2);
            }
            y += 66.0f;
        }

        if (!revokedDevs.empty()) {
            y += 8.0f;
            DrawTxt(L"Отозванные устройства (" + std::to_wstring(revokedDevs.size()) + L")", fmtSection_,
                    D2D1::RectF(x + 4, y, x + w, y + 20), HexColor(0x8392A7));
            y += 26.0f;

            for (const auto& d : revokedDevs) {
                std::string did = d.str("device_id");
                FillRound(D2D1::RectF(x, y, x + w, y + 58.0f), 16.0f, HexColor(0x19232F));
                DrawTxt(Utf8ToWide(did), fmtBodyBold_,
                        D2D1::RectF(x + 16, y + 8, x + w - 224, y + 32), HexColor(0xA2AFC2));
                DrawTxt(L"Доступ отозван", fmtSmall_,
                        D2D1::RectF(x + 16, y + 32, x + w - 224, y + 52), HexColor(0xFFAAA4));

                DrawPillButton(x + w - 216, y + 12, 122, 34, L"Переподключить", [this, did]() {
                    std::string b = "{\"ttl_sec\":900,\"device_id\":\"" + JsonEscape(did) + "\"}";
                    AsyncIpc([this, b, did]() {
                        auto r = ipc_.Request("POST", "/v1/desktop/device/invite", b);
                        if (r.ok) {
                            selfDeviceInvite_ = r.json;
                            scrollY_ = 0.0f;
                            ShowBannerAsync(L"Создан QR-код для переподключения «" + Utf8ToWide(did) + L"»", false);
                        }
                        return r;
                    });
                }, 1);

                DrawPillButton(x + w - 88, y + 12, 76, 34, L"Удалить", [this, did]() {
                    std::wstring q = L"Удалить отозванное устройство «" + Utf8ToWide(did) + L"» из списка?";
                    if (MessageBoxW(hwnd_, q.c_str(), L"Удаление устройства", MB_ICONQUESTION | MB_YESNO) == IDYES) {
                        std::string b = "{\"device_id\":\"" + JsonEscape(did) + "\"}";
                        AsyncIpc([this, b]() { return ipc_.Request("POST", "/v1/desktop/device/delete", b); });
                    }
                }, 2);
                y += 66.0f;
            }
        }
        return y;
    }

    // 4. Device & Service Screen
    float RenderDeviceScreen(const JVal& st, float x, float y, float w, bool isOwner) {
        auto kvCard = [&](const std::vector<std::pair<std::wstring, std::wstring>>& rows) {
            float h = rows.size() * 42.0f;
            FillRound(D2D1::RectF(x, y, x + w, y + h), 18.0f, HexColor(0x19232F));
            for (size_t i = 0; i < rows.size(); ++i) {
                float ry = y + i * 42.0f;
                if (i > 0) DrawLine(x + 16, ry, x + w - 16, ry, HexColor(0x2B3543));
                DrawTxt(rows[i].first, fmtSmall_, D2D1::RectF(x + 16, ry, x + 170, ry + 42), HexColor(0xA2AFC2));
                DrawTxt(rows[i].second, fmtBody_, D2D1::RectF(x + 174, ry, x + w - 16, ry + 42),
                        HexColor(0xF3F6FA), DWRITE_TEXT_ALIGNMENT_TRAILING);
            }
            y += h + 14.0f;
        };

        kvCard({
            {L"Сеть", st.wstr("network_id", L"—")},
            {L"Пользователь", st.wstr("user_id", L"—")},
            {L"Роль", isOwner ? L"Владелец сети" : L"Пользователь"},
            {L"Устройство", st.wstr("device_id", L"—")}
        });

        bool isSysSvc = st.str("service_mode") == "system";
        kvCard({
            {L"Режим службы", isSysSvc ? L"Системная (services.msc)" : L"Пользовательская (HKCU\\Run)"},
            {L"Основной VPN ОС", st.boolean("can_system_vpn") ? L"Доступен (Wintun)" : L"Только SOCKS5 в текущем режиме"},
            {L"Named Pipe", st.wstr("ipc_endpoint", L"—")}
        });

        if (!isSysSvc) {
            y = DrawPillButton(x, y, w, 44.0f, L"Установить системную службу (UAC)…", [this, st]() {
                std::wstring cfg = st.wstr("config_dir");
                if (NamedPipeClient::PromoteToSystemServiceWithUAC(hwnd_, cfg)) {
                    ShowBanner(L"Системная служба WireTireService установлена");
                    AsyncIpc([this]() { return ipc_.Request("GET", "/v1/desktop/state?refresh=1"); }, true);
                } else {
                    ShowBanner(L"Системная служба не установлена (оставлена пользовательская)", true);
                }
            }, 1);
            y += 14.0f;
        }

        y = DrawActionRow(x, y, w, L"Точка входа: " + st.wstr("control_endpoint", L"—") + L"  ✎", false, [this, st]() {
            std::wstring ep = st.wstr("control_endpoint");
            if (PromptTextDialog(hwnd_, L"Точка входа управления", L"Адрес сервера управления (host:port):", ep) && !ep.empty()) {
                std::string body = "{\"endpoint\":\"" + JsonEscape(WideToUtf8(ep)) + "\"}";
                AsyncIpc([this, body]() {
                    auto r = ipc_.Request("POST", "/v1/desktop/endpoint", body);
                    if (r.ok) ShowBannerAsync(L"Точка входа сохранена", false);
                    return r;
                });
            }
        });

        // Updates section (version, configurable release.json source, manual check & download)
        const JVal& upd = st.at("update");
        std::wstring appVer = st.wstr("version");
        if (appVer.empty()) appVer = upd.wstr("current_version", Utf8ToWide(WIRETIRE_APP_VERSION));
        std::vector<std::pair<std::wstring, std::wstring>> updRows = {
            {L"Версия приложения", L"v" + appVer}
        };
        if (upd.boolean("available") && !upd.str("latest_version").empty()) {
            updRows.push_back({L"Доступно обновление", L"v" + upd.wstr("latest_version")});
            std::string sha = upd.str("sha256");
            if (sha.size() >= 16) {
                updRows.push_back({L"SHA-256 пакета", Utf8ToWide(sha.substr(0, 16) + "…")});
            }
        }
        kvCard(updRows);

        if (upd.boolean("available") && !upd.str("download_url").empty()) {
            std::string dlUrl = upd.str("download_url");
            y = DrawPillButton(x, y, w, 42.0f, L"Скачать обновление v" + upd.wstr("latest_version"), [this, dlUrl]() {
                OpenSafeUpdateUrl(dlUrl);
            }, 0);
            y += 10.0f;
        }

        std::wstring curSrc = upd.wstr("source_url", L"https://.../release.json");
        std::wstring srcRowTitle = std::wstring(L"Источник обновлений: ") + (upd.boolean("is_custom_source") ? L"Свой URL" : L"Стандартный") + L"  ✎";
        y = DrawActionRow(x, y, w, srcRowTitle, false, [this, curSrc]() {
            std::wstring val = curSrc;
            if (PromptTextDialog(hwnd_, L"Источник обновлений (release.json)", L"HTTPS-адрес файла release.json (оставьте пустым для сброса):", val)) {
                std::string body = "{\"source_url\":\"" + JsonEscape(WideToUtf8(val)) + "\"}";
                AsyncIpc([this, body]() {
                    auto r = ipc_.Request("POST", "/v1/desktop/update/config", body);
                    if (r.ok) ShowBannerAsync(L"Источник обновлений сохранён", false);
                    return r;
                });
            }
        });

        y = DrawActionRow(x, y, w, L"Проверить обновления сейчас", false, [this]() {
            AsyncIpc([this]() {
                auto r = ipc_.Request("POST", "/v1/desktop/update/check", "{}");
                if (r.ok) {
                    if (r.json.boolean("available")) {
                        ShowBannerAsync(L"Доступна новая версия v" + r.json.wstr("latest_version"), false);
                    } else {
                        ShowBannerAsync(L"Установлена актуальная версия", false);
                    }
                }
                return r;
            });
        });

        y += 10.0f;
        y = DrawPillButton(x, y, w, 44.0f, L"Сменить сеть / Сбросить профиль", [this]() {
            PromptAndResetProfile();
        }, 2);
        return y;
    }

    static bool IsSafeUpdateBrowserUrl(const std::string& raw) {
        if (raw.rfind("https://", 0) == 0 && raw.size() > 8) return true;
        if (raw.rfind("http://127.0.0.1:", 0) == 0 || raw.rfind("http://localhost:", 0) == 0) return true;
        return false;
    }

    void OpenSafeUpdateUrl(const std::string& url) {
        if (!IsSafeUpdateBrowserUrl(url)) {
            ShowBanner(L"Ссылка на обновление должна использовать HTTPS", true);
            return;
        }
        std::wstring wurl = Utf8ToWide(url);
        ShellExecuteW(hwnd_, L"open", wurl.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }

    void RenderUpdateBottomOverlay(const JVal& st, D2D1_SIZE_F sz) {
        const JVal& upd = st.at("update");
        if (!upd.boolean("show_banner") || upd.str("latest_version").empty()) return;

        float m = 12.0f;
        float barH = 68.0f;
        D2D1_RECT_F card = D2D1::RectF(m, sz.height - barH - m, sz.width - m, sz.height - m);

        // Absorb clicks on the floating card background so scroll items underneath aren't triggered.
        AddHit(card, []() {});

        FillRound(card, 16.0f, HexColor(0x142230));
        StrokeRound(card, 16.0f, HexColor(0x60E1B8, 0.45f), 1.2f);

        std::wstring title = L"Доступно обновление v" + upd.wstr("latest_version");
        std::string fn = upd.str("filename");
        std::string sha = upd.str("sha256");
        std::wstring sub = Utf8ToWide(fn);
        if (sha.size() >= 10) {
            if (!sub.empty()) sub += L" · ";
            sub += L"sha256: " + Utf8ToWide(sha.substr(0, 10)) + L"…";
        }

        float rightBtnsW = 198.0f;
        DrawTxt(title, fmtBodyBold_,
                D2D1::RectF(card.left + 14.0f, card.top + 10.0f, card.right - rightBtnsW - 8.0f, card.top + 34.0f),
                HexColor(0xF3F6FA));
        DrawTxt(sub, fmtSmall_,
                D2D1::RectF(card.left + 14.0f, card.top + 34.0f, card.right - rightBtnsW - 8.0f, card.bottom - 8.0f),
                HexColor(0xA2AFC2));

        // Checkbox "☐ Отложить"
        D2D1_RECT_F postRect = D2D1::RectF(card.right - 196.0f, card.top + 17.0f, card.right - 104.0f, card.bottom - 17.0f);
        if (IsHovered(postRect)) FillRound(postRect, 8.0f, HexColor(0x1F3144));
        D2D1_RECT_F cbBox = D2D1::RectF(postRect.left + 6.0f, card.top + 26.0f, postRect.left + 21.0f, card.top + 41.0f);
        StrokeRound(cbBox, 4.0f, HexColor(0xA2AFC2), 1.4f);
        DrawTxt(L"Отложить", fmtSmall_,
                D2D1::RectF(cbBox.right + 6.0f, postRect.top, postRect.right, postRect.bottom),
                HexColor(0xCBD6E4));
        AddHit(postRect, [this]() {
            AsyncIpc([this]() {
                return ipc_.Request("POST", "/v1/desktop/update/postpone", "{\"postponed\":true}");
            });
        });

        // Primary button "Скачать"
        std::string dlUrl = upd.str("download_url");
        if (dlUrl.empty()) dlUrl = upd.str("release_page_url");
        D2D1_RECT_F dlBtn = D2D1::RectF(card.right - 98.0f, card.top + 16.0f, card.right - 12.0f, card.bottom - 16.0f);
        FillRound(dlBtn, 11.0f, IsHovered(dlBtn) ? HexColor(0x74ECC6) : HexColor(0x60E1B8));
        DrawTxt(L"Скачать", fmtBodyBold_, dlBtn, HexColor(0x08131A), DWRITE_TEXT_ALIGNMENT_CENTER);
        AddHit(dlBtn, [this, dlUrl]() {
            OpenSafeUpdateUrl(dlUrl);
        });
    }

    void PromptAndResetProfile() {
        if (MessageBoxW(hwnd_,
                        L"Отключить активные туннели и удалить текущий профиль сети с этого компьютера, чтобы ввести новое приглашение?",
                        L"Сброс профиля сети",
                        MB_ICONWARNING | MB_YESNO) != IDYES) {
            return;
        }
        inviteInput_.clear();
        invitePreview_ = JVal{};
        fpConfirmed_ = false;
        selfDeviceInvite_ = JVal{};
        createdInvite_ = JVal{};
        screen_ = ScreenKind::Routes;
        scrollY_ = 0.0f;
        AsyncIpc([this]() {
            auto r = ipc_.Request("POST", "/v1/desktop/profile/reset", "{}");
            if (r.ok) ShowBannerAsync(L"Профиль сброшен. Введите новое приглашение.", false);
            return r;
        });
    }

    // 5. Owner Network Management Screens (STRICTLY is_owner == true)
    float RenderOwnerHome(const JVal& st, float x, float y, float w) {
        const JVal& ow = st.at("owner");
        if (ow.isNull()) return y;

        DrawTxt(L"Сеть", fmtSection_, D2D1::RectF(x + 4, y, x + w, y + 20), HexColor(0x8392A7));
        y += 24.0f;
        y = DrawActionRow(x, y, w, L"Ноды (" + std::to_wstring(st.list("nodes").size()) + L")", false,
                          [this]() { SetScreen(ScreenKind::OwnerNodes); });
        y = DrawActionRow(x, y, w, std::wstring(L"Состояние сети · ") + (ow.boolean("has_quorum") ? L"Кворум" : L"Нет кворума"), false,
                          [this]() { SetScreen(ScreenKind::OwnerCluster); });

        DrawTxt(L"Доступ", fmtSection_, D2D1::RectF(x + 4, y + 4, x + w, y + 24), HexColor(0x8392A7));
        y += 28.0f;
        std::string myUser = st.str("user_id");
        size_t otherUsersCount = 0;
        for (const auto& u : ow.list("users")) {
            if (u.str("user_id") != myUser) ++otherUsersCount;
        }
        y = DrawActionRow(x, y, w, L"Пользователи и устройства (" + std::to_wstring(otherUsersCount) + L")", false,
                          [this]() { SetScreen(ScreenKind::OwnerUsers); });
        size_t pend = ow.list("pending_enrollments").size();
        std::wstring invLbl = L"Приглашения и заявки" + (pend > 0 ? (L"  [ожидают: " + std::to_wstring(pend) + L"]") : L"");
        y = DrawActionRow(x, y, w, invLbl, false, [this]() { SetScreen(ScreenKind::OwnerInvites); });

        DrawTxt(L"Дополнительно", fmtSection_, D2D1::RectF(x + 4, y + 4, x + w, y + 24), HexColor(0x8392A7));
        y += 28.0f;
        y = DrawActionRow(x, y, w, L"Права доступа", false, [this]() { SetScreen(ScreenKind::OwnerGrants); });
        y = DrawActionRow(x, y, w, L"Диагностика участков", false, [this]() { SetScreen(ScreenKind::OwnerDiagnostics); });
        return y;
    }

    float RenderOwnerNodes(const JVal& st, float x, float y, float w) {
        int voters = static_cast<int>(st.at("owner").i64("voter_count", 1));
        for (const auto& n : st.list("nodes")) {
            std::string nid = n.str("node_id");
            bool en = n.boolean("enabled");
            FillRound(D2D1::RectF(x, y, x + w, y + 64.0f), 16.0f, HexColor(0x19232F));
            DrawTxt(Utf8ToWide(n.str("label", nid)) + L" (" + Utf8ToWide(nid) + L")", fmtBodyBold_,
                    D2D1::RectF(x + 16, y + 9, x + w - 170, y + 33), HexColor(0xF3F6FA));
            DrawTxt(en ? L"В работе" : L"Drain (выведена)", fmtSmall_,
                    D2D1::RectF(x + 16, y + 34, x + w - 170, y + 54), en ? HexColor(0x60E1B8) : HexColor(0xFFCF84));

            DrawPillButton(x + w - 166, y + 15, 76, 34, en ? L"Drain" : L"Вкл.", [this, nid, en]() {
                std::string b = "{\"node_id\":\"" + JsonEscape(nid) + "\",\"enabled\":" + (!en ? "true" : "false") + "}";
                AsyncIpc([this, b]() { return ipc_.Request("POST", "/v1/desktop/owner/node/enable", b); });
            }, 3);
            DrawPillButton(x + w - 84, y + 15, 72, 34, L"Удалить", [this, nid, voters]() {
                int nv = std::max(0, voters - 1);
                std::wstring msg = L"Удалить ноду «" + Utf8ToWide(nid) + L"»?\nКворум: " +
                                   std::to_wstring(voters / 2 + 1) + L"/" + std::to_wstring(voters) + L" → " +
                                   std::to_wstring(nv > 0 ? (nv / 2 + 1) : 0) + L"/" + std::to_wstring(nv);
                if (MessageBoxW(hwnd_, msg.c_str(), L"Удаление ноды", MB_ICONWARNING | MB_YESNO) == IDYES) {
                    std::string b = "{\"node_id\":\"" + JsonEscape(nid) + "\",\"confirm_quorum_impact\":true}";
                    AsyncIpc([this, b]() { return ipc_.Request("POST", "/v1/desktop/owner/node/remove", b); });
                }
            }, 2);
            y += 72.0f;
        }
        return y;
    }

    float RenderOwnerCluster(const JVal& st, float x, float y, float w) {
        const JVal& ow = st.at("owner");
        FillRound(D2D1::RectF(x, y, x + w, y + 126.0f), 18.0f, HexColor(0x19232F));
        DrawTxt(L"Кворум Raft: " + std::wstring(ow.boolean("has_quorum") ? L"Есть" : L"Потерян") +
                L" (" + std::to_wstring(ow.i64("quorum_size")) + L"/" + std::to_wstring(ow.i64("voter_count")) + L")",
                fmtBodyBold_, D2D1::RectF(x + 16, y + 10, x + w - 16, y + 44),
                ow.boolean("has_quorum") ? HexColor(0x60E1B8) : HexColor(0xFFAAA4));
        DrawTxt(L"Лидер управления: " + ow.wstr("leader_id", L"—"), fmtBody_,
                D2D1::RectF(x + 16, y + 46, x + w - 16, y + 80), HexColor(0xF3F6FA));
        DrawTxt(std::wstring(L"Ключ подписи CA: ") + (ow.boolean("has_local_ca") ? L"Активен" : L"Не загружен"),
                fmtBody_, D2D1::RectF(x + 16, y + 82, x + w - 16, y + 116),
                ow.boolean("has_local_ca") ? HexColor(0x60E1B8) : HexColor(0xFFCF84));
        y += 140.0f;

        if (!ow.boolean("has_local_ca")) {
            y = DrawPillButton(x, y, w, 44.0f, L"Импортировать ключ CA…", [this]() {
                std::wstring raw = ReadTextFromClipboard(hwnd_);
                if (!PromptTextDialog(hwnd_, L"Импорт ключа CA", L"Вставьте резервную копию CA (JSON или PEM):", raw) || raw.empty()) return;
                std::wstring pass;
                PromptTextDialog(hwnd_, L"Пароль резервной копии CA", L"Пароль (оставьте пустым, если без пароля):", pass, true);
                std::string b = "{\"content\":\"" + JsonEscape(WideToUtf8(raw)) + "\",\"passphrase\":\"" + JsonEscape(WideToUtf8(pass)) + "\"}";
                AsyncIpc([this, b]() {
                    auto r = ipc_.Request("POST", "/v1/desktop/owner/ca/import", b);
                    if (r.ok) ShowBannerAsync(L"Ключ подписи CA импортирован", false);
                    return r;
                });
            }, 1);
        }
        return y;
    }

    float RenderOwnerDevices(const JVal& st, float x, float y, float w) {
        y = DrawPillButton(x, y, w, 44.0f, L"+ Добавить устройство (QR / приглашение)…", [this]() {
            ownerInviteKind_ = "device";
            SetScreen(ScreenKind::OwnerInvites);
        }, 1);
        y += 14.0f;

        std::string curDev = st.str("device_id");
        for (const auto& d : st.at("owner").list("devices")) {
            std::string did = d.str("device_id");
            bool isSelf = (did == curDev);
            bool active = d.str("state") == "active";
            FillRound(D2D1::RectF(x, y, x + w, y + 58.0f), 16.0f, HexColor(0x19232F));
            DrawTxt(Utf8ToWide(did) + (isSelf ? L" (этот ПК)" : L""), fmtBodyBold_,
                    D2D1::RectF(x + 16, y + 8, x + w - 110, y + 32), isSelf ? HexColor(0x60E1B8) : HexColor(0xF3F6FA));
            DrawTxt(d.wstr("user_id") + L" · " + (active ? L"Активно" : d.wstr("state")), fmtSmall_,
                    D2D1::RectF(x + 16, y + 32, x + w - 110, y + 52), HexColor(0xA2AFC2));
            if (active && !isSelf) {
                DrawPillButton(x + w - 98, y + 12, 84, 34, L"Отозвать", [this, did]() {
                    std::wstring q = L"Отозвать доступ устройства «" + Utf8ToWide(did) + L"»?";
                    if (MessageBoxW(hwnd_, q.c_str(), L"Отзыв устройства", MB_ICONWARNING | MB_YESNO) == IDYES) {
                        std::string b = "{\"device_id\":\"" + JsonEscape(did) + "\"}";
                        AsyncIpc([this, b]() { return ipc_.Request("POST", "/v1/desktop/owner/device/revoke", b); });
                    }
                }, 2);
            }
            y += 66.0f;
        }
        return y;
    }

    float RenderOwnerUsers(const JVal& st, float x, float y, float w) {
        std::string myUser = st.str("user_id");
        const JVal& ow = st.at("owner");
        const auto& allDevs = ow.list("devices");

        for (const auto& pe : ow.list("pending_enrollments")) {
            if (pe.str("target_user_id") == myUser) continue;
            FillRound(D2D1::RectF(x, y, x + w, y + 112.0f), 16.0f, HexColor(0x19232F));
            DrawTxt(L"Заявка: " + pe.wstr("applicant_id") + L" (" + pe.wstr("target_user_id") + L")",
                    fmtBodyBold_, D2D1::RectF(x + 14, y + 8, x + w - 14, y + 32), HexColor(0xFFCF84));
            DrawTxt(pe.wstr("public_key_fingerprint"), fmtMono_,
                    D2D1::RectF(x + 14, y + 34, x + w - 14, y + 66), HexColor(0x60E1B8));
            std::string eid = pe.str("enrollment_id"), fp = pe.str("public_key_fingerprint");
            DrawPillButton(x + 14, y + 70, 190, 32, L"Подписать и одобрить", [this, eid, fp]() {
                std::string b = "{\"enrollment_id\":\"" + JsonEscape(eid) + "\",\"fingerprint\":\"" + JsonEscape(fp) + "\"}";
                AsyncIpc([this, b]() {
                    auto r = ipc_.Request("POST", "/v1/desktop/owner/enrollment/approve", b);
                    if (r.ok) ShowBannerAsync(L"Заявка подписана и одобрена", false);
                    return r;
                });
            });
            y += 120.0f;
        }

        y = DrawPillButton(x, y, w, 44.0f, L"+ Добавить пользователя…", [this]() {
            std::wstring uid;
            if (PromptTextDialog(hwnd_, L"Новый пользователь", L"Идентификатор пользователя (например: family):", uid) && !uid.empty()) {
                std::string b = "{\"user_id\":\"" + JsonEscape(WideToUtf8(uid)) + "\",\"role\":\"user\",\"enabled\":true,\"create_only\":true}";
                AsyncIpc([this, b]() {
                    auto r = ipc_.Request("POST", "/v1/desktop/owner/user/upsert", b);
                    if (r.ok) ShowBannerAsync(L"Пользователь добавлен (маршруты назначены автоматически)", false);
                    return r;
                });
            }
        }, 1);
        y += 16.0f;

        bool anyOther = false;
        for (const auto& u : ow.list("users")) {
            std::string uid = u.str("user_id");
            if (uid == myUser) continue;
            anyOther = true;
            bool uEnabled = u.boolean("enabled", true);
            std::string uRole = u.str("role", "user");

            std::wstring uHdr = Utf8ToWide(uid) + L" · " + (uRole == "owner" ? L"Владелец" : L"Пользователь") +
                                (uEnabled ? L"" : L" · Отключён");
            DrawTxt(uHdr, fmtSection_, D2D1::RectF(x + 4, y, x + w - 238, y + 24),
                    uEnabled ? HexColor(0xA2AFC2) : HexColor(0xFFCF84));

            DrawPillButton(x + w - 234, y - 2, 108, 28, uEnabled ? L"Отключить" : L"Включить", [this, uid, uRole, uEnabled]() {
                std::string b = "{\"user_id\":\"" + JsonEscape(uid) + "\",\"role\":\"" + JsonEscape(uRole) +
                                "\",\"enabled\":" + (!uEnabled ? "true" : "false") + "}";
                AsyncIpc([this, b, uEnabled]() {
                    auto r = ipc_.Request("POST", "/v1/desktop/owner/user/upsert", b);
                    if (r.ok) ShowBannerAsync(uEnabled ? L"Пользователь отключён" : L"Доступ пользователя включён", false);
                    return r;
                });
            }, uEnabled ? 2 : 1);

            DrawPillButton(x + w - 120, y - 2, 120, 28, L"+ Пригласить", [this, uid]() {
                ownerInviteKind_ = "device";
                ownerInviteUser_ = uid;
                std::string b = "{\"user_id\":\"" + JsonEscape(uid) + "\",\"kind\":\"device\",\"ttl_sec\":900}";
                AsyncIpc([this, b]() {
                    auto r = ipc_.Request("POST", "/v1/desktop/owner/invite/create", b);
                    if (r.ok) createdInvite_ = r.json;
                    return r;
                });
                SetScreen(ScreenKind::OwnerInvites);
            }, 1, !uEnabled);
            y += 30.0f;

            std::vector<JVal> userActiveDevs, userRevokedDevs;
            for (const auto& d : allDevs) {
                if (d.str("user_id") != uid) continue;
                if (d.str("state") == "active") userActiveDevs.push_back(d);
                else userRevokedDevs.push_back(d);
            }
            for (const auto& d : userActiveDevs) {
                std::string did = d.str("device_id");
                FillRound(D2D1::RectF(x, y, x + w, y + 54.0f), 14.0f, HexColor(0x19232F));
                DrawTxt(Utf8ToWide(did), fmtBodyBold_, D2D1::RectF(x + 16, y + 6, x + w - 110, y + 30), HexColor(0xF3F6FA));
                DrawTxt(L"Активно", fmtSmall_,
                        D2D1::RectF(x + 16, y + 29, x + w - 110, y + 48), HexColor(0xA2AFC2));
                DrawPillButton(x + w - 98, y + 10, 84, 34, L"Отозвать", [this, did]() {
                    std::wstring q = L"Отозвать доступ устройства «" + Utf8ToWide(did) + L"»?";
                    if (MessageBoxW(hwnd_, q.c_str(), L"Отзыв устройства", MB_ICONWARNING | MB_YESNO) == IDYES) {
                        std::string b = "{\"device_id\":\"" + JsonEscape(did) + "\"}";
                        AsyncIpc([this, b]() { return ipc_.Request("POST", "/v1/desktop/owner/device/revoke", b); });
                    }
                }, 2);
                y += 60.0f;
            }
            if (userActiveDevs.empty()) {
                FillRound(D2D1::RectF(x, y, x + w, y + 42.0f), 14.0f, HexColor(0x19232F));
                DrawTxt(L"Нет активных устройств", fmtSmall_, D2D1::RectF(x + 16, y, x + w - 16, y + 42), HexColor(0x8392A7));
                y += 50.0f;
            }
            if (!userRevokedDevs.empty()) {
                DrawTxt(L"Отозванные устройства (" + std::to_wstring(userRevokedDevs.size()) + L")", fmtSmall_,
                        D2D1::RectF(x + 6, y, x + w, y + 20), HexColor(0x8392A7));
                y += 24.0f;
                for (const auto& d : userRevokedDevs) {
                    std::string did = d.str("device_id");
                    FillRound(D2D1::RectF(x, y, x + w, y + 54.0f), 14.0f, HexColor(0x19232F));
                    DrawTxt(Utf8ToWide(did), fmtBodyBold_, D2D1::RectF(x + 16, y + 6, x + w - 224, y + 30), HexColor(0xA2AFC2));
                    DrawTxt(L"Доступ отозван", fmtSmall_,
                            D2D1::RectF(x + 16, y + 29, x + w - 224, y + 48), HexColor(0xFFAAA4));
                    DrawPillButton(x + w - 216, y + 10, 122, 34, L"Переподключить", [this, uid, did]() {
                        ownerInviteKind_ = "device";
                        ownerInviteUser_ = uid;
                        std::string b = "{\"user_id\":\"" + JsonEscape(uid) + "\",\"device_id\":\"" + JsonEscape(did) + "\",\"kind\":\"device\",\"ttl_sec\":900}";
                        AsyncIpc([this, b]() {
                            auto r = ipc_.Request("POST", "/v1/desktop/owner/invite/create", b);
                            if (r.ok) createdInvite_ = r.json;
                            return r;
                        });
                        SetScreen(ScreenKind::OwnerInvites);
                    }, 1);
                    DrawPillButton(x + w - 88, y + 10, 76, 34, L"Удалить", [this, did]() {
                        std::wstring q = L"Удалить отозванное устройство «" + Utf8ToWide(did) + L"» из списка?";
                        if (MessageBoxW(hwnd_, q.c_str(), L"Удаление устройства", MB_ICONQUESTION | MB_YESNO) == IDYES) {
                            std::string b = "{\"device_id\":\"" + JsonEscape(did) + "\"}";
                            AsyncIpc([this, b]() { return ipc_.Request("POST", "/v1/desktop/device/delete", b); });
                        }
                    }, 2);
                    y += 60.0f;
                }
            }
            y += 6.0f;
        }
        if (!anyOther) {
            DrawTxt(L"Других пользователей пока нет. Свои устройства управляются на вкладке «Устройства».",
                    fmtSmall_, D2D1::RectF(x + 6, y, x + w - 6, y + 44), HexColor(0x8392A7));
            y += 48.0f;
        }
        return y;
    }

    float RenderOwnerInvites(const JVal& st, float x, float y, float w) {
        if (ownerInviteUser_.empty()) ownerInviteUser_ = st.str("user_id", "owner");
        const auto& pend = st.at("owner").list("pending_enrollments");
        for (const auto& pe : pend) {
            FillRound(D2D1::RectF(x, y, x + w, y + 112.0f), 16.0f, HexColor(0x19232F));
            DrawTxt(L"Заявка: " + pe.wstr("applicant_id") + L" (" + pe.wstr("kind") + L" → " + pe.wstr("target_user_id") + L")",
                    fmtBodyBold_, D2D1::RectF(x + 14, y + 8, x + w - 14, y + 32), HexColor(0xFFCF84));
            DrawTxt(pe.wstr("public_key_fingerprint"), fmtMono_,
                    D2D1::RectF(x + 14, y + 34, x + w - 14, y + 66), HexColor(0x60E1B8));
            std::string eid = pe.str("enrollment_id"), fp = pe.str("public_key_fingerprint");
            DrawPillButton(x + 14, y + 70, 190, 32, L"Подписать и одобрить", [this, eid, fp]() {
                std::string b = "{\"enrollment_id\":\"" + JsonEscape(eid) + "\",\"fingerprint\":\"" + JsonEscape(fp) + "\"}";
                AsyncIpc([this, b]() {
                    auto r = ipc_.Request("POST", "/v1/desktop/owner/enrollment/approve", b);
                    if (r.ok) ShowBannerAsync(L"Заявка подписана и одобрена", false);
                    return r;
                });
            });
            y += 120.0f;
        }

        // Create invite controls
        y = DrawActionRow(x, y, w, std::wstring(L"Тип: ") + (ownerInviteKind_ == "device" ? L"Устройство (телефон / ПК)" : L"Серверная нода"), false, [this]() {
            ownerInviteKind_ = (ownerInviteKind_ == "device") ? "node" : "device";
            InvalidateRect(hwnd_, nullptr, FALSE);
        });
        if (ownerInviteKind_ == "device") {
            y = DrawActionRow(x, y, w, L"Пользователь: " + Utf8ToWide(ownerInviteUser_) + L"  ✎", false, [this]() {
                std::wstring u = Utf8ToWide(ownerInviteUser_);
                if (PromptTextDialog(hwnd_, L"Пользователь приглашения", L"Для кого создаётся устройство:", u) && !u.empty()) {
                    ownerInviteUser_ = WideToUtf8(u);
                    InvalidateRect(hwnd_, nullptr, FALSE);
                }
            });
        }
        y = DrawPillButton(x, y, w, 46.0f, L"Создать приглашение и QR-код", [this]() {
            std::string b = "{\"user_id\":\"" + JsonEscape(ownerInviteUser_) +
                            "\",\"kind\":\"" + JsonEscape(ownerInviteKind_) +
                            "\",\"ttl_sec\":" + std::to_string(ownerInviteTtl_) + "}";
            AsyncIpc([this, b]() {
                auto r = ipc_.Request("POST", "/v1/desktop/owner/invite/create", b);
                if (r.ok) createdInvite_ = r.json;
                return r;
            });
        });
        y += 14.0f;

        // Crisp Direct2D Vector QR Code rendering!
        if (!createdInvite_.isNull()) {
            const auto& qrRows = createdInvite_.list("qr_rows");
            std::wstring uri = createdInvite_.wstr("invite_uri");
            if (!qrRows.empty()) {
                int n = static_cast<int>(qrRows.size());
                int quiet = 4;
                float mod = std::floor(220.0f / (n + quiet * 2));
                if (mod < 2.0f) mod = 2.0f;
                float boxSz = mod * (n + quiet * 2);
                float qx = x + (w - boxSz) * 0.5f;
                FillRound(D2D1::RectF(qx, y, qx + boxSz, y + boxSz), 12.0f, HexColor(0xFFFFFF));
                brush_->SetColor(HexColor(0x000000));
                for (int r = 0; r < n; ++r) {
                    const std::string& rowStr = qrRows[static_cast<size_t>(r)].s;
                    for (int c = 0; c < static_cast<int>(rowStr.size()); ++c) {
                        if (rowStr[static_cast<size_t>(c)] == '1') {
                            float mx = qx + (quiet + c) * mod;
                            float my = y + (quiet + r) * mod;
                            rt_->FillRectangle(D2D1::RectF(mx, my, mx + mod + 0.25f, my + mod + 0.25f), brush_);
                        }
                    }
                }
                y += boxSz + 10.0f;
                DrawTxt(L"Наведите камеру в WireTire на Android", fmtSmall_,
                        D2D1::RectF(x, y, x + w, y + 20), HexColor(0xA2AFC2), DWRITE_TEXT_ALIGNMENT_CENTER);
                y += 28.0f;
            }
            y = DrawPillButton(x, y, w, 42.0f, L"Скопировать код приглашения", [this, uri]() {
                CopyTextToClipboard(hwnd_, uri);
                ShowBanner(L"Код приглашения скопирован в буфер обмена");
            }, 1);
        }
        return y;
    }

    float RenderOwnerGrants(const JVal& st, float x, float y, float w) {
        const JVal& ow = st.at("owner");
        const auto& grants = ow.list("grants");
        bool anyNonOwner = false;
        for (const auto& u : ow.list("users")) {
            if (u.str("role") == "owner") continue;
            anyNonOwner = true;
            std::string uid = u.str("user_id");
            DrawTxt(Utf8ToWide(uid), fmtSection_, D2D1::RectF(x + 4, y, x + w, y + 20), HexColor(0x8392A7));
            y += 24.0f;
            for (const auto& r : st.list("routes")) {
                std::string rid = r.str("route_id");
                bool has = false;
                for (const auto& g : grants) {
                    if (g.str("principal_id") == uid && g.str("route_id") == rid) { has = true; break; }
                }
                FillRound(D2D1::RectF(x, y, x + w, y + 48.0f), 14.0f, HexColor(0x19232F));
                DrawTxt(Utf8ToWide(r.str("name", rid)), fmtBody_, D2D1::RectF(x + 16, y, x + w - 80, y + 48), HexColor(0xF3F6FA));
                DrawSwitch(x + w - 16.0f, y + 24.0f, has, false, [this, uid, rid, has]() {
                    std::string b = "{\"user_id\":\"" + JsonEscape(uid) + "\",\"route_id\":\"" + JsonEscape(rid) +
                                    "\",\"granted\":" + (!has ? "true" : "false") + "}";
                    AsyncIpc([this, b]() { return ipc_.Request("POST", "/v1/desktop/owner/grant/set", b); });
                });
                y += 54.0f;
            }
        }
        if (!anyNonOwner) {
            DrawTxt(L"Добавьте обычного пользователя в разделе «Пользователи», чтобы назначать ему маршруты.",
                    fmtSmall_, D2D1::RectF(x + 8, y, x + w - 8, y + 48), HexColor(0xA2AFC2));
            y += 54.0f;
        }
        return y;
    }

    float RenderOwnerDiag(const JVal& st, float x, float y, float w) {
        for (const auto& o : st.list("observations")) {
            if (o.str("channel") != "udp") continue;
            FillRound(D2D1::RectF(x, y, x + w, y + 44.0f), 12.0f, HexColor(0x19232F));
            DrawTxt(Utf8ToWide(NodeLabel(st, o.str("source"))) + L" → " + Utf8ToWide(NodeLabel(st, o.str("destination"))),
                    fmtBody_, D2D1::RectF(x + 16, y, x + w - 140, y + 44), HexColor(0xF3F6FA));
            std::string ores = o.str("result");
            bool ok = (ores == "available" || ores == "ok");
            wchar_t rtt[64];
            swprintf(rtt, 64, L"%ls · %.1f мс", Utf8ToWide(ok ? "Доступно" : ores).c_str(), o.f64("rtt_ms"));
            DrawTxt(rtt, fmtMono_, D2D1::RectF(x + w - 160, y + 12, x + w - 16, y + 36),
                    ok ? HexColor(0x60E1B8) : HexColor(0xFFAAA4), DWRITE_TEXT_ALIGNMENT_TRAILING);
            y += 50.0f;
        }
        return y;
    }

    // 6. Enrollment Screen (Two-step invite verification matching Android & macOS)
    float RenderEnrollment(const JVal& st, float x, float y, float w) {
        DrawBrandIcon(x + w * 0.5f, y + 36.0f, 60.0f);
        y += 78.0f;
        DrawTxt(L"WireTire", fmtTitle_, D2D1::RectF(x, y, x + w, y + 32), HexColor(0xF3F6FA), DWRITE_TEXT_ALIGNMENT_CENTER);
        y += 34.0f;

        if (!bannerMsg_.empty() && GetTickCount64() < bannerUntilTick_) {
            float bh = std::min(220.0f, MeasureTxtHeight(bannerMsg_, fmtSmall_, w - 24.0f, 38.0f));
            D2D1_RECT_F brc = D2D1::RectF(x, y, x + w, y + bh);
            FillRound(brc, 11.0f, bannerIsErr_ ? HexColor(0xFFAAA4, 0.15f) : HexColor(0x60E1B8, 0.15f));
            DrawTxt(bannerMsg_, fmtSmall_, D2D1::RectF(x + 12, y + 7, x + w - 12, y + bh - 7),
                    bannerIsErr_ ? HexColor(0xFFAAA4) : HexColor(0x60E1B8),
                    DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
            std::wstring copyErr = bannerMsg_;
            AddHit(brc, [this, copyErr]() { CopyTextToClipboard(hwnd_, copyErr); });
            y += bh + 8.0f;
        }

        const JVal& pend = st.at("pending_enrollment");
        if (pend.isObj()) {
            DrawTxt(L"Ожидается одобрение владельцем сети", fmtSmall_,
                    D2D1::RectF(x, y, x + w, y + 22), HexColor(0xA2AFC2), DWRITE_TEXT_ALIGNMENT_CENTER);
            y += 30.0f;
            FillRound(D2D1::RectF(x, y, x + w, y + 148.0f), 18.0f, HexColor(0x19232F));
            DrawTxt(L"Сеть: " + pend.wstr("network_id") + L" · " + pend.wstr("endpoint"), fmtBody_,
                    D2D1::RectF(x + 16, y + 12, x + w - 16, y + 38), HexColor(0xF3F6FA));
            DrawTxt(L"Устройство: " + pend.wstr("device_id"), fmtBodyBold_,
                    D2D1::RectF(x + 16, y + 40, x + w - 16, y + 66), HexColor(0x69D4FF));
            DrawTxt(pend.wstr("public_key_fingerprint"), fmtMono_,
                    D2D1::RectF(x + 16, y + 72, x + w - 16, y + 138), HexColor(0x60E1B8),
                    DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
            y += 162.0f;
            return DrawPillButton(x, y, w, 48.0f, L"Проверить одобрение", [this]() {
                AsyncIpc([this]() {
                    auto r = ipc_.Request("POST", "/v1/desktop/enroll/complete", "{}");
                    if (r.ok && r.json.str("status") == "approved") ShowBannerAsync(L"Устройство подключено к сети", false);
                    else if (r.ok) ShowBannerAsync(L"Заявка пока ожидает подтверждения владельцем", false);
                    return r;
                });
            });
        }

        if (invitePreview_.isNull()) {
            DrawTxt(L"Подключение компьютера к частной сети", fmtSmall_,
                    D2D1::RectF(x, y, x + w, y + 22), HexColor(0xA2AFC2), DWRITE_TEXT_ALIGNMENT_CENTER);
            y += 32.0f;

            D2D1_RECT_F box = D2D1::RectF(x, y, x + w, y + 68.0f);
            FillRound(box, 16.0f, HexColor(0x19232F));
            StrokeRound(box, 16.0f, HexColor(0x2B3543));
            std::wstring shown = inviteInput_.empty()
                ? L"Нажмите, чтобы вставить код wiretire-invite://…"
                : Utf8ToWide(inviteInput_.substr(0, 64) + (inviteInput_.size() > 64 ? "…" : ""));
            DrawTxt(shown, fmtMono_, D2D1::RectF(x + 16, y + 12, x + w - 16, y + 58),
                    inviteInput_.empty() ? HexColor(0x8392A7) : HexColor(0xF3F6FA));
            AddHit(box, [this]() {
                std::wstring val = inviteInput_.empty() ? ReadTextFromClipboard(hwnd_) : Utf8ToWide(inviteInput_);
                if (PromptTextDialog(hwnd_, L"Код приглашения", L"Вставьте одноразовый код приглашения:", val)) {
                    inviteInput_ = WideToUtf8(val);
                    InvalidateRect(hwnd_, nullptr, FALSE);
                }
            });
            y += 80.0f;

            y = DrawPillButton(x, y, w, 44.0f, L"Вставить из буфера обмена", [this]() {
                std::wstring clip = ReadTextFromClipboard(hwnd_);
                if (clip.empty()) { ShowBanner(L"Буфер обмена пуст", true); return; }
                inviteInput_ = WideToUtf8(clip);
                InvalidateRect(hwnd_, nullptr, FALSE);
            }, 1);
            y += 12.0f;

            return DrawPillButton(x, y, w, 48.0f, L"Проверить приглашение", [this]() {
                std::string body = "{\"invite_uri\":\"" + JsonEscape(inviteInput_) + "\"}";
                AsyncIpc([this, body]() {
                    auto r = ipc_.Request("POST", "/v1/desktop/enroll/preview", body);
                    if (r.ok) {
                        invitePreview_ = r.json;
                        std::string suggested = r.json.str("target_device_id");
                        if (!suggested.empty()) enrollDeviceName_ = suggested;
                        fpConfirmed_ = false;
                    }
                    return r;
                });
            }, 0, inviteInput_.empty());
        }

        // Step 2: Fingerprint confirmation
        FillRound(D2D1::RectF(x, y, x + w, y + 216.0f), 18.0f, HexColor(0x19232F));
        std::wstring epLabel = invitePreview_.wstr("endpoint");
        size_t epCount = invitePreview_.list("endpoints").size();
        if (epCount > 1) {
            epLabel += L" +" + std::to_wstring(epCount - 1);
        }
        DrawTxt(L"Сеть: " + invitePreview_.wstr("network_id") + L" (" + epLabel + L")",
                fmtBodyBold_, D2D1::RectF(x + 16, y + 12, x + w - 90, y + 38), HexColor(0xF3F6FA));
        D2D1_RECT_F chg = D2D1::RectF(x + w - 92, y + 12, x + w - 14, y + 38);
        DrawTxt(L"Изменить", fmtSmall_, chg, HexColor(0x69D4FF), DWRITE_TEXT_ALIGNMENT_TRAILING);
        AddHit(chg, [this]() { invitePreview_ = JVal{}; fpConfirmed_ = false; InvalidateRect(hwnd_, nullptr, FALSE); });

        DrawTxt(L"Пользователь: " + invitePreview_.wstr("target_user_id"), fmtSmall_,
                D2D1::RectF(x + 16, y + 38, x + w - 16, y + 58), HexColor(0xA2AFC2));
        FillRound(D2D1::RectF(x + 14, y + 64, x + w - 14, y + 124), 10.0f, HexColor(0x111B27));
        DrawTxt(invitePreview_.wstr("server_fingerprint"), fmtMono_,
                D2D1::RectF(x + 22, y + 70, x + w - 22, y + 120), HexColor(0x60E1B8),
                DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR);

        DrawTxt(L"Подтверждаю отпечаток сервера этой сети", fmtSmall_,
                D2D1::RectF(x + 16, y + 132, x + w - 76, y + 164), HexColor(0xF3F6FA));
        DrawSwitch(x + w - 16, y + 148, fpConfirmed_, false, [this]() {
            fpConfirmed_ = !fpConfirmed_;
            InvalidateRect(hwnd_, nullptr, FALSE);
        }, true);

        D2D1_RECT_F devBtn = D2D1::RectF(x + 14, y + 170, x + w - 14, y + 204);
        FillRound(devBtn, 9.0f, HexColor(0x111B27));
        DrawTxt(L"Имя ПК: " + Utf8ToWide(enrollDeviceName_) + L"  ✎", fmtBody_,
                D2D1::RectF(x + 24, y + 170, x + w - 24, y + 204), HexColor(0xF3F6FA));
        AddHit(devBtn, [this]() {
            std::wstring d = Utf8ToWide(enrollDeviceName_);
            if (PromptTextDialog(hwnd_, L"Имя компьютера", L"Идентификатор этого ПК в сети:", d) && !d.empty()) {
                enrollDeviceName_ = WideToUtf8(d);
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
        });
        y += 230.0f;

        return DrawPillButton(x, y, w, 48.0f, L"Подключить устройство", [this]() {
            std::string b = "{\"invite_uri\":\"" + JsonEscape(inviteInput_) +
                            "\",\"device_id\":\"" + JsonEscape(enrollDeviceName_) + "\"}";
            AsyncIpc([this, b]() {
                auto r = ipc_.Request("POST", "/v1/desktop/enroll/submit", b);
                if (r.ok) { invitePreview_ = JVal{}; fpConfirmed_ = false; }
                return r;
            });
        }, 0, !fpConfirmed_);
    }

    // --- Win32 WndProc ---

    static LRESULT CALLBACK StaticWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
        WireTireWinApp* self = nullptr;
        if (msg == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            self = static_cast<WireTireWinApp*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
            self->hwnd_ = hwnd;
        } else {
            self = reinterpret_cast<WireTireWinApp*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        }
        return self ? self->WndProc(hwnd, msg, wParam, lParam) : DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    LRESULT WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
        switch (msg) {
            case WM_CLOSE:
                if (!noTray_) {
                    ShowWindow(hwnd, SW_HIDE);
                    return 0;
                }
                DestroyWindow(hwnd);
                return 0;

            case WM_DESTROY:
                PostQuitMessage(0);
                return 0;

            case WM_SIZE:
                if (rt_) {
                    rt_->Resize(D2D1::SizeU(LOWORD(lParam), HIWORD(lParam)));
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
                return 0;

            case WM_DPICHANGED: {
                UINT newDpi = HIWORD(wParam);
                if (rt_) rt_->SetDpi(static_cast<FLOAT>(newDpi), static_cast<FLOAT>(newDpi));
                auto* rc = reinterpret_cast<RECT*>(lParam);
                SetWindowPos(hwnd, nullptr, rc->left, rc->top, rc->right - rc->left, rc->bottom - rc->top,
                             SWP_NOZORDER | SWP_NOACTIVATE);
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }

            case WM_GETMINMAXINFO: {
                float s = WindowDpiScale();
                auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
                mmi->ptMinTrackSize.x = static_cast<LONG>(410 * s);
                mmi->ptMinTrackSize.y = static_cast<LONG>(520 * s);
                return 0;
            }

            case WM_PAINT: {
                PAINTSTRUCT ps;
                BeginPaint(hwnd, &ps);
                Render();
                EndPaint(hwnd, &ps);
                return 0;
            }

            case WM_ERASEBKGND:
                return 1;

            case WM_MOUSEMOVE: {
                float s = WindowDpiScale();
                mouseDip_.x = static_cast<LONG>(GET_X_LPARAM(lParam) / s);
                mouseDip_.y = static_cast<LONG>(GET_Y_LPARAM(lParam) / s);
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }

            case WM_LBUTTONUP: {
                float s = WindowDpiScale();
                float mx = GET_X_LPARAM(lParam) / s;
                float my = GET_Y_LPARAM(lParam) / s;
                for (auto it = hits_.rbegin(); it != hits_.rend(); ++it) {
                    if (mx >= it->rect.left && mx <= it->rect.right && my >= it->rect.top && my <= it->rect.bottom) {
                        if (it->onClick) it->onClick();
                        break;
                    }
                }
                return 0;
            }

            case WM_RBUTTONUP: {
                float s = WindowDpiScale();
                float mx = GET_X_LPARAM(lParam) / s;
                float my = GET_Y_LPARAM(lParam) / s;
                POINT screenPt = {GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
                ClientToScreen(hwnd, &screenPt);
                for (auto it = hits_.rbegin(); it != hits_.rend(); ++it) {
                    if (mx >= it->rect.left && mx <= it->rect.right && my >= it->rect.top && my <= it->rect.bottom) {
                        if (it->onRightClick) it->onRightClick(screenPt);
                        break;
                    }
                }
                return 0;
            }

            case WM_MOUSEWHEEL: {
                short delta = GET_WHEEL_DELTA_WPARAM(wParam);
                RECT rc = {};
                GetClientRect(hwnd, &rc);
                float viewH = (rc.bottom - rc.top) / WindowDpiScale();
                float maxScroll = std::max(0.0f, contentHeight_ - viewH);
                scrollY_ = std::clamp(scrollY_ - (delta / 120.0f) * 44.0f, 0.0f, maxScroll);
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }

            case WM_TIMER:
                StartPollingThread();
                return 0;

            case WM_WT_STATE_SYNC: {
                JVal st = SnapshotState();
                UpdateTrayIcon(st);
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }

            case WM_WT_BANNER: {
                auto* strPtr = reinterpret_cast<std::wstring*>(lParam);
                if (strPtr) {
                    ShowBanner(*strPtr, wParam != 0);
                    delete strPtr;
                }
                return 0;
            }

            case WM_WT_OPEN_IPC: {
                if (wParam == 2) OpenMainWindow("settings");
                else if (wParam == 3) OpenMainWindow("network");
                else OpenMainWindow("routes");
                return 0;
            }

            case WM_WT_TRAY:
                if (LOWORD(lParam) == WM_LBUTTONDBLCLK || LOWORD(lParam) == WM_LBUTTONUP) {
                    OpenMainWindow("routes");
                    return 0;
                }
                if (LOWORD(lParam) == WM_RBUTTONUP || LOWORD(lParam) == WM_CONTEXTMENU) {
                    ShowTrayPopupMenu();
                    return 0;
                }
                return 0;

            case WM_COMMAND:
                HandleTrayCommand(LOWORD(wParam));
                return 0;
        }
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
};

} // namespace wt

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    std::wstring explicitPipe;
    std::string openTarget;
    bool noTray = false;
    bool quitExisting = false;

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--socket" && i + 1 < argc) {
            explicitPipe = argv[++i];
        } else if (a == L"--open" && i + 1 < argc) {
            openTarget = wt::WideToUtf8(argv[++i]);
        } else if (a == L"--no-tray") {
            noTray = true;
        } else if (a == L"--quit") {
            quitExisting = true;
        } else if (a == L"--version") {
            LocalFree(argv);
            return 0;
        }
    }
    if (argv) LocalFree(argv);

    if (quitExisting) {
        if (HWND existing = FindWindowW(L"WireTireNativeWindowClass", nullptr)) {
            PostMessageW(existing, WM_COMMAND, wt::CMD_TRAY_QUIT, 0);
        }
        return 0;
    }

    // Single-instance check: if tray is already running, forward open request to existing native window!
    if (!noTray) {
        if (HWND existing = FindWindowW(L"WireTireNativeWindowClass", nullptr)) {
            WPARAM code = 1;
            if (openTarget == "settings" || openTarget == "device") code = 2;
            else if (openTarget == "network") code = 3;
            PostMessageW(existing, wt::WM_WT_OPEN_IPC, code, 0);
            return 0;
        }
    }

    wt::WireTireWinApp app(hInstance, explicitPipe, openTarget, noTray);
    return app.Run();
}
