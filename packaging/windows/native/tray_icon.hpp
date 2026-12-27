#pragma once

#include <windows.h>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace wt {

enum class TrayVisualState {
    Standard = 0,          // No OS-wide System VPN active (all off, or only SOCKS5 tunnels active) -> monochrome W
    SystemVpnActive = 1,   // OS-wide System VPN connected -> mint-emerald rounded badge with dark W
    SystemVpnTransition = 2 // OS-wide System VPN connecting/retrying -> amber rounded badge with dark W
};

inline bool IsWindowsTaskbarLightTheme() {
    HKEY hKey = nullptr;
    DWORD val = 0;
    DWORD sz = sizeof(val);
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
                      L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                      0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegQueryValueExW(hKey, L"SystemUsesLightTheme", nullptr, nullptr, reinterpret_cast<LPBYTE>(&val), &sz);
        RegCloseKey(hKey);
    }
    return val != 0;
}

inline double DistToSegment(double px, double py, double ax, double ay, double bx, double by) {
    double vx = bx - ax, vy = by - ay;
    double wx = px - ax, wy = py - ay;
    double len2 = vx * vx + vy * vy;
    double t = 0.0;
    if (len2 > 1e-9) {
        t = std::clamp((wx * vx + wy * vy) / len2, 0.0, 1.0);
    }
    return std::hypot(px - (ax + t * vx), py - (ay + t * vy));
}

inline double DistToTrayWGlyph24(double x, double y) {
    static const double pts[5][2] = {
        {3.5, 7.5}, {7.6, 17.5}, {12.0, 10.2}, {16.4, 17.5}, {20.5, 7.5}
    };
    double best = 1e9;
    for (int i = 0; i < 4; ++i) {
        double d = DistToSegment(x, y, pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1]);
        if (d < best) best = d;
    }
    double dEntry = std::hypot(x - 3.5, y - 7.5) - (2.0 - 1.15);
    double dExit = std::hypot(x - 20.5, y - 7.5) - (2.2 - 1.15);
    return std::min({best, dEntry, dExit});
}

/// Renders a crisp 4x4 supersampled 32-bit ARGB Win32 HICON matching macOS tray behavior:
/// - Standard: monochrome template-like W glyph adapting to Windows 11 Light/Dark taskbar
/// - SystemVpnActive: mint-emerald rounded badge (#35D8A6) with dark #07131D W glyph inside
/// - SystemVpnTransition: amber rounded badge (#F5B955) with dark #07131D W glyph inside
inline HICON CreateTrayStateIcon(TrayVisualState state, int sizePx = 0) {
    if (sizePx <= 0) {
        sizePx = GetSystemMetrics(SM_CXSMICON);
        if (sizePx < 16) sizePx = 16;
    }
    const bool lightTaskbar = IsWindowsTaskbarLightTheme();
    const int samples = 4;
    const double invS2 = 1.0 / (samples * samples);

    const int andStride = ((sizePx + 31) / 32) * 4;
    const int xorBytes = sizePx * sizePx * 4;
    const int andBytes = andStride * sizePx;
    std::vector<uint8_t> dib(40 + xorBytes + andBytes, 0);

    // BITMAPINFOHEADER
    auto put32 = [&](size_t off, uint32_t v) { std::memcpy(&dib[off], &v, 4); };
    auto put16 = [&](size_t off, uint16_t v) { std::memcpy(&dib[off], &v, 2); };
    put32(0, 40);
    put32(4, static_cast<uint32_t>(sizePx));
    put32(8, static_cast<uint32_t>(sizePx * 2));
    put16(12, 1);
    put16(14, 32);
    put32(16, 0);
    put32(20, static_cast<uint32_t>(xorBytes + andBytes));

    for (int py = 0; py < sizePx; ++py) {
        for (int px = 0; px < sizePx; ++px) {
            double sumR = 0, sumG = 0, sumB = 0, sumA = 0;
            for (int sy = 0; sy < samples; ++sy) {
                double ny = (py + (sy + 0.5) / samples) / sizePx; // 0..1
                for (int sx = 0; sx < samples; ++sx) {
                    double nx = (px + (sx + 0.5) / samples) / sizePx; // 0..1
                    double r = 0, g = 0, b = 0, a = 0;

                    if (state == TrayVisualState::Standard) {
                        double gx = nx * 24.0;
                        double gy = ny * 24.0;
                        bool hit = DistToTrayWGlyph24(gx, gy) <= 1.18 ||
                                   std::hypot(gx - 3.5, gy - 7.5) <= 2.05 ||
                                   std::hypot(gx - 20.5, gy - 7.5) <= 2.25;
                        if (hit) {
                            a = 1.0;
                            if (lightTaskbar) {
                                r = 0x14 / 255.0; g = 0x1C / 255.0; b = 0x26 / 255.0;
                            } else {
                                r = 0xF3 / 255.0; g = 0xF6 / 255.0; b = 0xFA / 255.0;
                            }
                        }
                    } else {
                        // Rounded square/capsule badge in 24x24 space: center (12,12), half-size (11.2, 9.2), corner radius 4.8
                        double cx = nx * 24.0, cy = ny * 24.0;
                        double qx = std::max(std::abs(cx - 12.0) - (11.4 - 4.6), 0.0);
                        double qy = std::max(std::abs(cy - 12.0) - (9.4 - 4.6), 0.0);
                        if (std::hypot(qx, qy) <= 4.6) {
                            a = 1.0;
                            if (state == TrayVisualState::SystemVpnActive) {
                                r = 0x35 / 255.0; g = 0xD8 / 255.0; b = 0xA6 / 255.0;
                            } else {
                                r = 0xF5 / 255.0; g = 0xB9 / 255.0; b = 0x55 / 255.0;
                            }
                            // Inner W scaled inside badge
                            double gx = (cx - 12.0) * 1.28 + 12.0;
                            double gy = (cy - 12.2) * 1.28 + 12.0;
                            bool hit = DistToTrayWGlyph24(gx, gy) <= 1.22 ||
                                       std::hypot(gx - 3.5, gy - 7.5) <= 2.05 ||
                                       std::hypot(gx - 20.5, gy - 7.5) <= 2.25;
                            if (hit) {
                                r = 0x07 / 255.0; g = 0x13 / 255.0; b = 0x1D / 255.0;
                            }
                        }
                    }
                    sumR += r * a;
                    sumG += g * a;
                    sumB += b * a;
                    sumA += a;
                }
            }

            double avgA = std::clamp(sumA * invS2, 0.0, 1.0);
            uint8_t outA = static_cast<uint8_t>(std::round(avgA * 255.0));
            uint8_t outR = 0, outG = 0, outB = 0;
            if (avgA > 1e-6) {
                outR = static_cast<uint8_t>(std::round(std::clamp((sumR * invS2) / avgA, 0.0, 1.0) * 255.0));
                outG = static_cast<uint8_t>(std::round(std::clamp((sumG * invS2) / avgA, 0.0, 1.0) * 255.0));
                outB = static_cast<uint8_t>(std::round(std::clamp((sumB * invS2) / avgA, 0.0, 1.0) * 255.0));
            }
            int dstRow = sizePx - 1 - py; // bottom-up DIB
            size_t p = 40 + (dstRow * sizePx + px) * 4;
            dib[p + 0] = outB;
            dib[p + 1] = outG;
            dib[p + 2] = outR;
            dib[p + 3] = outA;
            if (outA == 0) {
                size_t andOff = 40 + xorBytes + dstRow * andStride + (px / 8);
                dib[andOff] |= static_cast<uint8_t>(1u << (7 - (px % 8)));
            }
        }
    }

    return CreateIconFromResourceEx(dib.data(), static_cast<DWORD>(dib.size()), TRUE, 0x00030000, sizePx, sizePx, 0);
}

// --- Native Win32 Clipboard & Modal Input Dialog Helpers ---

inline void CopyTextToClipboard(HWND hwnd, const std::wstring& text) {
    if (!OpenClipboard(hwnd)) return;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hMem) {
        void* ptr = GlobalLock(hMem);
        if (ptr) {
            std::memcpy(ptr, text.c_str(), bytes);
            GlobalUnlock(hMem);
            SetClipboardData(CF_UNICODETEXT, hMem);
        } else {
            GlobalFree(hMem);
        }
    }
    CloseClipboard();
}

inline std::wstring ReadTextFromClipboard(HWND hwnd) {
    std::wstring out;
    if (!IsClipboardFormatAvailable(CF_UNICODETEXT)) return out;
    if (!OpenClipboard(hwnd)) return out;
    HANDLE hData = GetClipboardData(CF_UNICODETEXT);
    if (hData) {
        const wchar_t* ptr = static_cast<const wchar_t*>(GlobalLock(hData));
        if (ptr) {
            out = ptr;
            GlobalUnlock(hData);
        }
    }
    CloseClipboard();
    return out;
}

struct InputPromptCtx {
    std::wstring title;
    std::wstring label;
    std::wstring value;
    bool password = false;
    bool accepted = false;
};

inline INT_PTR CALLBACK InputPromptDlgProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_INITDIALOG) {
        SetWindowLongPtrW(hDlg, GWLP_USERDATA, lParam);
        auto* ctx = reinterpret_cast<InputPromptCtx*>(lParam);
        SetWindowTextW(hDlg, ctx->title.c_str());
        SetDlgItemTextW(hDlg, 101, ctx->label.c_str());
        SetDlgItemTextW(hDlg, 102, ctx->value.c_str());
        SendDlgItemMessageW(hDlg, 102, EM_SETSEL, 0, -1);
        SetFocus(GetDlgItem(hDlg, 102));
        return FALSE;
    }
    if (msg == WM_COMMAND) {
        auto* ctx = reinterpret_cast<InputPromptCtx*>(GetWindowLongPtrW(hDlg, GWLP_USERDATA));
        WORD id = LOWORD(wParam);
        if (id == IDOK) {
            if (ctx) {
                int len = GetWindowTextLengthW(GetDlgItem(hDlg, 102));
                std::wstring buf(static_cast<size_t>(std::max(0, len)) + 1, L'\0');
                if (len > 0) {
                    GetDlgItemTextW(hDlg, 102, buf.data(), len + 1);
                    buf.resize(static_cast<size_t>(len));
                } else {
                    buf.clear();
                }
                ctx->value = buf;
                ctx->accepted = true;
            }
            EndDialog(hDlg, IDOK);
            return TRUE;
        }
        if (id == IDCANCEL) {
            EndDialog(hDlg, IDCANCEL);
            return TRUE;
        }
        if (id == 103) { // Paste button
            std::wstring clip = ReadTextFromClipboard(hDlg);
            if (!clip.empty()) {
                SetDlgItemTextW(hDlg, 102, clip.c_str());
            }
            return TRUE;
        }
    }
    return FALSE;
}

/// Shows a native Win32 modal input dialog built cleanly in memory (no external .rc dialog needed).
inline bool PromptTextDialog(HWND parent, const std::wstring& title, const std::wstring& label,
                             std::wstring& ioValue, bool isPassword = false) {
    std::vector<uint8_t> buf;
    buf.reserve(1024);
    auto align4 = [&]() { while (buf.size() % 4 != 0) buf.push_back(0); };
    auto push16 = [&](uint16_t v) { buf.push_back(v & 0xFF); buf.push_back((v >> 8) & 0xFF); };
    auto push32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) buf.push_back((v >> (i * 8)) & 0xFF); };
    auto pushWStr = [&](const wchar_t* s) {
        while (*s) { push16(static_cast<uint16_t>(*s++)); }
        push16(0);
    };

    // DLGTEMPLATE header
    DWORD style = DS_MODALFRAME | DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_SETFONT;
    push32(style);
    push32(0); // dwExtendedStyle
    push16(5); // cdit = 5 controls (label, edit, paste, ok, cancel)
    push16(0); push16(0); push16(248); push16(88);
    push16(0); // menu
    push16(0); // window class
    pushWStr(L"WireTire");
    push16(9); // font point size
    pushWStr(L"Segoe UI");

    auto addItem = [&](DWORD itemStyle, short x, short y, short cx, short cy, WORD id, WORD clsAtom, const wchar_t* txt) {
        align4();
        push32(itemStyle | WS_CHILD | WS_VISIBLE);
        push32(0);
        push16(static_cast<uint16_t>(x));
        push16(static_cast<uint16_t>(y));
        push16(static_cast<uint16_t>(cx));
        push16(static_cast<uint16_t>(cy));
        push16(id);
        push16(0xFFFF); push16(clsAtom);
        pushWStr(txt);
        push16(0);
    };

    addItem(0, 10, 8, 228, 18, 101, 0x0082 /*STATIC*/, L"");
    DWORD editStyle = WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL | (isPassword ? ES_PASSWORD : 0);
    addItem(editStyle, 10, 29, 228, 16, 102, 0x0081 /*EDIT*/, L"");
    addItem(WS_TABSTOP | BS_PUSHBUTTON, 10, 56, 66, 18, 103, 0x0080 /*BUTTON*/, L"Вставить");
    addItem(WS_TABSTOP | BS_DEFPUSHBUTTON, 128, 56, 52, 18, IDOK, 0x0080 /*BUTTON*/, L"ОК");
    addItem(WS_TABSTOP | BS_PUSHBUTTON, 186, 56, 52, 18, IDCANCEL, 0x0080 /*BUTTON*/, L"Отмена");

    InputPromptCtx ctx{title, label, ioValue, isPassword, false};
    DialogBoxIndirectParamW(GetModuleHandleW(nullptr),
                            reinterpret_cast<LPCDLGTEMPLATEW>(buf.data()),
                            parent, InputPromptDlgProc, reinterpret_cast<LPARAM>(&ctx));
    if (ctx.accepted) {
        ioValue = ctx.value;
        return true;
    }
    return false;
}

} // namespace wt
