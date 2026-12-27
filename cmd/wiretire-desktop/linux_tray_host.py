#!/usr/bin/env python3
"""
WireTire Linux System Tray & Native Window Host (XFCE, LXDE, LXQt, MATE, Cinnamon, X11/Wayland).
Supports AyatanaAppIndicator3 / AppIndicator3 (SNI) AND classic XEmbed Gtk.StatusIcon fallback,
plus native WebKit2GTK window when available.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import urllib.request

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib

AppIndicator = None
for ns, ver in [("AyatanaAppIndicator3", "0.1"), ("AppIndicator3", "0.1")]:
    try:
        gi.require_version(ns, ver)
        AppIndicator = getattr(__import__("gi.repository", fromlist=[ns]), ns)
        break
    except Exception:
        pass

WebKit2 = None
for ver in ["4.1", "4.0"]:
    try:
        gi.require_version("WebKit2", ver)
        from gi.repository import WebKit2 as WK
        WebKit2 = WK
        break
    except Exception:
        pass


class WireTireLinuxTray:
    def __init__(self, addr: str, token: str, initial_tab: str):
        self.addr = addr
        self.token = token
        self.window = None
        self.webview = None
        self.state = {}
        self.indicator = None
        self.status_icon = None
        self.icon_idle = self._resolve_icon("wiretire-symbolic", "network-offline-symbolic")
        self.icon_active = self._resolve_icon("wiretire-active-symbolic", "network-vpn-symbolic")

        if AppIndicator is not None:
            self.indicator = AppIndicator.Indicator.new(
                "wiretire-client",
                self.icon_idle,
                AppIndicator.IndicatorCategory.SYSTEM_SERVICES,
            )
            for theme_dir in ("/usr/share/icons/hicolor/scalable/status", "/usr/local/share/icons/hicolor/scalable/status"):
                if os.path.isdir(theme_dir):
                    self.indicator.set_icon_theme_path(theme_dir)
                    break
            self.indicator.set_status(AppIndicator.IndicatorStatus.ACTIVE)
            self.indicator.set_title("WireTire")
            self.indicator.set_menu(self.build_menu())
        else:
            self.status_icon = Gtk.StatusIcon()
            self._set_status_icon(False)
            self.status_icon.set_tooltip_text("WireTire")
            self.status_icon.set_visible(True)
            self.status_icon.connect("activate", lambda *_: self.open_window("routes"))
            self.status_icon.connect("popup-menu", self.on_status_icon_popup)

        self.refresh_state()
        GLib.timeout_add_seconds(4, self.refresh_state)
        if initial_tab:
            GLib.idle_add(self.open_window, initial_tab)

    def api_call(self, path: str, payload=None):
        url = f"http://{self.addr}{path}"
        headers = {"X-WireTire-Token": self.token}
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def refresh_state(self):
        def worker():
            try:
                st = self.api_call("/api/state")
                GLib.idle_add(self.apply_state, st)
            except Exception:
                pass
        threading.Thread(target=worker, daemon=True).start()
        return True

    def _resolve_icon(self, preferred: str, fallback: str) -> str:
        for base in ("/usr/share/icons/hicolor/scalable/status", "/usr/local/share/icons/hicolor/scalable/status"):
            svg_path = os.path.join(base, f"{preferred}.svg")
            if os.path.isfile(svg_path):
                return preferred
        theme = Gtk.IconTheme.get_default()
        if theme is not None and theme.has_icon(preferred):
            return preferred
        return fallback

    def _set_status_icon(self, active: bool):
        if self.status_icon is None:
            return
        name = "wiretire-active-symbolic" if active else "wiretire-symbolic"
        for base in ("/usr/share/icons/hicolor/scalable/status", "/usr/local/share/icons/hicolor/scalable/status"):
            svg_path = os.path.join(base, f"{name}.svg")
            if os.path.isfile(svg_path):
                self.status_icon.set_from_file(svg_path)
                return
        self.status_icon.set_from_icon_name("wiretire" if Gtk.IconTheme.get_default().has_icon("wiretire") else ("network-vpn" if active else "network-offline"))

    def apply_state(self, st):
        self.state = st or {}
        routes = self.state.get("routes") or []
        sys_active = any(r.get("vpn_state") == "connected" and r.get("mode") == "system" for r in routes)
        icon_name = self.icon_active if sys_active else self.icon_idle
        if self.indicator is not None:
            self.indicator.set_icon_full(icon_name, "WireTire")
            self.indicator.set_menu(self.build_menu())
        elif self.status_icon is not None:
            self._set_status_icon(sys_active)

    def on_status_icon_popup(self, icon, button, activate_time):
        menu = self.build_menu()
        menu.popup(None, None, Gtk.StatusIcon.position_menu, icon, button, activate_time)

    def build_menu(self) -> Gtk.Menu:
        menu = Gtk.Menu()
        enrolled = self.state.get("enrolled", False)
        routes = self.state.get("routes") or []

        if not enrolled:
            hdr = Gtk.MenuItem(label="Устройство не подключено")
            hdr.set_sensitive(False)
            menu.append(hdr)
            menu.append(Gtk.SeparatorMenuItem())
        elif not routes:
            hdr = Gtk.MenuItem(label="Нет маршрутов")
            hdr.set_sensitive(False)
            menu.append(hdr)
            menu.append(Gtk.SeparatorMenuItem())
        else:
            prim_id = (self.state.get("primary_system_route_id") or "").strip()
            prim = next((r for r in routes if r.get("route_id") == prim_id or r.get("is_primary_system")), None)
            if prim is None and self.state.get("system_vpn_route_id"):
                sys_id = self.state.get("system_vpn_route_id")
                prim = next((r for r in routes if r.get("route_id") == sys_id), None)
            if prim is not None:
                p_id = prim.get("route_id", "")
                p_name = prim.get("name") or p_id
                p_sys_on = prim.get("mode") == "system" and prim.get("vpn_state", "off") != "off"
                p_lbl = f"✓ Отключить {p_name}" if p_sys_on else f"Подключить {p_name}"
                it_prim = Gtk.MenuItem(label=p_lbl)
                it_prim.set_sensitive(p_sys_on or bool(self.state.get("can_system_vpn", False)))
                if p_sys_on:
                    it_prim.connect("activate", lambda *_, x=p_id: self.do_disconnect(x))
                else:
                    it_prim.connect("activate", lambda *_, x=p_id: self.do_connect(x, "system", 0))
                menu.append(it_prim)
                menu.append(Gtk.SeparatorMenuItem())

            for r in routes:
                rid = r.get("route_id", "")
                rname = r.get("name") or rid
                rmode = r.get("mode", "off")
                rstate = r.get("vpn_state", "off")
                sport = r.get("socks_port") or 23480
                prefix = "✓ " if rstate == "connected" else "   "
                suffix = "  · VPN" if (rstate == "connected" and rmode == "system") else (
                    f"  · :{sport}" if (rstate == "connected" and rmode == "socks5") else ""
                )
                sub_item = Gtk.MenuItem(label=f"{prefix}{rname}{suffix}")
                sub = Gtk.Menu()

                it_sys = Gtk.MenuItem(label="Основной VPN")
                it_sys.set_sensitive(bool(self.state.get("can_system_vpn", False)))
                it_sys.connect("activate", lambda *_, x=rid: self.do_connect(x, "system", 0))
                sub.append(it_sys)

                it_socks = Gtk.MenuItem(label=f"SOCKS5 :{sport}")
                it_socks.connect("activate", lambda *_, x=rid, p=sport: self.do_connect(x, "socks5", p))
                sub.append(it_socks)

                if rstate != "off" and rmode != "off":
                    sub.append(Gtk.SeparatorMenuItem())
                    it_disc = Gtk.MenuItem(label="Отключить")
                    it_disc.connect("activate", lambda *_, x=rid: self.do_disconnect(x))
                    sub.append(it_disc)

                sub_item.set_submenu(sub)
                menu.append(sub_item)
            menu.append(Gtk.SeparatorMenuItem())

        it_settings = Gtk.MenuItem(label="Настройки…")
        it_settings.connect("activate", lambda *_: self.open_window("routes"))
        menu.append(it_settings)

        menu.append(Gtk.SeparatorMenuItem())
        it_quit = Gtk.MenuItem(label="Выход")
        it_quit.connect("activate", lambda *_: Gtk.main_quit())
        menu.append(it_quit)

        menu.show_all()
        return menu

    def do_connect(self, route_id: str, mode: str, port: int):
        replace = bool(mode == "system" and self.state.get("system_vpn_route_id") and self.state.get("system_vpn_route_id") != route_id)
        def worker():
            try:
                self.api_call("/api/connect", {"route_ref": route_id, "mode": mode, "socks_port": port, "replace": replace})
            except Exception:
                pass
            self.refresh_state()
        threading.Thread(target=worker, daemon=True).start()

    def do_disconnect(self, route_id: str):
        def worker():
            try:
                self.api_call("/api/disconnect", {"route_ref": route_id})
            except Exception:
                pass
            self.refresh_state()
        threading.Thread(target=worker, daemon=True).start()

    def open_window(self, tab: str = "routes"):
        url = f"http://{self.addr}/?token={self.token}#{tab}"
        if WebKit2 is not None:
            if self.window is None:
                self.window = Gtk.Window(title="WireTire")
                self.window.set_default_size(460, 720)
                self.window.set_icon_name("wiretire")
                for app_icon in ("/usr/share/icons/hicolor/scalable/apps/wiretire.svg", "/usr/local/share/icons/hicolor/scalable/apps/wiretire.svg"):
                    if os.path.isfile(app_icon):
                        try:
                            self.window.set_icon_from_file(app_icon)
                        except Exception:
                            pass
                        break
                self.webview = WebKit2.WebView()
                self.window.add(self.webview)
                self.window.connect("delete-event", self.on_window_hide)
            self.webview.load_uri(url)
            self.window.show_all()
            self.window.present()
            return

        for b in ["chromium", "chromium-browser", "google-chrome", "brave-browser"]:
            p = shutil.which(b)
            if p:
                subprocess.Popen([p, f"--app={url}", "--window-size=460,720"])
                return
        xdg = shutil.which("xdg-open")
        if xdg:
            subprocess.Popen([xdg, url])

    def on_window_hide(self, win, _event):
        win.hide()
        return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", required=True)
    ap.add_argument("--token", required=True)
    ap.add_argument("--open", default="")
    args = ap.parse_args()
    WireTireLinuxTray(args.addr, args.token, args.open)
    Gtk.main()


if __name__ == "__main__":
    main()
