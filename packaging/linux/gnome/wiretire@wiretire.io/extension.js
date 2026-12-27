/*
 * WireTire GNOME Shell Top-Bar Indicator Extension (GNOME 45/46/47 ESM)
 * Talks directly to the WireTire background service over its local Unix domain socket
 * (/run/wiretire/daemon.sock or ~/.config/wiretire/default/daemon.sock) via Gio.UnixSocketAddress.
 * Shows Network Management button ONLY when state.is_owner === true.
 */
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import Gio from 'gi://Gio';
import St from 'gi://St';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

function resolveUnixSocketPath() {
    const sysPath = '/run/wiretire/daemon.sock';
    if (GLib.file_test(sysPath, GLib.FileTest.EXISTS)) {
        return sysPath;
    }
    const cfgHome = GLib.get_user_config_dir();
    return GLib.build_filenamev([cfgHome, 'wiretire', 'default', 'daemon.sock']);
}

function unixSocketHTTP(method, path, bodyObj, callback) {
    try {
        const sockPath = resolveUnixSocketPath();
        if (!GLib.file_test(sockPath, GLib.FileTest.EXISTS)) {
            callback(new Error('socket not found'), null);
            return;
        }
        const client = new Gio.SocketClient();
        const addr = Gio.UnixSocketAddress.new(sockPath);
        client.connect_async(addr, null, (cli, res) => {
            try {
                const conn = cli.connect_finish(res);
                const bodyStr = bodyObj ? JSON.stringify(bodyObj) : '';
                let req = `${method} ${path} HTTP/1.1\r\nHost: ipc\r\nConnection: close\r\n`;
                if (bodyObj) {
                    const byteLen = new TextEncoder().encode(bodyStr).length;
                    req += `Content-Type: application/json\r\nContent-Length: ${byteLen}\r\n`;
                }
                req += `\r\n${bodyStr}`;

                const outStream = conn.get_output_stream();
                outStream.write_all(new TextEncoder().encode(req), null);

                const inStream = new Gio.DataInputStream({base_stream: conn.get_input_stream()});
                let rawLines = [];
                let line;
                while (([line] = inStream.read_line_utf8(null)) && line !== null) {
                    rawLines.push(line);
                }
                conn.close(null);

                const full = rawLines.join('\n');
                const splitIdx = full.indexOf('\n\n');
                const jsonPart = splitIdx >= 0 ? full.slice(splitIdx + 2).trim() : '';
                const firstBrace = jsonPart.indexOf('{');
                const lastBrace = jsonPart.lastIndexOf('}');
                if (firstBrace >= 0 && lastBrace >= firstBrace) {
                    callback(null, JSON.parse(jsonPart.slice(firstBrace, lastBrace + 1)));
                } else {
                    callback(null, {});
                }
            } catch (e) {
                callback(e, null);
            }
        });
    } catch (err) {
        callback(err, null);
    }
}

function resolveStatusGIcon(active) {
    const fileName = active ? 'wiretire-active-symbolic.svg' : 'wiretire-symbolic.svg';
    const candidates = [
        `/usr/share/icons/hicolor/scalable/status/${fileName}`,
        `/usr/local/share/icons/hicolor/scalable/status/${fileName}`,
    ];
    for (const p of candidates) {
        if (GLib.file_test(p, GLib.FileTest.EXISTS)) {
            return Gio.FileIcon.new(Gio.File.new_for_path(p));
        }
    }
    return Gio.ThemedIcon.new(active ? 'wiretire-active-symbolic' : 'wiretire-symbolic');
}

const WireTireIndicator = GObject.registerClass(
class WireTireIndicator extends PanelMenu.Button {
    _init() {
        super._init(0.0, 'WireTire');
        this._icon = new St.Icon({
            gicon: resolveStatusGIcon(false),
            style_class: 'system-status-icon',
        });
        this.add_child(this._icon);
        this._state = null;

        this.menu.connect('open-state-changed', (_menu, isOpen) => {
            if (isOpen) {
                this._refresh();
            }
        });

        this._rebuildMenu();
        this._refresh();
        this._timerId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 5, () => {
            this._refresh();
            return GLib.SOURCE_CONTINUE;
        });
    }

    _refresh() {
        unixSocketHTTP('GET', '/v1/desktop/state', null, (err, st) => {
            if (err || !st) {
                this._state = null;
                this._icon.gicon = resolveStatusGIcon(false);
            } else {
                this._state = st;
                const routes = st.routes || [];
                const sysActive = routes.some(r => r.vpn_state === 'connected' && r.mode === 'system');
                this._icon.gicon = resolveStatusGIcon(sysActive);
            }
            this._rebuildMenu();
        });
    }

    _rebuildMenu() {
        this.menu.removeAll();
        const st = this._state;
        if (!st) {
            this.menu.addMenuItem(new PopupMenu.PopupMenuItem('Служба не запущена', {reactive: false}));
            this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        } else if (!st.enrolled) {
            this.menu.addMenuItem(new PopupMenu.PopupMenuItem('Устройство не подключено', {reactive: false}));
            this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        } else {
            const routes = st.routes || [];
            if (routes.length === 0) {
                this.menu.addMenuItem(new PopupMenu.PopupMenuItem('Нет маршрутов', {reactive: false}));
            } else {
                const primId = (st.primary_system_route_id || '').trim();
                const prim = routes.find(r => r.route_id === primId || r.is_primary_system)
                    || (st.system_vpn_route_id ? routes.find(r => r.route_id === st.system_vpn_route_id) : null);
                if (prim) {
                    const pName = prim.name || prim.route_id;
                    const pSysOn = prim.mode === 'system' && prim.vpn_state !== 'off';
                    const pLabel = pSysOn ? `✓ Отключить ${pName}` : `Подключить ${pName}`;
                    if (pSysOn || st.can_system_vpn) {
                        this.menu.addAction(pLabel, () => {
                            if (pSysOn) {
                                unixSocketHTTP('POST', '/v1/disconnect', {route_ref: prim.route_id}, () => this._refresh());
                            } else {
                                const replace = Boolean(st.system_vpn_route_id && st.system_vpn_route_id !== prim.route_id);
                                unixSocketHTTP('POST', '/v1/connect', {
                                    route_ref: prim.route_id,
                                    mode: 'system',
                                    replace,
                                }, () => this._refresh());
                            }
                        });
                    } else {
                        this.menu.addMenuItem(new PopupMenu.PopupMenuItem(pLabel, {reactive: false}));
                    }
                    this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
                }

                for (const r of routes) {
                    const port = r.socks_port || 23480;
                    let label = (r.vpn_state === 'connected' ? '✓ ' : '   ') + (r.name || r.route_id);
                    if (r.vpn_state === 'connected') {
                        label += r.mode === 'system' ? '  · VPN' : `  · :${port}`;
                    }
                    const sub = new PopupMenu.PopupSubMenuMenuItem(label);

                    if (st.can_system_vpn) {
                        sub.menu.addAction('Основной VPN', () => {
                            const replace = Boolean(st.system_vpn_route_id && st.system_vpn_route_id !== r.route_id);
                            unixSocketHTTP('POST', '/v1/connect', {
                                route_ref: r.route_id,
                                mode: 'system',
                                replace,
                            }, () => this._refresh());
                        });
                    }

                    sub.menu.addAction(`SOCKS5 :${port}`, () => {
                        unixSocketHTTP('POST', '/v1/connect', {
                            route_ref: r.route_id,
                            mode: 'socks5',
                            socks_port: port,
                        }, () => this._refresh());
                    });

                    if (r.vpn_state !== 'off' && r.mode !== 'off') {
                        sub.menu.addAction('Отключить', () => {
                            unixSocketHTTP('POST', '/v1/disconnect', {route_ref: r.route_id}, () => this._refresh());
                        });
                    }

                    this.menu.addMenuItem(sub);
                }
            }
            this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        }

        this.menu.addAction('Настройки…', () => {
            GLib.spawn_command_line_async('wiretire-desktop --no-tray --open routes');
        });
    }

    destroy() {
        if (this._timerId) {
            GLib.source_remove(this._timerId);
            this._timerId = 0;
        }
        super.destroy();
    }
});

export default class WireTireExtension extends Extension {
    enable() {
        this._indicator = new WireTireIndicator();
        Main.panel.addToStatusArea(this.uuid, this._indicator);
    }

    disable() {
        if (this._indicator) {
            this._indicator.destroy();
            this._indicator = null;
        }
    }
}
