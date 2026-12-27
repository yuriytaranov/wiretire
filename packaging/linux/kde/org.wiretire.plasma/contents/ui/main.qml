/*
 * WireTire KDE Plasma Applet (Plasmoid)
 * Communicates with the WireTire daemon via wiretirectl over the local Unix domain socket.
 * Hides network management buttons for non-owner users.
 */
import QtQuick
import QtQuick.Layouts
import org.kde.plasma.plasmoid
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.components as PlasmaComponents
import org.kde.plasma.plasma5support as P5Support

PlasmoidItem {
    id: root

    property bool enrolled: false
    property bool isOwner: false
    property bool canSystemVPN: false
    property bool anyConnected: false
    property string primaryRouteID: ""
    property string systemRouteID: ""
    property string summaryText: "Проверка службы WireTire..."
    property var routesList: []
    property var primaryRouteObj: null

    preferredRepresentation: compactRepresentation

    P5Support.DataSource {
        id: cmdRunner
        engine: "executable"
        connectedSources: []

        onNewData: function(sourceName, data) {
            var stdout = data["stdout"] || ""
            disconnectSource(sourceName)
            if (sourceName.indexOf("wiretirectl --json status") !== -1 && stdout.length > 0) {
                try {
                    var st = JSON.parse(stdout)
                    root.enrolled = !!st.enrolled
                    root.isOwner = !!st.is_owner
                    root.canSystemVPN = !!st.can_system_vpn
                    root.primaryRouteID = st.primary_system_route_id || ""
                    root.systemRouteID = st.system_vpn_route_id || ""
                    root.routesList = st.routes || []
                    var prim = null
                    for (var pIdx = 0; pIdx < root.routesList.length; pIdx++) {
                        var cand = root.routesList[pIdx]
                        if ((root.primaryRouteID !== "" && cand.route_id === root.primaryRouteID) || cand.is_primary_system) {
                            prim = cand
                            break
                        }
                    }
                    if (!prim && root.systemRouteID !== "") {
                        for (var sIdx = 0; sIdx < root.routesList.length; sIdx++) {
                            if (root.routesList[sIdx].route_id === root.systemRouteID) {
                                prim = root.routesList[sIdx]
                                break
                            }
                        }
                    }
                    root.primaryRouteObj = prim
                    var sysConnected = false
                    var connectedCount = 0
                    for (var i = 0; i < root.routesList.length; i++) {
                        if (root.routesList[i].vpn_state === "connected") {
                            connectedCount++
                            if (root.routesList[i].mode === "system") {
                                sysConnected = true
                            }
                        }
                    }
                    root.anyConnected = sysConnected
                    if (!root.enrolled) {
                        root.summaryText = "Устройство ожидает приглашения"
                    } else if (root.anyConnected) {
                        root.summaryText = "Активных туннелей: " + connectedCount
                    } else {
                        root.summaryText = "Туннели отключены"
                    }
                } catch (e) {
                    root.summaryText = "Служба WireTire недоступна"
                }
            } else {
                refreshTimer.restart()
                pollStatus()
            }
        }
    }

    function runCmd(cmd) {
        cmdRunner.connectSource(cmd)
    }

    function pollStatus() {
        runCmd("wiretirectl --json status")
    }

    Timer {
        id: refreshTimer
        interval: 4000
        running: true
        repeat: true
        triggeredOnStart: true
        onTriggered: root.pollStatus()
    }

    compactRepresentation: MouseArea {
        onClicked: root.expanded = !root.expanded
        PlasmaCore.IconItem {
            anchors.fill: parent
            source: root.anyConnected ? "wiretire-active-symbolic" : "wiretire-symbolic"
        }
    }

    fullRepresentation: Item {
        Layout.minimumWidth: 360
        Layout.minimumHeight: 340

        ColumnLayout {
            anchors.fill: parent
            anchors.margins: 12
            spacing: 10

            RowLayout {
                Layout.fillWidth: true
                PlasmaComponents.Label {
                    text: "WireTire"
                    font.bold: true
                    font.pointSize: 13
                    Layout.fillWidth: true
                }
                PlasmaComponents.Label {
                    text: root.summaryText
                    opacity: 0.75
                }
            }

            Rectangle {
                visible: root.primaryRouteObj !== null
                Layout.fillWidth: true
                height: primRow.implicitHeight + 16
                radius: 8
                color: Qt.rgba(0.10, 0.22, 0.30, 0.55)
                border.width: 1
                border.color: (root.primaryRouteObj && root.primaryRouteObj.mode === "system" && root.primaryRouteObj.vpn_state === "connected") ? "#3AD29F" : "#69D4FF"

                RowLayout {
                    id: primRow
                    anchors.fill: parent
                    anchors.margins: 8
                    spacing: 8

                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 2
                        PlasmaComponents.Label {
                            text: "Основной VPN"
                            font.pointSize: 9
                            opacity: 0.75
                        }
                        PlasmaComponents.Label {
                            text: root.primaryRouteObj ? (root.primaryRouteObj.name || root.primaryRouteObj.route_id) : ""
                            font.bold: true
                        }
                    }

                    PlasmaComponents.Button {
                        enabled: root.primaryRouteObj !== null && ((root.primaryRouteObj.mode === "system" && root.primaryRouteObj.vpn_state !== "off") || root.canSystemVPN)
                        text: (root.primaryRouteObj && root.primaryRouteObj.mode === "system" && root.primaryRouteObj.vpn_state !== "off") ? "Отключить" : "Подключить"
                        onClicked: {
                            if (!root.primaryRouteObj) return
                            var pid = root.primaryRouteObj.route_id
                            if (root.primaryRouteObj.mode === "system" && root.primaryRouteObj.vpn_state !== "off") {
                                root.runCmd("wiretirectl disconnect '" + pid + "'")
                            } else {
                                var rep = (root.systemRouteID !== "" && root.systemRouteID !== pid) ? " --replace" : ""
                                root.runCmd("wiretirectl connect '" + pid + "' --system" + rep)
                            }
                        }
                    }
                }
            }

            ListView {
                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                spacing: 8
                model: root.routesList
                delegate: Rectangle {
                    width: ListView.view.width
                    height: col.implicitHeight + 16
                    radius: 8
                    color: Qt.rgba(1, 1, 1, 0.06)
                    border.width: 1
                    border.color: modelData.vpn_state === "connected" ? "#3AD29F" : Qt.rgba(1, 1, 1, 0.14)

                    ColumnLayout {
                        id: col
                        anchors.fill: parent
                        anchors.margins: 8
                        spacing: 6

                        RowLayout {
                            Layout.fillWidth: true
                            PlasmaComponents.Label {
                                text: (modelData.name || modelData.route_id)
                                font.bold: true
                                Layout.fillWidth: true
                            }
                            PlasmaComponents.Label {
                                text: modelData.vpn_state === "connected"
                                    ? (modelData.mode === "system" ? "Основной ОС" : ("SOCKS5 :" + (modelData.socks_port || 23480)))
                                    : "Отключён"
                                opacity: 0.8
                            }
                        }

                        RowLayout {
                            spacing: 6
                            PlasmaComponents.Button {
                                text: "Основной ОС"
                                enabled: root.canSystemVPN
                                onClicked: {
                                    var rep = (root.systemRouteID !== "" && root.systemRouteID !== modelData.route_id) ? " --replace" : ""
                                    root.runCmd("wiretirectl connect '" + modelData.route_id + "' --system" + rep)
                                }
                            }
                            PlasmaComponents.Button {
                                text: "SOCKS5 :" + (modelData.socks_port || 23480)
                                onClicked: root.runCmd("wiretirectl connect '" + modelData.route_id + "' --socks " + (modelData.socks_port || 23480))
                            }
                            PlasmaComponents.Button {
                                visible: modelData.vpn_state !== "off" && modelData.mode !== "off"
                                text: "Откл."
                                onClicked: root.runCmd("wiretirectl disconnect '" + modelData.route_id + "'")
                            }
                        }
                    }
                }
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8

                PlasmaComponents.Button {
                    Layout.fillWidth: true
                    text: "Настройки…"
                    onClicked: root.runCmd("wiretire-desktop --no-tray --open routes &")
                }
            }
        }
    }
}
