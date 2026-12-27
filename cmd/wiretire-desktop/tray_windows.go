//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"wiretire/internal/brandicon"
	"wiretire/internal/clientcore"
	"wiretire/internal/desktopsvc"
	"wiretire/internal/desktopui"
)

const (
	wmDestroy       = 0x0002
	wmCommand       = 0x0111
	wmUser          = 0x0400
	wmTrayCallback  = wmUser + 1
	wmOpenWindowIPC = wmUser + 2
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmContextMenu   = 0x007B

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString     = 0x00000000
	mfGrayed     = 0x00000001
	mfChecked    = 0x00000008
	mfPopup      = 0x00000010
	mfSeparator  = 0x00000800
	tpmRightBtn  = 0x0002
	tpmBottomAln = 0x0020

	idiApplication = 32512

	cmdOpenRoutes   = 1001
	cmdOpenSettings = 1002
	cmdOpenNetwork  = 1003
	cmdQuit         = 1099
	cmdRouteBase    = 2000 // + idx*10 + (1=system, 2=socks5, 3=disconnect)
)

var (
	user32               = windows.NewLazySystemDLL("user32.dll")
	shell32              = windows.NewLazySystemDLL("shell32.dll")
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procRegisterClassExW = user32.NewProc("RegisterClassExW")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procFindWindowW      = user32.NewProc("FindWindowW")
	procPostMessageW     = user32.NewProc("PostMessageW")
	procDefWndProcW      = user32.NewProc("DefWindowProcW")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procPostQuitMessage          = user32.NewProc("PostQuitMessage")
	procLoadIconW                = user32.NewProc("LoadIconW")
	procCreateIconFromResourceEx = user32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon              = user32.NewProc("DestroyIcon")
	procCreatePopupMenu  = user32.NewProc("CreatePopupMenu")
	procAppendMenuW      = user32.NewProc("AppendMenuW")
	procTrackPopupMenu   = user32.NewProc("TrackPopupMenu")
	procDestroyMenu      = user32.NewProc("DestroyMenu")
	procGetCursorPos     = user32.NewProc("GetCursorPos")
	procSetForegroundWnd = user32.NewProc("SetForegroundWindow")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
	procShellNotifyIconW = shell32.NewProc("Shell_NotifyIconW")
	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
)

type wndClassExW struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type notifyIconDataW struct {
	Size            uint32
	Wnd             windows.Handle
	ID              uint32
	Flags           uint32
	CallbackMessage uint32
	Icon            windows.Handle
	Tip             [128]uint16
}

type point struct {
	X, Y int32
}

type msg struct {
	Hwnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

var (
	globalBridge *desktopui.BridgeServer
	cachedState  desktopsvc.DesktopState
)

func detachDesktopChild(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | 0x08000000,
	}
}

func runPlatformDesktop(bridge *desktopui.BridgeServer, openTab string, noTray bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	clsName, _ := windows.UTF16PtrFromString("WireTireTrayWindowClass")
	wndTitle, _ := windows.UTF16PtrFromString("WireTire")

	// Single-instance tray check: if WireTire tray is ALREADY running in this user session,
	// signal the existing tray process to open the requested tab and exit without creating a duplicate icon!
	if !noTray {
		if existingHwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(clsName)), uintptr(unsafe.Pointer(wndTitle))); existingHwnd != 0 {
			tabCode := uintptr(1) // routes
			switch openTab {
			case "settings":
				tabCode = 2
			case "network":
				tabCode = 3
			}
			_, _, _ = procPostMessageW.Call(existingHwnd, wmOpenWindowIPC, tabCode, 0)
			return nil
		}
	}

	globalBridge = bridge
	if openTab != "" || noTray {
		openWindowsAppWindow(bridge.URL(openTab))
		if noTray {
			select {}
		}
	}

	hInst, _, _ := procGetModuleHandleW.Call(0)
	hIconBig := createWireTireWin32Icon(32)
	hIconSmall := createWireTireWin32Icon(16)
	defer func() {
		if hIconBig != 0 {
			_, _, _ = procDestroyIcon.Call(hIconBig)
		}
		if hIconSmall != 0 && hIconSmall != hIconBig {
			_, _, _ = procDestroyIcon.Call(hIconSmall)
		}
	}()

	wc := wndClassExW{
		Size:      uint32(unsafe.Sizeof(wndClassExW{})),
		WndProc:   syscall.NewCallback(trayWndProc),
		Instance:  windows.Handle(hInst),
		Icon:      windows.Handle(hIconBig),
		IconSm:    windows.Handle(hIconSmall),
		ClassName: clsName,
	}
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("RegisterClassExW: %v", err)
	}

	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(wndTitle)),
		0,
		0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW: %v", err)
	}

	var nid notifyIconDataW
	nid.Size = uint32(unsafe.Sizeof(nid))
	nid.Wnd = windows.Handle(hwnd)
	nid.ID = 1
	nid.Flags = nifMessage | nifIcon | nifTip
	nid.CallbackMessage = wmTrayCallback
	nid.Icon = windows.Handle(hIconSmall)
	copyUTF16Tip(&nid.Tip, "WireTire")

	if ok, _, serr := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid))); ok == 0 {
		return fmt.Errorf("Shell_NotifyIconW(NIM_ADD): %v", serr)
	}
	defer func() {
		_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
		_, _, _ = procDestroyWindow.Call(hwnd)
	}()

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func copyUTF16Tip(dst *[128]uint16, s string) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return
	}
	if len(u) > 127 {
		u = u[:127]
	}
	copy(dst[:], u)
}

func trayWndProc(hwnd uintptr, uMsg uint32, wParam, lParam uintptr) uintptr {
	switch uMsg {
	case wmOpenWindowIPC:
		tab := "routes"
		switch wParam {
		case 2:
			tab = "settings"
		case 3:
			tab = "network"
		}
		openWindowsAppWindow(globalBridge.URL(tab))
		return 0
	case wmTrayCallback:
		switch uint32(lParam) {
		case wmLButtonDblClk:
			openWindowsAppWindow(globalBridge.URL("routes"))
			return 0
		case wmLButtonUp, wmRButtonUp, wmContextMenu:
			showWin32TrayMenu(windows.Handle(hwnd))
			return 0
		}
	case wmCommand:
		id := int(wParam & 0xffff)
		handleWin32MenuCommand(id)
		return 0
	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWndProcW.Call(hwnd, uintptr(uMsg), wParam, lParam)
	return ret
}

func showWin32TrayMenu(hwnd windows.Handle) {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	st, err := globalBridge.FetchState(ctx, false)
	cancel()
	if err == nil {
		cachedState = st
	}

	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	if !cachedState.Enrolled {
		appendMenuStr(hMenu, mfString|mfGrayed, 0, "Устройство не подключено")
		_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	} else if len(cachedState.Routes) == 0 {
		appendMenuStr(hMenu, mfString|mfGrayed, 0, "Нет маршрутов")
		_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	} else {
		var prim *desktopsvc.DesktopRouteView
		for i := range cachedState.Routes {
			r := &cachedState.Routes[i]
			if (cachedState.PrimarySystemRouteID != "" && r.RouteID == cachedState.PrimarySystemRouteID) || r.IsPrimarySystem {
				prim = r
				break
			}
		}
		if prim == nil && cachedState.SystemVPNRouteID != "" {
			for i := range cachedState.Routes {
				if cachedState.Routes[i].RouteID == cachedState.SystemVPNRouteID {
					prim = &cachedState.Routes[i]
					break
				}
			}
		}
		if prim != nil {
			pName := prim.Name
			if pName == "" {
				pName = prim.RouteID
			}
			pSysOn := prim.Mode == clientcore.ModeSystem && prim.VPNState != clientcore.VPNOff
			pFlags := uint32(mfString)
			if !pSysOn && !cachedState.CanSystemVPN {
				pFlags |= mfGrayed
			}
			if prim.Mode == clientcore.ModeSystem && prim.VPNState == clientcore.VPNConnected {
				pFlags |= mfChecked
			}
			pLabel := "Подключить " + pName
			if pSysOn {
				pLabel = "Отключить " + pName
			}
			appendMenuStr(hMenu, pFlags, uintptr(cmdRouteBase-1), pLabel)
			_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
		}

		for idx, r := range cachedState.Routes {
			if idx >= 50 {
				break
			}
			sub, _, _ := procCreatePopupMenu.Call()
			base := cmdRouteBase + idx*10
			sport := r.SocksPort
			if sport == 0 {
				sport = clientcore.DefaultSocksBasePort
			}
			sysFlags := uint32(mfString)
			if !cachedState.CanSystemVPN {
				sysFlags |= mfGrayed
			}
			if r.Mode == clientcore.ModeSystem && r.VPNState == clientcore.VPNConnected {
				sysFlags |= mfChecked
			}
			appendMenuStr(sub, sysFlags, uintptr(base+1), "Основной VPN")

			socksFlags := uint32(mfString)
			if r.Mode == clientcore.ModeSOCKS5 && r.VPNState == clientcore.VPNConnected {
				socksFlags |= mfChecked
			}
			appendMenuStr(sub, socksFlags, uintptr(base+2), fmt.Sprintf("SOCKS5 :%d", sport))

			if r.Mode != clientcore.ModeOff && r.VPNState != clientcore.VPNOff {
				_, _, _ = procAppendMenuW.Call(sub, mfSeparator, 0, 0)
				appendMenuStr(sub, mfString, uintptr(base+3), "Отключить")
			}

			label := r.Name
			if label == "" {
				label = r.RouteID
			}
			rowFlags := uint32(mfPopup)
			if r.VPNState == clientcore.VPNConnected {
				rowFlags |= mfChecked
				if r.Mode == clientcore.ModeSystem {
					label += "  · VPN"
				} else if r.Mode == clientcore.ModeSOCKS5 {
					label += fmt.Sprintf("  · :%d", sport)
				}
			}
			appendMenuStr(hMenu, rowFlags, sub, label)
		}
		_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	}

	appendMenuStr(hMenu, mfString, cmdOpenRoutes, "Настройки...")
	_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	appendMenuStr(hMenu, mfString, cmdQuit, "Выход")

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWnd.Call(uintptr(hwnd))
	_, _, _ = procTrackPopupMenu.Call(hMenu, tpmRightBtn|tpmBottomAln, uintptr(pt.X), uintptr(pt.Y), 0, uintptr(hwnd), 0)
}

func appendMenuStr(hMenu uintptr, flags uint32, id uintptr, text string) {
	u, _ := windows.UTF16PtrFromString(text)
	_, _, _ = procAppendMenuW.Call(hMenu, uintptr(flags), id, uintptr(unsafe.Pointer(u)))
}

func handleWin32MenuCommand(id int) {
	switch id {
	case cmdOpenRoutes:
		openWindowsAppWindow(globalBridge.URL("routes"))
		return
	case cmdOpenSettings:
		openWindowsAppWindow(globalBridge.URL("settings"))
		return
	case cmdOpenNetwork:
		if cachedState.IsOwner {
			openWindowsAppWindow(globalBridge.URL("network"))
		}
		return
	case cmdQuit:
		_, _, _ = procPostQuitMessage.Call(0)
		return
	case cmdRouteBase - 1:
		var prim *desktopsvc.DesktopRouteView
		for i := range cachedState.Routes {
			r := &cachedState.Routes[i]
			if (cachedState.PrimarySystemRouteID != "" && r.RouteID == cachedState.PrimarySystemRouteID) || r.IsPrimarySystem {
				prim = r
				break
			}
		}
		if prim == nil && cachedState.SystemVPNRouteID != "" {
			for i := range cachedState.Routes {
				if cachedState.Routes[i].RouteID == cachedState.SystemVPNRouteID {
					prim = &cachedState.Routes[i]
					break
				}
			}
		}
		if prim != nil {
			target := *prim
			go func(route desktopsvc.DesktopRouteView) {
				ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()
				if route.Mode == clientcore.ModeSystem && route.VPNState != clientcore.VPNOff {
					_, _ = globalBridge.DisconnectRoute(ctx, route.RouteID)
				} else if cachedState.CanSystemVPN {
					replace := cachedState.SystemVPNRouteID != "" && cachedState.SystemVPNRouteID != route.RouteID
					_, _ = globalBridge.ConnectRoute(ctx, clientcore.ConnectRequest{
						RouteRef: route.RouteID,
						Mode:     clientcore.ModeSystem,
						Replace:  replace,
					})
				}
			}(target)
		}
		return
	}

	if id >= cmdRouteBase {
		offset := id - cmdRouteBase
		idx := offset / 10
		act := offset % 10
		if idx < 0 || idx >= len(cachedState.Routes) {
			return
		}
		r := cachedState.Routes[idx]
		go func(route desktopsvc.DesktopRouteView, action int) {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			switch action {
			case 1:
				replace := cachedState.SystemVPNRouteID != "" && cachedState.SystemVPNRouteID != route.RouteID
				_, _ = globalBridge.ConnectRoute(ctx, clientcore.ConnectRequest{
					RouteRef: route.RouteID,
					Mode:     clientcore.ModeSystem,
					Replace:  replace,
				})
			case 2:
				port := route.SocksPort
				if port == 0 {
					port = clientcore.DefaultSocksBasePort
				}
				_, _ = globalBridge.ConnectRoute(ctx, clientcore.ConnectRequest{
					RouteRef:  route.RouteID,
					Mode:      clientcore.ModeSOCKS5,
					SocksPort: port,
				})
			case 3:
				_, _ = globalBridge.DisconnectRoute(ctx, route.RouteID)
			}
		}(r, act)
	}
}

func createWireTireWin32Icon(size int) uintptr {
	dib := brandicon.EncodeWin32DIBIconResource(brandicon.RenderAppIconRGBA(size))
	if len(dib) > 0 {
		h, _, _ := procCreateIconFromResourceEx.Call(
			uintptr(unsafe.Pointer(&dib[0])),
			uintptr(len(dib)),
			1, // fIcon = TRUE
			0x00030000,
			uintptr(size),
			uintptr(size),
			0,
		)
		if h != 0 {
			return h
		}
	}
	fallback, _, _ := procLoadIconW.Call(0, uintptr(idiApplication))
	return fallback
}

func openWindowsAppWindow(url string) {
	// Prefer preinstalled Microsoft Edge WebView/App frameless window on Windows 10/11.
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			cmd := exec.Command(p, "--app="+url, "--window-size=460,720")
			detachDesktopChild(cmd)
			if cmd.Start() == nil {
				return
			}
		}
	}
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	detachDesktopChild(cmd)
	_ = cmd.Start()
}
