package main

/*
#include <stdlib.h>

typedef int (*wt_protect_cb)(int fd);
static wt_protect_cb g_protect_cb = NULL;

static void set_protect_cb(wt_protect_cb cb) {
    g_protect_cb = cb;
}

static int invoke_protect_cb(int fd) {
    if (g_protect_cb == NULL) {
        return 1;
    }
    return g_protect_cb(fd);
}
*/
import "C"

import (
	"encoding/json"
	"unsafe"

	"wiretire/internal/androidbridge"
)

type apiResp struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	Data  any    `json:"data,omitempty"`
}

func okJSON(data any) *C.char {
	b, _ := json.Marshal(apiResp{OK: true, Data: data})
	return C.CString(string(b))
}

func errJSON(err error) *C.char {
	msg := "unknown error"
	if err != nil {
		msg = err.Error()
	}
	b, _ := json.Marshal(apiResp{OK: false, Error: msg})
	return C.CString(string(b))
}

//export wt_free
func wt_free(p *C.char) {
	if p != nil {
		C.free(unsafe.Pointer(p))
	}
}

//export wt_set_protect_callback
func wt_set_protect_callback(cb C.wt_protect_cb) {
	C.set_protect_cb(cb)
	androidbridge.Default().SetProtectFunc(func(fd int) bool {
		return C.invoke_protect_cb(C.int(fd)) != 0
	})
}

//export wt_init
func wt_init(configDir *C.char, allowedEntriesCSV *C.char) *C.char {
	if err := androidbridge.Default().Init(C.GoString(configDir), C.GoString(allowedEntriesCSV)); err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]bool{"initialized": true})
}

//export wt_parse_invite
func wt_parse_invite(rawURI *C.char) *C.char {
	res, err := androidbridge.Default().ParseInvite(C.GoString(rawURI))
	if err != nil {
		return errJSON(err)
	}
	return okJSON(res)
}

//export wt_join_submit
func wt_join_submit(configDir, rawURI, deviceID *C.char) *C.char {
	res, err := androidbridge.Default().JoinSubmit(C.GoString(configDir), C.GoString(rawURI), C.GoString(deviceID))
	if err != nil {
		return errJSON(err)
	}
	return okJSON(res)
}

//export wt_join_complete
func wt_join_complete(configDir *C.char) *C.char {
	res, err := androidbridge.Default().JoinComplete(C.GoString(configDir))
	if err != nil {
		return errJSON(err)
	}
	return okJSON(res)
}

//export wt_get_state
func wt_get_state(configDir *C.char) *C.char {
	res, err := androidbridge.Default().GetState(C.GoString(configDir))
	if err != nil {
		return errJSON(err)
	}
	return okJSON(res)
}

//export wt_get_cached_state
func wt_get_cached_state(configDir *C.char) *C.char {
	res, err := androidbridge.Default().GetCachedState(C.GoString(configDir))
	if err != nil {
		return errJSON(err)
	}
	return okJSON(res)
}

//export wt_prepare_tunnel
func wt_prepare_tunnel(configDir, routeID *C.char, revision C.ulonglong) *C.char {
	res, err := androidbridge.Default().PrepareTunnel(C.GoString(configDir), C.GoString(routeID), uint64(revision))
	if err != nil {
		return errJSON(err)
	}
	return okJSON(res)
}

//export wt_start_tunnel
func wt_start_tunnel(configDir, routeID *C.char, revision C.ulonglong, tunFD C.int) *C.char {
	res, err := androidbridge.Default().StartTunnel(C.GoString(configDir), C.GoString(routeID), uint64(revision), int(tunFD))
	if err != nil {
		return errJSON(err)
	}
	return okJSON(res)
}

//export wt_stop_tunnel
func wt_stop_tunnel(reason *C.char) *C.char {
	androidbridge.Default().StopTunnel(C.GoString(reason))
	return okJSON(map[string]bool{"stopped": true})
}

//export wt_tunnel_stats
func wt_tunnel_stats() *C.char {
	return okJSON(androidbridge.Default().TunnelStats())
}

//export wt_notify_network_changed
func wt_notify_network_changed() *C.char {
	if err := androidbridge.Default().NotifyNetworkChanged(); err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]bool{"rebound": true})
}

//export wt_poke_watchdog
func wt_poke_watchdog() *C.char {
	androidbridge.Default().PokeWatchdog()
	return okJSON(map[string]bool{"poked": true})
}

//export wt_route_check
func wt_route_check(configDir, routeID *C.char, revision C.ulonglong) *C.char {
	res, err := androidbridge.Default().RouteCheck(C.GoString(configDir), C.GoString(routeID), uint64(revision))
	if err != nil {
		return errJSON(err)
	}
	return okJSON(res)
}

//export wt_route_save
func wt_route_save(configDir, routeID, name, relaysCSV, exitID *C.char, allowDirect C.int) *C.char {
	rev, err := androidbridge.Default().RouteSave(C.GoString(configDir), C.GoString(routeID), C.GoString(name), C.GoString(relaysCSV), C.GoString(exitID), allowDirect != 0)
	if err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]uint64{"saved_revision": rev})
}

//export wt_route_prepare_publish
func wt_route_prepare_publish(configDir, routeID *C.char, revision C.ulonglong) *C.char {
	if err := androidbridge.Default().RoutePreparePublish(C.GoString(configDir), C.GoString(routeID), uint64(revision)); err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]bool{"published": true})
}

//export wt_route_delete
func wt_route_delete(configDir, routeID *C.char) *C.char {
	if err := androidbridge.Default().RouteDelete(C.GoString(configDir), C.GoString(routeID)); err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]bool{"deleted": true})
}

//export wt_invite_create
func wt_invite_create(configDir, userID, kind *C.char, ttlSec C.longlong) *C.char {
	uri, err := androidbridge.Default().InviteCreate(C.GoString(configDir), C.GoString(userID), C.GoString(kind), int64(ttlSec))
	if err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]string{"invite_uri": uri})
}

//export wt_invite_create_with_endpoint
func wt_invite_create_with_endpoint(configDir, userID, kind *C.char, ttlSec C.longlong, endpointOverride *C.char) *C.char {
	uri, err := androidbridge.Default().InviteCreateWithEndpoint(
		C.GoString(configDir),
		C.GoString(userID),
		C.GoString(kind),
		int64(ttlSec),
		C.GoString(endpointOverride),
	)
	if err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]string{"invite_uri": uri})
}

//export wt_invite_create_for_device
func wt_invite_create_for_device(configDir, userID, kind *C.char, ttlSec C.longlong, endpointOverride, targetDeviceID *C.char) *C.char {
	uri, err := androidbridge.Default().InviteCreateForDevice(
		C.GoString(configDir),
		C.GoString(userID),
		C.GoString(kind),
		int64(ttlSec),
		C.GoString(endpointOverride),
		C.GoString(targetDeviceID),
	)
	if err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]string{"invite_uri": uri})
}

//export wt_approve_enrollment
func wt_approve_enrollment(configDir, enrollmentID, fingerprint *C.char) *C.char {
	if err := androidbridge.Default().ApproveEnrollment(C.GoString(configDir), C.GoString(enrollmentID), C.GoString(fingerprint)); err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]bool{"approved": true})
}

//export wt_revoke_device
func wt_revoke_device(configDir, deviceID, reason *C.char) *C.char {
	if err := androidbridge.Default().RevokeDevice(C.GoString(configDir), C.GoString(deviceID), C.GoString(reason)); err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]bool{"revoked": true})
}

//export wt_delete_device
func wt_delete_device(configDir, deviceID *C.char) *C.char {
	if err := androidbridge.Default().DeleteDevice(C.GoString(configDir), C.GoString(deviceID)); err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]bool{"deleted": true})
}

//export wt_user_upsert
func wt_user_upsert(configDir, userID, role *C.char, enabled C.int) *C.char {
	if err := androidbridge.Default().UserUpsert(C.GoString(configDir), C.GoString(userID), C.GoString(role), enabled != 0); err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]bool{"saved": true})
}

//export wt_route_set_grant
func wt_route_set_grant(configDir, userID, routeID *C.char, granted C.int) *C.char {
	if err := androidbridge.Default().RouteSetGrant(C.GoString(configDir), C.GoString(userID), C.GoString(routeID), granted != 0); err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]bool{"granted": granted != 0})
}

//export wt_import_ca
func wt_import_ca(configDir, rawContent, passphrase *C.char) *C.char {
	if err := androidbridge.Default().ImportCA(C.GoString(configDir), C.GoString(rawContent), C.GoString(passphrase)); err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]bool{"imported": true})
}

//export wt_remove_local_ca
func wt_remove_local_ca(configDir *C.char) *C.char {
	if err := androidbridge.Default().RemoveLocalCA(C.GoString(configDir)); err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]bool{"removed": true})
}

//export wt_set_control_endpoint
func wt_set_control_endpoint(configDir, endpoint *C.char) *C.char {
	if err := androidbridge.Default().SetControlEndpoint(C.GoString(configDir), C.GoString(endpoint)); err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]bool{"updated": true})
}

func main() {}
