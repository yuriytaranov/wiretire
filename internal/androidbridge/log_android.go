//go:build android

package androidbridge

/*
#cgo LDFLAGS: -llog
#include <android/log.h>
#include <stdlib.h>

static void wt_android_log(int prio, const char *msg) {
    __android_log_write(prio, "WireTireGo", msg);
}
*/
import "C"
import "unsafe"

func platformLog(level string, msg string) {
	prio := C.int(C.ANDROID_LOG_INFO)
	switch level {
	case "WARN":
		prio = C.int(C.ANDROID_LOG_WARN)
	case "ERROR":
		prio = C.int(C.ANDROID_LOG_ERROR)
	}
	cMsg := C.CString(msg)
	C.wt_android_log(prio, cMsg)
	C.free(unsafe.Pointer(cMsg))
}
