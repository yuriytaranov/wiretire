#include <jni.h>
#include <stdlib.h>
#include <pthread.h>
#include "libwiretire_go.h"

static JavaVM *g_jvm = NULL;
static jclass g_bridge_cls = NULL;
static jmethodID g_protect_mid = NULL;

static int jni_protect_fd(int fd) {
    if (g_jvm == NULL || g_bridge_cls == NULL || g_protect_mid == NULL) {
        return 1;
    }
    JNIEnv *env = NULL;
    int detach = 0;
    jint res = (*g_jvm)->GetEnv(g_jvm, (void **)&env, JNI_VERSION_1_6);
    if (res == JNI_EDETACHED) {
        if ((*g_jvm)->AttachCurrentThread(g_jvm, &env, NULL) != JNI_OK) {
            return 0;
        }
        detach = 1;
    } else if (res != JNI_OK) {
        return 0;
    }
    jboolean ok = (*env)->CallStaticBooleanMethod(env, g_bridge_cls, g_protect_mid, (jint)fd);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        ok = JNI_FALSE;
    }
    if (detach) {
        (*g_jvm)->DetachCurrentThread(g_jvm);
    }
    return ok ? 1 : 0;
}

static jstring consume_go_string(JNIEnv *env, char *go_str) {
    if (go_str == NULL) {
        return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"null native response\"}");
    }
    jstring out = (*env)->NewStringUTF(env, go_str);
    wt_free(go_str);
    return out;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_jvm = vm;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    jclass local = (*env)->FindClass(env, "com/wiretire/android/bridge/GoBridge");
    if (local != NULL) {
        g_bridge_cls = (jclass)(*env)->NewGlobalRef(env, local);
        g_protect_mid = (*env)->GetStaticMethodID(env, g_bridge_cls, "protectSocketFromNative", "(I)Z");
        (*env)->DeleteLocalRef(env, local);
        if (g_protect_mid != NULL) {
            wt_set_protect_callback(jni_protect_fd);
        }
    }
    return JNI_VERSION_1_6;
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeInit(
    JNIEnv *env, jclass cls, jstring configDir, jstring allowedEntriesCsv) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cEntries = (*env)->GetStringUTFChars(env, allowedEntriesCsv, NULL);
    char *res = wt_init((char *)cDir, (char *)cEntries);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, allowedEntriesCsv, cEntries);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeParseInvite(
    JNIEnv *env, jclass cls, jstring uri) {
    (void)cls;
    const char *cUri = (*env)->GetStringUTFChars(env, uri, NULL);
    char *res = wt_parse_invite((char *)cUri);
    (*env)->ReleaseStringUTFChars(env, uri, cUri);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeJoinSubmit(
    JNIEnv *env, jclass cls, jstring configDir, jstring uri, jstring deviceId) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cUri = (*env)->GetStringUTFChars(env, uri, NULL);
    const char *cDev = (*env)->GetStringUTFChars(env, deviceId, NULL);
    char *res = wt_join_submit((char *)cDir, (char *)cUri, (char *)cDev);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, uri, cUri);
    (*env)->ReleaseStringUTFChars(env, deviceId, cDev);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeJoinComplete(
    JNIEnv *env, jclass cls, jstring configDir) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    char *res = wt_join_complete((char *)cDir);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeGetState(
    JNIEnv *env, jclass cls, jstring configDir) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    char *res = wt_get_state((char *)cDir);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeGetCachedState(
    JNIEnv *env, jclass cls, jstring configDir) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    char *res = wt_get_cached_state((char *)cDir);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativePrepareTunnel(
    JNIEnv *env, jclass cls, jstring configDir, jstring routeId, jlong revision) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cRoute = (*env)->GetStringUTFChars(env, routeId, NULL);
    char *res = wt_prepare_tunnel((char *)cDir, (char *)cRoute, (unsigned long long)revision);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, routeId, cRoute);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeStartTunnel(
    JNIEnv *env, jclass cls, jstring configDir, jstring routeId, jlong revision, jint tunFd) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cRoute = (*env)->GetStringUTFChars(env, routeId, NULL);
    char *res = wt_start_tunnel((char *)cDir, (char *)cRoute, (unsigned long long)revision, (int)tunFd);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, routeId, cRoute);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeStopTunnel(
    JNIEnv *env, jclass cls, jstring reason) {
    (void)cls;
    const char *cReason = (*env)->GetStringUTFChars(env, reason, NULL);
    char *res = wt_stop_tunnel((char *)cReason);
    (*env)->ReleaseStringUTFChars(env, reason, cReason);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeTunnelStats(
    JNIEnv *env, jclass cls) {
    (void)cls;
    char *res = wt_tunnel_stats();
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeNotifyNetworkChanged(
    JNIEnv *env, jclass cls) {
    (void)cls;
    char *res = wt_notify_network_changed();
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativePokeWatchdog(
    JNIEnv *env, jclass cls) {
    (void)cls;
    char *res = wt_poke_watchdog();
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeRouteCheck(
    JNIEnv *env, jclass cls, jstring configDir, jstring routeId, jlong revision) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cRoute = (*env)->GetStringUTFChars(env, routeId, NULL);
    char *res = wt_route_check((char *)cDir, (char *)cRoute, (unsigned long long)revision);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, routeId, cRoute);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeRouteSave(
    JNIEnv *env, jclass cls, jstring configDir, jstring routeId, jstring name, jstring relaysCsv, jstring exitId, jboolean allowDirect) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cRoute = (*env)->GetStringUTFChars(env, routeId, NULL);
    const char *cName = (*env)->GetStringUTFChars(env, name, NULL);
    const char *cRelays = (*env)->GetStringUTFChars(env, relaysCsv, NULL);
    const char *cExit = (*env)->GetStringUTFChars(env, exitId, NULL);
    char *res = wt_route_save((char *)cDir, (char *)cRoute, (char *)cName, (char *)cRelays, (char *)cExit, allowDirect ? 1 : 0);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, routeId, cRoute);
    (*env)->ReleaseStringUTFChars(env, name, cName);
    (*env)->ReleaseStringUTFChars(env, relaysCsv, cRelays);
    (*env)->ReleaseStringUTFChars(env, exitId, cExit);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeRoutePreparePublish(
    JNIEnv *env, jclass cls, jstring configDir, jstring routeId, jlong revision) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cRoute = (*env)->GetStringUTFChars(env, routeId, NULL);
    char *res = wt_route_prepare_publish((char *)cDir, (char *)cRoute, (unsigned long long)revision);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, routeId, cRoute);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeRouteDelete(
    JNIEnv *env, jclass cls, jstring configDir, jstring routeId) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cRoute = (*env)->GetStringUTFChars(env, routeId, NULL);
    char *res = wt_route_delete((char *)cDir, (char *)cRoute);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, routeId, cRoute);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeInviteCreate(
    JNIEnv *env, jclass cls, jstring configDir, jstring userId, jstring kind, jlong ttlSec, jstring endpointOverride, jstring targetDeviceId) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cUser = (*env)->GetStringUTFChars(env, userId, NULL);
    const char *cKind = (*env)->GetStringUTFChars(env, kind, NULL);
    const char *cEp = (*env)->GetStringUTFChars(env, endpointOverride, NULL);
    const char *cTargetDev = (*env)->GetStringUTFChars(env, targetDeviceId, NULL);
    char *res = wt_invite_create_for_device((char *)cDir, (char *)cUser, (char *)cKind, (long long)ttlSec, (char *)cEp, (char *)cTargetDev);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, userId, cUser);
    (*env)->ReleaseStringUTFChars(env, kind, cKind);
    (*env)->ReleaseStringUTFChars(env, endpointOverride, cEp);
    (*env)->ReleaseStringUTFChars(env, targetDeviceId, cTargetDev);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeApproveEnrollment(
    JNIEnv *env, jclass cls, jstring configDir, jstring enrollmentId, jstring fingerprint) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cEnr = (*env)->GetStringUTFChars(env, enrollmentId, NULL);
    const char *cFp = (*env)->GetStringUTFChars(env, fingerprint, NULL);
    char *res = wt_approve_enrollment((char *)cDir, (char *)cEnr, (char *)cFp);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, enrollmentId, cEnr);
    (*env)->ReleaseStringUTFChars(env, fingerprint, cFp);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeRevokeDevice(
    JNIEnv *env, jclass cls, jstring configDir, jstring deviceId, jstring reason) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cDev = (*env)->GetStringUTFChars(env, deviceId, NULL);
    const char *cReason = (*env)->GetStringUTFChars(env, reason, NULL);
    char *res = wt_revoke_device((char *)cDir, (char *)cDev, (char *)cReason);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, deviceId, cDev);
    (*env)->ReleaseStringUTFChars(env, reason, cReason);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeDeleteDevice(
    JNIEnv *env, jclass cls, jstring configDir, jstring deviceId) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cDev = (*env)->GetStringUTFChars(env, deviceId, NULL);
    char *res = wt_delete_device((char *)cDir, (char *)cDev);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, deviceId, cDev);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeUserUpsert(
    JNIEnv *env, jclass cls, jstring configDir, jstring userId, jstring role, jboolean enabled) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cUser = (*env)->GetStringUTFChars(env, userId, NULL);
    const char *cRole = (*env)->GetStringUTFChars(env, role, NULL);
    char *res = wt_user_upsert((char *)cDir, (char *)cUser, (char *)cRole, enabled ? 1 : 0);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, userId, cUser);
    (*env)->ReleaseStringUTFChars(env, role, cRole);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeRouteSetGrant(
    JNIEnv *env, jclass cls, jstring configDir, jstring userId, jstring routeId, jboolean granted) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cUser = (*env)->GetStringUTFChars(env, userId, NULL);
    const char *cRoute = (*env)->GetStringUTFChars(env, routeId, NULL);
    char *res = wt_route_set_grant((char *)cDir, (char *)cUser, (char *)cRoute, granted ? 1 : 0);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, userId, cUser);
    (*env)->ReleaseStringUTFChars(env, routeId, cRoute);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeImportCA(
    JNIEnv *env, jclass cls, jstring configDir, jstring rawContent, jstring passphrase) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cRaw = (*env)->GetStringUTFChars(env, rawContent, NULL);
    const char *cPass = (*env)->GetStringUTFChars(env, passphrase, NULL);
    char *res = wt_import_ca((char *)cDir, (char *)cRaw, (char *)cPass);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, rawContent, cRaw);
    (*env)->ReleaseStringUTFChars(env, passphrase, cPass);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeRemoveLocalCA(
    JNIEnv *env, jclass cls, jstring configDir) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    char *res = wt_remove_local_ca((char *)cDir);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    return consume_go_string(env, res);
}

JNIEXPORT jstring JNICALL Java_com_wiretire_android_bridge_GoBridge_nativeSetControlEndpoint(
    JNIEnv *env, jclass cls, jstring configDir, jstring endpoint) {
    (void)cls;
    const char *cDir = (*env)->GetStringUTFChars(env, configDir, NULL);
    const char *cEp = (*env)->GetStringUTFChars(env, endpoint, NULL);
    char *res = wt_set_control_endpoint((char *)cDir, (char *)cEp);
    (*env)->ReleaseStringUTFChars(env, configDir, cDir);
    (*env)->ReleaseStringUTFChars(env, endpoint, cEp);
    return consume_go_string(env, res);
}
