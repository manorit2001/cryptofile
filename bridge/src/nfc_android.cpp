#include <jni.h>
#include <cstdint>
#include <atomic>

namespace {
std::atomic<JavaVM*> activeVm{nullptr};
jclass reader;
jmethodID available, openKey, exchange, closeKey;

// Dart worker threads may be detached. Do not detach threads owned by Java.
struct Call {
    JavaVM* vm = activeVm.load();
    JNIEnv* env = nullptr;
    bool attached = false;
    Call() {
        if (!vm) return;
        auto status = vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
        if (status == JNI_EDETACHED) {
            attached = vm->AttachCurrentThread(&env, nullptr) == JNI_OK;
            if (!attached) env = nullptr;
        }
        if (env && env->PushLocalFrame(8) != JNI_OK) {
            env->ExceptionClear();
            env = nullptr;
        }
    }
    ~Call() {
        if (env) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->PopLocalFrame(nullptr);
        }
        if (attached) vm->DetachCurrentThread();
    }
    int copy(jbyteArray bytes, uint8_t* out, int capacity) {
        if (env->ExceptionCheck() || !bytes) return -1;
        const int n = env->GetArrayLength(bytes);
        if (n < 1 || n > capacity || n > 258) return -1;
        env->GetByteArrayRegion(bytes, 0, n, reinterpret_cast<jbyte*>(out));
        if (env->ExceptionCheck()) return -1;
        const jbyte zeros[258] = {};
        env->SetByteArrayRegion(bytes, 0, n, zeros);
        return env->ExceptionCheck() ? -1 : n;
    }
};
}

extern "C" int vault_nfc_init(JavaVM* java) {
    JNIEnv* env = nullptr;
    if (java->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    auto local = env->FindClass("org/cryptofile/cryptofile/CtapNfc");
    if (!local) return JNI_ERR;
    reader = static_cast<jclass>(env->NewGlobalRef(local));
    if (!reader) return JNI_ERR;
    available = env->GetStaticMethodID(reader, "available", "()Z");
    if (!available) return JNI_ERR;
    openKey = env->GetStaticMethodID(reader, "open", "(Ljava/lang/String;)[B");
    if (!openKey) return JNI_ERR;
    exchange = env->GetStaticMethodID(reader, "exchange", "([B)[B");
    if (!exchange) return JNI_ERR;
    closeKey = env->GetStaticMethodID(reader, "close", "()V");
    if (!closeKey) return JNI_ERR;
    activeVm.store(java);
    return JNI_VERSION_1_6;
}
extern "C" int vault_nfc_available() {
    Call c;
    return c.env && c.env->CallStaticBooleanMethod(reader, available) && !c.env->ExceptionCheck();
}
extern "C" int vault_nfc_open(const char* prompt, uint8_t* out) {
    Call c;
    if (!c.env) return -1;
    auto text = c.env->NewStringUTF(prompt);
    if (!text) return -1;
    return c.copy(static_cast<jbyteArray>(c.env->CallStaticObjectMethod(reader, openKey, text)),out,63);
}
extern "C" int vault_nfc_exchange(const uint8_t* data, int len, uint8_t* out, int capacity) {
    Call c;
    if (!c.env) return -1;
    auto cmd = c.env->NewByteArray(len);
    if (!cmd) return -1;
    c.env->SetByteArrayRegion(cmd,0,len,reinterpret_cast<const jbyte*>(data));
    if (c.env->ExceptionCheck()) return -1;
    return c.copy(static_cast<jbyteArray>(c.env->CallStaticObjectMethod(reader, exchange, cmd)),out,capacity);
}
extern "C" void vault_nfc_close() {
    Call c;
    if (c.env) c.env->CallStaticVoidMethod(reader, closeKey);
}
