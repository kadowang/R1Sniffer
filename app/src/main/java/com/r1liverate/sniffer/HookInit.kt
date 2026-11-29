package com.r1liverate.sniffer

import android.util.Log
import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage

class HookInit : IXposedHookLoadPackage {
    override fun handleLoadPackage(lpparam: XC_LoadPackage.LoadPackageParam) {
        if (lpparam.packageName != "jp.co.canon.ic.cameraconnect") return

        XposedHelpers.findAndHookMethod(
            "com.canon.eos.EOSUSBAdapter",
            lpparam.classLoader,
            "sendDataHandler",
            Int::class.javaPrimitiveType,
            Int::class.javaPrimitiveType,
            ByteArray::class.java,
            Int::class.javaPrimitiveType,
            object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    val len = param.args[1] as Int
                    val data = param.args[2] as? ByteArray ?: return
                    val hex = data.take(minOf(len, 128)).joinToString(" ") { "%02X".format(it) }
                    Log.d("R1_SNIFF", "TX_OUT (len=$len): $hex")
                }
            }
        )

        XposedHelpers.findAndHookMethod(
            "com.canon.eos.SDK",
            lpparam.classLoader,
            "EdsSetReadDataUSB",
            Int::class.javaPrimitiveType,
            Int::class.javaPrimitiveType,
            ByteArray::class.java,
            object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    val len = param.args[1] as Int
                    val data = param.args[2] as? ByteArray ?: return
                    val hex = data.take(minOf(len, 128)).joinToString(" ") { "%02X".format(it) }
                    Log.d("R1_SNIFF", "RX_IN  (len=$len): $hex")
                }
            }
        )
    }
}
