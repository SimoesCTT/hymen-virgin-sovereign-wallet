package com.simoesctt.virginwallet

/** JNI bridge to the Rust vault core. All cryptography lives in Rust. */
object RustCore {
    init { System.loadLibrary("hymen_wallet_core") }
    external fun nativeCreate(path: String, password: String): String
    external fun nativeList(path: String, password: String): String
    external fun nativeAdd(path: String, password: String, title: String, kind: String,
                           secret: String, note: String, created: String, pro: Boolean): String
    external fun nativeReveal(path: String, password: String, title: String): String
    external fun nativeRemove(path: String, password: String, title: String): String
    external fun nativeVerifyPro(code: String, todayYyyymm: String): String
}

object VaultRules {
    const val FREE_ENTRY_LIMIT = 10
    const val PRO_PRICE_USD_MONTH = 9
    const val SUPPORT_EMAIL = "amexsimoes@gmail.com"
    fun canAdd(entryCount: Int, pro: Boolean): Boolean = pro || entryCount < FREE_ENTRY_LIMIT
    fun upsell(): String =
        "Free limit reached: $FREE_ENTRY_LIMIT entries. HYMEN Virgin Sovereign Wallet Pro is " +
        "US\$9/month for unlimited entries. Email $SUPPORT_EMAIL to subscribe; " +
        "your unlock code arrives by email."
}
