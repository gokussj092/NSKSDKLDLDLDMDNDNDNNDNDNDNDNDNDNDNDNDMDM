package com.ghostdeveloper.spdecode.cloud

/** Wire IDs. Native code owns the only API destination. */
internal object CloudOperation {
    const val CHALLENGE = 1
    const val SESSION = 2
    const val IDENTITY = 4
    const val FILE = 5
    const val TEXT = 6
    const val IMPORT_CLOUD = 7
    const val IMPORT_HTTP_CUSTOM = 8
    const val IMPORT_CATALOG = 9
    const val CATALOG = 10
    const val ICON = 11
    const val DECODE_SERVER = 12
    const val WATCH = 13
    const val WHATS_NEW = 14
    const val TELEMETRY = 15
    const val ACTION_CHALLENGE = 16
    const val NOTIFICATIONS = 17
    const val CATALOG_MANIFEST = 19
    const val CATALOG_CHUNK = 20
    const val APK_QA_START = 21
    const val APK_QA_CHUNK = 22
    const val APK_QA_FINISH = 23
    const val APK_QA_RESULT = 24
    const val APP_ANALYSIS_PREFLIGHT = 25
    const val APP_ANALYSIS_START = 26
    const val APP_ANALYSIS_CHUNK = 27
    const val APP_ANALYSIS_FINISH = 28
    const val APP_ANALYSIS_STATUS = 29
    const val APP_ANALYSIS_HISTORY = 30
    const val ADS_REPORT = 31
}
