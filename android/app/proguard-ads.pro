# Only included by the explicit Online AdMob build. Offline never reads this file.
# Constructed reflectively in Cloud builds; R8 must retain its binary name.
-keep class com.ghostdeveloper.spdecode.ads.AdMobAdsHost { *; }
