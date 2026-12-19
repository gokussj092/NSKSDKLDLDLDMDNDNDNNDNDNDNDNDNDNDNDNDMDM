# Reproducir

1. Descomprimir el .apks (base + arm64/es/xhdpi); manifiesto binario:
   net.catnet.vpn, 1.3.9, versionCode 43, minSdk 32, targetSdk 36.
2. JADX single-class (j 1, Xmx1536m; completo muere OOM ~56%):
   net.xj.vpn.api.ApiClient, net.xj.vpn.data.XjConfigCodec,
   GcpHostUpdateCodec, ServerConfigRepository, MobileApiService.
3. Preflight GET app-update con app_key=pussy_vpn y
   current_version_code=43 + cabeceras estáticas: 200
   integrity_required=true. GET servers con las mismas: 403
   modified_app=true. No enviar token de integridad fabricado.
4. Sintéticos .xj/xj:///xjgcp:// con export_* del decoder XJ existente
   y los 41 campos ServerDto de 43; importar y comparar hojas.
