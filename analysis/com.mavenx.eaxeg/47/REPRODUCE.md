# Reproduce

1. GET the fixed KDE invent snippet URL (see MANIFEST.json).
2. Base64-decode, AES-256-CBC/PKCS7 decrypt with
   key SHA-256("border004869AND"), IV zero -> catalog JSON.
3. For each server, Base64-decode and AES-256-CBC/PKCS7 decrypt
   ServerHost/Username/Password/Payload/SNI/ProxyIP/ChaveKey/
   NameServer/DNS with key SHA-256(8 spaces), IV zero.
Or run decoders/Python/apps/MavenX_Shield/mavenx_shield.py on the
downloaded/imported body. No credentials or tokens involved.
