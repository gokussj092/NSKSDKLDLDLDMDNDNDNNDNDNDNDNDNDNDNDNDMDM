#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Jeph-BF VPN (com.jptvpn.app) 1.2.0/code 120.

Metodo extraido de assets/index.html (WebView) del APK:

Archivo .jpt y texto jpt:// (mismo contenido; el archivo es el enlace):
  "jpt://" + Base64 estandar(UTF-8(JSON)) + "#" + nombre
  JSON v1: {"v":1,"s":{"name","type","raw"|"ssh":{...}},"exp":ms,
  "hw":[HWID...],"hide":bool,"pw":hash,"msg":"","cmsg":""}
  Variante SSH directa: {"ns","dns","key","host","pssh","pdns","user","pass"}
  NO hay cifrado: exp/hw/hide son chequeos del cliente y "pw" es solo un
  hash (H() de la app) que se compara al importar; el JSON va en claro
  dentro del Base64. Por eso todo .jpt/jpt:// abre completo offline,
  tambien expirado, con HWID ajeno, oculto o con contrasena.
  El enlace interno s.raw (vmess/vless/trojan/ss) se expande en "decoded".

Catalogo integrado (sin endpoint vivo): 2 servidores VLESS (SERVEUR 1/2)
cifrados en el JS como ENC/ENC_S2, XOR con clave repetida de 24 bytes
(SE[i] ^ 0x5A, la misma clave HMAC de los codigos de activacion
JPT-XXX-XXX offline). decode_catalog() los entrega completos, 0 sellados.
Sin nube: el acceso se vende por WhatsApp (codigo o .jpt), sin descarga.

Uso: python3 jeph_bf_vpn.py <archivo.jpt> [-o salida.json]
     python3 jeph_bf_vpn.py --catalog
"""
import argparse, base64, binascii, json, sys
from urllib.parse import urlparse, parse_qsl, unquote

_SE = [133, 180, 160, 88, 18, 185, 228, 127, 227, 206, 12, 78, 49, 99, 255, 230, 177, 135, 199, 138, 156, 91, 175, 203]
_ENC = [169, 130, 159, 113, 59, 217, 145, 10, 219, 242, 48, 113, 94, 9, 149, 132, 198, 237, 175, 230, 163, 44, 193, 160, 238, 141, 215, 59, 123, 214, 143, 8, 143, 245, 100, 32, 14, 14, 199, 141, 142, 229, 171, 225, 134, 96, 133, 248, 242, 141, 149, 108, 38, 134, 221, 81, 151, 251, 36, 117, 5, 94, 192, 146, 137, 187, 179, 180, 163, 121, 216, 163, 241, 152, 147, 114, 101, 144, 200, 87, 151, 247, 57, 121, 81, 13, 145, 143, 212, 169, 228, 160, 163, 60, 130, 226, 249, 157, 159, 97, 61, 145, 215, 81, 192, 169, 34, 120, 24, 31, 214, 210, 130, 224, 249, 181, 190, 44, 199, 191, 169, 135, 138, 47, 59, 149, 204, 11, 218, 251, 59, 50, 3, 86, 214, 200, 214, 185, 248, 168, 235, 51, 219, 231, 182, 158, 215, 113, 62, 145, 144, 70, 214, 249, 112, 100, 10, 77, 205, 129, 206, 239, 219, 177, 168, 120, 208, 163, 153, 152, 147, 114, 101, 128, 210, 76, 220, 250, 34, 103, 27, 75, 192, 210, 130, 168, 240, 245, 244, 71, 148, 255, 166, 154, 146, 107, 38, 132, 155, 23, 255, 178, 48, 100, 86, 90, 205, 206, 132, 176, 248, 243, 176, 104, 133, 188, 188, 130, 147, 103, 38, 151, 205, 85, 203, 241, 56, 125, 30, 84, 128, 142, 219, 240, 184, 226, 246, 87, 153, 244, 172, 157]
_ENC_S2 = [169, 130, 159, 113, 59, 217, 145, 10, 140, 242, 48, 32, 94, 10, 149, 136, 198, 235, 248, 233, 243, 44, 193, 161, 234, 219, 215, 59, 124, 128, 141, 8, 220, 162, 111, 35, 82, 0, 195, 222, 221, 191, 248, 233, 134, 96, 133, 248, 242, 141, 149, 108, 38, 134, 221, 81, 151, 251, 36, 117, 5, 94, 192, 146, 137, 187, 179, 180, 163, 121, 216, 163, 241, 152, 147, 114, 101, 144, 200, 87, 151, 247, 57, 121, 81, 13, 145, 143, 212, 169, 228, 160, 163, 60, 130, 226, 249, 157, 159, 97, 61, 145, 215, 81, 192, 169, 34, 120, 24, 31, 214, 210, 130, 224, 249, 181, 190, 44, 199, 191, 169, 135, 138, 47, 59, 149, 204, 11, 218, 251, 59, 50, 3, 86, 214, 200, 214, 185, 248, 168, 235, 51, 219, 231, 182, 158, 215, 113, 62, 145, 144, 70, 214, 249, 112, 100, 10, 77, 205, 129, 206, 239, 219, 177, 168, 120, 208, 163, 153, 152, 147, 114, 101, 181, 247, 117, 202, 241, 36, 98, 14, 76, 215, 153, 217, 155, 252, 190, 191, 117, 157, 248, 177, 137, 223, 48, 14, 197, 216, 85, 132, 247, 62, 102, 4, 84, 192, 159, 157, 180, 237, 253, 144, 72, 165, 226, 186, 156, 140, 103, 61, 145, 155, 23, 137, 185, 115, 38, 91, 111, 201, 217, 152, 174]

class JephDecodeError(ValueError):
    code = "DECODE_FAILED"

def _h(x):
    # H() de la app (hash de contrasena del export), aritmetica JS 32-bit.
    def imul(a,b):
        v=(a&0xFFFFFFFF)*(b&0xFFFFFFFF)&0xFFFFFFFF
        return v-0x100000000 if v>=0x80000000 else v
    def s32(v):
        v&=0xFFFFFFFF; return v-0x100000000 if v>=0x80000000 else v
    a,b=3735928559-0x100000000,1103547991
    for ch in x:
        c=ord(ch); a=imul(a^c,2654435761); b=imul(b^c,1597334677)
    a=s32(imul(a^((a&0xFFFFFFFF)>>16),2246822507)^imul(b^((b&0xFFFFFFFF)>>13),3266489909))
    b=s32(imul(b^((b&0xFFFFFFFF)>>16),2246822507)^imul(a^((a&0xFFFFFFFF)>>13),3266489909))
    val=4294967296*(2097151&b)+(a&0xFFFFFFFF)
    digits="0123456789abcdefghijklmnopqrstuvwxyz"; out=""
    while val: out=digits[val%36]+out; val//=36
    return out or "0"

def _b64json(text):
    t="".join(text.split()).replace("-","+").replace("_","/")
    t+="="*(-len(t)%4)
    try: raw=base64.b64decode(t,validate=True)
    except (ValueError,binascii.Error) as e: raise JephDecodeError("bad base64") from e
    try: obj=json.loads(raw.decode("utf-8"))
    except (ValueError,UnicodeDecodeError) as e: raise JephDecodeError("bad json") from e
    if not isinstance(obj,dict): raise JephDecodeError("payload not object")
    return obj

def _parse_link(raw):
    """Expande vmess/vless/trojan/ss como parseNative() de la app."""
    if not isinstance(raw,str): return None
    core=raw.split("#",1)[0].strip(); low=core.lower()
    try:
        if low.startswith("vmess://"):
            j=_b64json(core[8:]); return {"type":"VMESS",**j}
        u=urlparse(core)
        if u.scheme.lower() in ("vless","trojan"):
            return {"type":u.scheme.upper(),"host":u.hostname,"port":u.port,
                     "id":unquote(u.username or ""),"params":dict(parse_qsl(u.query)),
                     "name":unquote(raw.split("#",1)[1]) if "#" in raw else ""}
        if low.startswith("ss://"):
            body=core[5:].split("?",1)[0].rstrip("/")
            if "@" in body:
                ui,hp=body.rsplit("@",1); ud=unquote(ui)
                if ":" not in ud:
                    t=ui.replace("-","+").replace("_","/"); t+="="*(-len(t)%4)
                    ud=base64.b64decode(t).decode("utf-8")
            else:
                t=body.replace("-","+").replace("_","/"); t+="="*(-len(t)%4)
                d=base64.b64decode(t).decode("utf-8"); ud,hp=d.rsplit("@",1)
            meth,pw=ud.split(":",1); hu=urlparse("//"+hp)
            return {"type":"Shadowsocks","host":hu.hostname,"port":hu.port,
                     "method":meth,"password":pw,"name":unquote(raw.split("#",1)[1]) if "#" in raw else ""}
    except Exception:
        return None
    return None

def _expand(obj):
    out=dict(obj)
    s=out.get("s")
    if isinstance(s,dict) and isinstance(s.get("raw"),str):
        dec=_parse_link(s["raw"])
        if dec is not None: out["s"]={**s,"decoded":dec}
    return out

def decode(raw, password=None):
    """Decodifica .jpt (bytes) o jpt:// (bytes/str). Completo, 0 sellados."""
    if isinstance(raw,(bytes,bytearray)):
        try: text=bytes(raw).decode("utf-8-sig")
        except UnicodeDecodeError as e: raise JephDecodeError("not utf-8 text") from e
    else: text=str(raw)
    lines=[l.strip() for l in text.splitlines() if l.strip()]
    if not lines: raise JephDecodeError("empty")
    docs=[]
    for line in lines:
        if not line.lower().startswith("jpt://"):
            raise JephDecodeError("missing jpt:// prefix")
        payload=line[6:].split("#",1)[0]
        obj=_b64json(payload)
        if not ((obj.get("v")==1 and isinstance(obj.get("s"),dict)) or obj.get("ns")):
            raise JephDecodeError("unknown jpt payload")
        if password and obj.get("pw") and _h(password)!=obj["pw"]:
            err=JephDecodeError("wrong password"); err.code="AUTH_FAILED"; raise err
        docs.append(_expand(obj))
    return docs[0] if len(docs)==1 else {"count":len(docs),"servers":docs}

def _srv(enc):
    key=[x^0x5A for x in _SE]
    return bytes(b^key[i%len(key)] for i,b in enumerate(enc)).decode("utf-8")

def decode_catalog():
    """Catalogo integrado completo: SERVEUR 1 y SERVEUR 2 (VLESS)."""
    servers=[]
    for net,(name,enc) in enumerate((("SERVEUR 1",_ENC),("SERVEUR 2",_ENC_S2))):
        raw=_srv(enc)
        servers.append({"name":name,"net":net,"type":"vless","raw":raw,
                         "decoded":_parse_link(raw)})
    return {"servers":servers}

def main(argv=None):
    p=argparse.ArgumentParser(); p.add_argument("file",nargs="?")
    p.add_argument("-o","--output"); p.add_argument("--catalog",action="store_true")
    a=p.parse_args(argv)
    if a.catalog: doc=decode_catalog()
    elif a.file:
        with open(a.file,"rb") as f: doc=decode(f.read())
    else: p.error("file or --catalog required")
    text=json.dumps(doc,ensure_ascii=False,indent=2)
    if a.output:
        with open(a.output,"w",encoding="utf-8") as f: f.write(text+"\n")
    else: print(text)
    return 0

if __name__=="__main__":
    sys.exit(main())
