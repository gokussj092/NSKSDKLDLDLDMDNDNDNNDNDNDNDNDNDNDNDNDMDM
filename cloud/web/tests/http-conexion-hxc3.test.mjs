import test from "node:test";
import assert from "node:assert/strict";
import {createCipheriv,createHmac,generateKeyPairSync,pbkdf2Sync,randomBytes,sign} from "node:crypto";
import {gzipSync} from "node:zlib";
import {HTTP_CONEXION_HXC3_SOURCE,httpConexionHxc3Configured,
 isHttpConexionHxc3,decryptHttpConexionHxc3,
 packHttpConexionHxc3Catalog} from "../lib/http-conexion-hxc3.mjs";

function fixture(){
 const {publicKey,privateKey}=generateKeyPairSync("ed25519");
 const der=publicKey.export({format:"der",type:"spki"});
 const secrets={master:randomBytes(48),binding:randomBytes(32),
  cert:randomBytes(32),ed25519:der.subarray(der.length-32)};
 const env={SPDECODE_HTTP_CONEXION_HXC3_SECRET:Buffer.from(JSON.stringify(
  Object.fromEntries(Object.entries(secrets).map(([k,v])=>[k,v.toString("base64")])))).toString("base64")};
 const doc={Version:"9",ReleaseNotes:"synthetic",
  Servers:[{Name:"Synthetic",ServerIP:"sealed-field"}]};
 const salt=randomBytes(32),nonce=randomBytes(12),version=9;
 const header=Buffer.alloc(10);header.write("HXC3",0,"latin1");
 header.writeUInt16BE(3,4);header.writeUInt32BE(version,6);
 const aad=Buffer.concat([header,salt,nonce]);
 const versionBe=Buffer.alloc(4);versionBe.writeUInt32BE(version);
 const info=Buffer.concat([Buffer.from("HXC3|v3|"),versionBe,
  Buffer.from("|"),secrets.binding,Buffer.from("|"),secrets.cert]);
 const ikm=pbkdf2Sync(secrets.master,salt,120000,32,"sha256");
 const prk=createHmac("sha256",salt).update(ikm).digest();
 const key=createHmac("sha256",prk)
  .update(Buffer.concat([info,Buffer.from([1])])).digest();
 const cipher=createCipheriv("aes-256-gcm",key,nonce);
 cipher.setAAD(aad);
 const ct=Buffer.concat([cipher.update(gzipSync(JSON.stringify(doc))),
  cipher.final(),cipher.getAuthTag()]);
 const body=Buffer.concat([aad,ct]);
 const file=Buffer.concat([body,sign(null,body,privateKey)]);
 return {env,doc,file};
}

test("HTTP Conexión HXC3 synthetic catalog opens complete",()=>{
 const {env,doc,file}=fixture();
 assert.equal(HTTP_CONEXION_HXC3_SOURCE,
  "https://raw.githubusercontent.com/soportecrisdev/Gen/main/catalog_v3.hxc3");
 assert.equal(httpConexionHxc3Configured(env),true);
 assert.equal(isHttpConexionHxc3(file),true);
 const json=decryptHttpConexionHxc3(file,env);
 assert.deepEqual(JSON.parse(json.toString()),doc);
 const bundle=JSON.parse(packHttpConexionHxc3Catalog(json).toString());
 assert.equal(bundle.kind,"spdecode-http-conexion-hxc3-v2");
 assert.deepEqual(JSON.parse(Buffer.from(bundle.catalogBase64,"base64").toString()),doc);
 assert(!JSON.stringify(bundle).includes(env.SPDECODE_HTTP_CONEXION_HXC3_SECRET));
});

test("HTTP Conexión HXC3 fails closed without secret and on tamper",()=>{
 const {env,file}=fixture();
 assert.equal(httpConexionHxc3Configured({}),false);
 assert.equal(httpConexionHxc3Configured(
  {SPDECODE_HTTP_CONEXION_HXC3_SECRET:"not-a-secret"}),false);
 assert.throws(()=>decryptHttpConexionHxc3(file,{}),
  /REMOTE_NOT_CONFIGURED/);
 const bad=Buffer.from(file);bad[80]^=1;
 assert.throws(()=>decryptHttpConexionHxc3(bad,env),
  /INVALID_HTTP_CONEXION_CATALOG/);
 assert.equal(isHttpConexionHxc3(Buffer.from("synthetic ciphertext")),false);
});
