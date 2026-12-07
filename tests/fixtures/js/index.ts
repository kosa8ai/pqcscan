import crypto from "node:crypto";
const { publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
const ecdh = crypto.createECDH("prime256v1");
const kp = crypto.generateKeyPairSync("x25519");
const ct = crypto.publicEncrypt(publicKey, Buffer.from("x"));
const key = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
const token = jwt.sign(payload, secret, { algorithm: "ES256" });
const hmac = jwt.sign(payload, secret, { algorithm: "HS256" });
