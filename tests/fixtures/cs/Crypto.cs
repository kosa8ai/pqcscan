using System.Security.Cryptography;
var rsa = RSA.Create(3072);
var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var ecdh = ECDiffieHellman.Create();
var aes = Aes.Create();
