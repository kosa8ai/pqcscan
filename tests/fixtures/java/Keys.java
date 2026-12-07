import java.security.*;
import javax.crypto.*;
class Keys {
  void run() throws Exception {
    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
    g.initialize(1024);
    KeyAgreement ka = KeyAgreement.getInstance("ECDH");
    Signature s = Signature.getInstance("SHA256withECDSA");
    Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    Cipher a = Cipher.getInstance("AES/GCM/NoPadding");
  }
}
