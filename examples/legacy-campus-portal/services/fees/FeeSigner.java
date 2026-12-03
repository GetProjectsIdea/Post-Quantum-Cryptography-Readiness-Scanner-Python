// Signs fee receipts (demo code)
import java.security.*;

public class FeeSigner {
    public static KeyPair newKeys() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(3072);
        return g.generateKeyPair();
    }

    public static byte[] sign(PrivateKey k, byte[] receipt) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(k);
        s.update(receipt);
        return s.sign();
    }

    public static byte[] digest(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-1").digest(data);
    }
}
