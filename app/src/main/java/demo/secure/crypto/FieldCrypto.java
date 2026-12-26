package demo.secure.crypto;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.prf.PrfSet;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;

import static java.nio.charset.StandardCharsets.UTF_8;

public final class FieldCrypto {
    private static final int BLIND_INDEX_LENGTH = 16;

    private final Aead aead;
    private final PrfSet prf;
    private final int primaryKeyId;

    public FieldCrypto(KeysetHandle aeadKeyset, KeysetHandle prfKeyset) {
        try {
            this.aead = aeadKeyset.getPrimitive(RegistryConfiguration.get(), Aead.class);
            this.prf = prfKeyset.getPrimitive(RegistryConfiguration.get(), PrfSet.class);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Keyset does not match its intended use", e);
        }
        this.primaryKeyId = aeadKeyset.getPrimary().getId();
    }

    public byte[] encrypt(String plaintext, String context) {
        try {
            return aead.encrypt(plaintext.getBytes(UTF_8), context.getBytes(UTF_8));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Encryption failed (" + context + ")", e);
        }
    }

    public String decrypt(byte[] ciphertext, String context) {
        try {
            return new String(aead.decrypt(ciphertext, context.getBytes(UTF_8)), UTF_8);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Decryption failed (" + context + ")", e);
        }
    }

    public byte[] blindIndex(String normalizedValue, String context) {
        byte[] contextBytes = context.getBytes(UTF_8);
        byte[] value = normalizedValue.getBytes(UTF_8);
        byte[] input = ByteBuffer.allocate(Integer.BYTES + contextBytes.length + value.length)
                .putInt(contextBytes.length)
                .put(contextBytes)
                .put(value)
                .array();
        try {
            return prf.computePrimary(input, BLIND_INDEX_LENGTH);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Could not compute the blind index (" + context + ")", e);
        }
    }

    public int primaryKeyId() {
        return primaryKeyId;
    }
}
