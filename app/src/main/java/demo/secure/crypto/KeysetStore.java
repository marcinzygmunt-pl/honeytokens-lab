package demo.secure.crypto;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;

import java.nio.file.Path;

import static java.nio.charset.StandardCharsets.UTF_8;

public final class KeysetStore {
    public static final String AEAD = "aead-keyset";
    public static final String PRF = "prf-keyset";

    private final Aead masterKey;

    private KeysetStore(Aead masterKey) {
        this.masterKey = masterKey;
    }

    public static KeysetStore plainFiles() {
        return new KeysetStore(null);
    }

    public static KeysetStore encryptedWith(Aead masterKey) {
        return new KeysetStore(masterKey);
    }

    public boolean encrypted() {
        return masterKey != null;
    }

    public Path fileFor(Path path) {
        return encrypted() ? Keysets.encryptedPath(path) : path;
    }

    public KeysetHandle read(Path path, String purpose) {
        return encrypted()
                ? Keysets.readEncrypted(fileFor(path), masterKey, purpose.getBytes(UTF_8))
                : Keysets.read(path);
    }

    public void write(KeysetHandle handle, Path path, String purpose) {
        if (encrypted()) {
            Keysets.writeEncrypted(handle, fileFor(path), masterKey, purpose.getBytes(UTF_8));
        } else {
            Keysets.write(handle, path);
        }
    }
}
