package demo.secure.crypto;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeyStatus;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import com.google.crypto.tink.prf.PredefinedPrfParameters;
import com.google.crypto.tink.prf.PrfConfig;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;

public final class Keysets {
    public static final String AEAD_FILE = "aead-keyset.json";
    public static final String PRF_FILE = "prf-keyset.json";

    static {
        try {
            AeadConfig.register();
            PrfConfig.register();
        } catch (GeneralSecurityException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private Keysets() {
    }

    public static KeysetHandle newAeadKeyset() {
        try {
            return KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM, RegistryConfiguration.get());
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Could not generate the AEAD keyset", e);
        }
    }

    public static KeysetHandle newPrfKeyset() {
        try {
            return KeysetHandle.generateNew(PredefinedPrfParameters.HMAC_SHA256_PRF, RegistryConfiguration.get());
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Could not generate the PRF keyset", e);
        }
    }

    public static KeysetHandle addAeadKey(KeysetHandle current) {
        try {
            return KeysetHandle.newBuilder(current)
                    .addEntry(KeysetHandle.generateEntryFromParameters(PredefinedAeadParameters.AES256_GCM)
                            .withRandomId())
                    .build();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Could not add a key to the keyset", e);
        }
    }

    public static KeysetHandle promote(KeysetHandle current, int keyId) {
        KeysetHandle.Builder builder = KeysetHandle.newBuilder(current);
        for (int i = 0; i < current.size(); i++) {
            if (current.getAt(i).getId() == keyId) {
                builder.getAt(i).makePrimary();
                try {
                    return builder.build();
                } catch (GeneralSecurityException e) {
                    throw new CryptoException("Could not set the primary key " + keyId, e);
                }
            }
        }
        throw new CryptoException("The keyset has no key with ID " + keyId);
    }

    public static KeysetHandle setEnabled(KeysetHandle current, int keyId, boolean enabled) {
        KeysetHandle.Builder builder = KeysetHandle.newBuilder(current);
        for (int i = 0; i < current.size(); i++) {
            if (current.getAt(i).getId() == keyId) {
                if (!enabled && current.getAt(i).isPrimary()) {
                    throw new CryptoException("Cannot disable the primary key " + keyId);
                }
                builder.getAt(i).setStatus(enabled ? KeyStatus.ENABLED : KeyStatus.DISABLED);
                try {
                    return builder.build();
                } catch (GeneralSecurityException e) {
                    throw new CryptoException("Could not change the state of key " + keyId, e);
                }
            }
        }
        throw new CryptoException("The keyset has no key with ID " + keyId);
    }

    public static void write(KeysetHandle handle, Path path) {
        try {
            writeAtomically(TinkJsonProtoKeysetFormat.serializeKeyset(
                    handle, RegistryConfiguration.get(), InsecureSecretKeyAccess.get()), path);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Could not serialize keyset " + path, e);
        }
    }

    static void writeEncrypted(KeysetHandle handle, Path path, Aead masterKey, byte[] associatedData) {
        try {
            writeAtomically(TinkJsonProtoKeysetFormat.serializeEncryptedKeyset(
                    handle, masterKey, associatedData, RegistryConfiguration.get()), path);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Could not encrypt keyset " + path + reason(e), e);
        }
    }

    static KeysetHandle readEncrypted(Path path, Aead masterKey, byte[] associatedData) {
        if (!Files.isRegularFile(path)) {
            throw new CryptoException("Encrypted keyset not found: " + path.toAbsolutePath()
                    + ". With VAULT_ENABLED=true set, run: ./gradlew generateKeys");
        }
        try {
            return TinkJsonProtoKeysetFormat.parseEncryptedKeyset(
                    Files.readString(path), masterKey, associatedData, RegistryConfiguration.get());
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read keyset " + path.toAbsolutePath(), e);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Could not decrypt keyset " + path.toAbsolutePath() + reason(e));
        }
    }

    static Path encryptedPath(Path path) {
        String name = path.getFileName().toString();
        if (name.endsWith(".enc.json")) {
            return path;
        }
        String base = name.endsWith(".json") ? name.substring(0, name.length() - ".json".length()) : name;
        return path.resolveSibling(base + ".enc.json");
    }

    private static String reason(Throwable error) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            if (t instanceof VaultException) {
                return ". " + t.getMessage();
            }
        }
        return "";
    }

    private static void writeAtomically(String json, Path path) {
        try {
            Path dir = path.toAbsolutePath().getParent();
            Files.createDirectories(dir);
            FileAttribute<?>[] ownerOnly = dir.getFileSystem().supportedFileAttributeViews().contains("posix")
                    ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(
                            PosixFilePermissions.fromString("rw-------"))}
                    : new FileAttribute<?>[0];
            Path tmp = Files.createTempFile(dir, "keyset-", ".tmp", ownerOnly);
            try {
                Files.writeString(tmp, json);
                Files.move(tmp, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } finally {
                Files.deleteIfExists(tmp);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Could not write keyset " + path, e);
        }
    }

    public static KeysetHandle read(Path path) {
        if (!Files.isRegularFile(path)) {
            if (Files.isRegularFile(encryptedPath(path))) {
                throw new CryptoException("Only Vault-encrypted keys exist: "
                        + encryptedPath(path).toAbsolutePath() + ". Set VAULT_ENABLED=true");
            }
            throw new CryptoException("Keyset file not found: " + path.toAbsolutePath()
                    + ". Generate the keys: ./gradlew generateKeys");
        }
        try {
            return TinkJsonProtoKeysetFormat.parseKeyset(
                    Files.readString(path), RegistryConfiguration.get(), InsecureSecretKeyAccess.get());
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read keyset " + path.toAbsolutePath(), e);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Invalid keyset: " + path.toAbsolutePath());
        }
    }
}
