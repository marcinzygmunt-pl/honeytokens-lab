package demo.secure.crypto;

import com.google.crypto.tink.KeysetHandle;

import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.function.Supplier;

public final class KeysetTool {
    private static final String USAGE = "Usage: generate <dir> | add-aead <dir> "
            + "| promote-aead <dir> <keyId> | disable-aead <dir> <keyId> | enable-aead <dir> <keyId>";

    private KeysetTool() {
    }

    public static void main(String[] args) {
        run(System.out, storeFrom(System.getenv()), args);
    }

    static KeysetStore storeFrom(Map<String, String> environment) {
        if (!"true".equalsIgnoreCase(environment.get("VAULT_ENABLED"))) {
            return KeysetStore.plainFiles();
        }
        return KeysetStore.encryptedWith(new VaultTransitAead(
                environment.getOrDefault("VAULT_ADDR", VaultTransitAead.DEFAULT_ADDRESS),
                environment.get("VAULT_TOKEN"),
                environment.getOrDefault("VAULT_KEY_NAME", VaultTransitAead.DEFAULT_KEY_NAME)));
    }

    static void run(PrintStream out, String... args) {
        run(out, KeysetStore.plainFiles(), args);
    }

    public static void run(PrintStream out, KeysetStore store, String... args) {
        if (args.length < 2) {
            throw new IllegalArgumentException(USAGE);
        }
        Path dir = Path.of(args[1]);
        Path aead = dir.resolve(Keysets.AEAD_FILE);
        switch (args[0]) {
            case "generate" -> {
                createIfMissing(out, store, aead, KeysetStore.AEAD, Keysets::newAeadKeyset);
                createIfMissing(out, store, dir.resolve(Keysets.PRF_FILE), KeysetStore.PRF, Keysets::newPrfKeyset);
            }
            case "add-aead" -> {
                KeysetHandle updated = Keysets.addAeadKey(store.read(aead, KeysetStore.AEAD));
                store.write(updated, aead, KeysetStore.AEAD);
                int added = updated.getAt(updated.size() - 1).getId();
                out.println("Added secondary key " + added + ". The primary key is unchanged.");
                out.println("Restart all instances, then: ./gradlew promoteAeadKey -PkeyId=" + added);
                describe(out, updated);
            }
            case "promote-aead" -> {
                KeysetHandle updated = Keysets.promote(store.read(aead, KeysetStore.AEAD), keyId(args));
                store.write(updated, aead, KeysetStore.AEAD);
                out.println("New primary key set. Restart all instances, "
                        + "then: POST /admin/rotation/reencrypt");
                describe(out, updated);
            }
            case "disable-aead", "enable-aead" -> {
                boolean enable = args[0].equals("enable-aead");
                KeysetHandle updated = Keysets.setEnabled(store.read(aead, KeysetStore.AEAD), keyId(args), enable);
                store.write(updated, aead, KeysetStore.AEAD);
                out.println("Key " + (enable ? "enabled" : "disabled") + ". Restart all instances.");
                if (!enable) {
                    out.println("Backups made before re-encryption still need it.");
                }
                describe(out, updated);
            }
            default -> throw new IllegalArgumentException(USAGE);
        }
    }

    private static int keyId(String[] args) {
        if (args.length < 3) {
            throw new IllegalArgumentException(USAGE);
        }
        return Integer.parseInt(args[2]);
    }

    private static void createIfMissing(PrintStream out, KeysetStore store, Path path, String purpose,
                                        Supplier<KeysetHandle> newKeyset) {
        Path target = store.fileFor(path);
        if (Files.exists(target)) {
            out.println("Keeping the existing keyset: " + target);
        } else if (store.encrypted() && Files.exists(path)) {
            store.write(Keysets.read(path), path, purpose);
            out.println("Encrypted the existing keyset: " + path + " -> " + target);
            out.println("  The keys did not change and the plaintext file stays. "
                    + "Do not delete it while Vault runs in dev mode.");
        } else {
            store.write(newKeyset.get(), path, purpose);
            out.println("Created keyset: " + target);
        }
    }

    private static void describe(PrintStream out, KeysetHandle handle) {
        for (int i = 0; i < handle.size(); i++) {
            KeysetHandle.Entry entry = handle.getAt(i);
            out.println("  " + entry.getId() + "  " + entry.getStatus() + (entry.isPrimary() ? "  primary" : ""));
        }
    }
}
