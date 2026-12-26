package demo.secure.crypto;

import io.micronaut.context.annotation.Context;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Value;

import java.nio.file.Path;

@Factory
public class CryptoFactory {
    @Context
    FieldCrypto fieldCrypto(@Property(name = "crypto.aead-keyset-path") String aeadPath,
                            @Property(name = "crypto.prf-keyset-path") String prfPath,
                            @Value("${crypto.vault.enabled:false}") boolean vaultEnabled,
                            @Value("${crypto.vault.address:`" + VaultTransitAead.DEFAULT_ADDRESS + "`}") String address,
                            @Value("${crypto.vault.token:}") String token,
                            @Value("${crypto.vault.key-name:" + VaultTransitAead.DEFAULT_KEY_NAME + "}") String keyName) {
        KeysetStore store = vaultEnabled
                ? KeysetStore.encryptedWith(new VaultTransitAead(address, token, keyName))
                : KeysetStore.plainFiles();
        return new FieldCrypto(
                store.read(Path.of(aeadPath), KeysetStore.AEAD),
                store.read(Path.of(prfPath), KeysetStore.PRF));
    }
}
