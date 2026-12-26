package demo.secure.crypto;

import demo.secure.detect.DecryptSensors;
import io.micronaut.core.convert.ConversionContext;
import io.micronaut.data.model.runtime.convert.AttributeConverter;
import org.jspecify.annotations.Nullable;

/** A {@code String} field in the entity, {@code BYTEA} ciphertext in the database. */
public abstract class EncryptedStringConverter implements AttributeConverter<String, byte[]> {

    private final FieldCrypto crypto;
    private final String context;
    private final DecryptSensors.Column sensors;

    protected EncryptedStringConverter(FieldCrypto crypto, DecryptSensors sensors, String context) {
        this.crypto = crypto;
        this.context = context;
        this.sensors = sensors.column(context);
    }

    @Override
    public byte @Nullable [] convertToPersistedValue(@Nullable String value, ConversionContext conversionContext) {
        return value == null ? null : crypto.encrypt(value, context);
    }

    @Override
    public @Nullable String convertToEntityValue(byte @Nullable [] value, ConversionContext conversionContext) {
        if (value == null) {
            return null;
        }
        String plain = crypto.decrypt(value, context);
        sensors.decrypted(plain); // decryption counter and trap check
        return plain;
    }
}
