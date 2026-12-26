package demo.secure.crypto;

import demo.secure.detect.DecryptSensors;
import jakarta.inject.Singleton;

@Singleton
public class FullNameConverter extends EncryptedStringConverter {

    public static final String CONTEXT = "customer.full_name";

    public FullNameConverter(FieldCrypto crypto, DecryptSensors sensors) {
        super(crypto, sensors, CONTEXT);
    }
}
