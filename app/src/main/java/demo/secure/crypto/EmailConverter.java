package demo.secure.crypto;

import demo.secure.detect.DecryptSensors;
import jakarta.inject.Singleton;

@Singleton
public class EmailConverter extends EncryptedStringConverter {

    public static final String CONTEXT = "customer.email";

    public EmailConverter(FieldCrypto crypto, DecryptSensors sensors) {
        super(crypto, sensors, CONTEXT);
    }
}
