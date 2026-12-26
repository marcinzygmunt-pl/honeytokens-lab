package demo.secure.crypto;

import demo.secure.detect.DecryptSensors;
import jakarta.inject.Singleton;

/** Card expiry date (MM/YY): encrypted, without a blind index, never returned by the API. */
@Singleton
public class ExpiryConverter extends EncryptedStringConverter {

    public static final String CONTEXT = "customer.expiry";

    public ExpiryConverter(FieldCrypto crypto, DecryptSensors sensors) {
        super(crypto, sensors, CONTEXT);
    }
}
