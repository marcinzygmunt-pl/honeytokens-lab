package demo.secure.crypto;

import demo.secure.detect.DecryptSensors;
import jakarta.inject.Singleton;

@Singleton
public class CardNumberConverter extends EncryptedStringConverter {

    public static final String CONTEXT = "customer.card_number";

    public CardNumberConverter(FieldCrypto crypto, DecryptSensors sensors) {
        super(crypto, sensors, CONTEXT);
    }
}
