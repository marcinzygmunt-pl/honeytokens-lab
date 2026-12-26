package demo.secure.crypto;

import java.security.GeneralSecurityException;

final class VaultException extends GeneralSecurityException {
    VaultException(String message) {
        super(message);
    }

    VaultException(String message, Throwable cause) {
        super(message, cause);
    }
}
