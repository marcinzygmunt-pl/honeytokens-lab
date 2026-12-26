package demo.secure.customer;

import io.micronaut.serde.annotation.Serdeable;

/** The view for the API: card number and email masked, the expiry date never returned. */
@Serdeable
public record CustomerView(Long id, String fullName, String cardNumber, String email) {

    static CustomerView of(Customer customer) {
        return new CustomerView(customer.id(), customer.fullName(),
                maskCardNumber(customer.cardNumber()), maskEmail(customer.email()));
    }

    private static String maskCardNumber(String cardNumber) {
        return "*".repeat(cardNumber.length() - 4) + cardNumber.substring(cardNumber.length() - 4);
    }

    private static String maskEmail(String email) {
        int at = email.lastIndexOf('@');
        return email.substring(0, email.offsetByCodePoints(0, 1)) + "***" + email.substring(at);
    }
}
