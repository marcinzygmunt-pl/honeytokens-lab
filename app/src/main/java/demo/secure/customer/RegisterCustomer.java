package demo.secure.customer;

import io.micronaut.serde.annotation.Serdeable;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;

@Serdeable
public record RegisterCustomer(
        // No characters that can open an HTML tag or attribute: the API returns the name as it was sent (stored XSS).
        @NotBlank @Pattern(regexp = "[^<>&\"`]{1,100}") String fullName,
        @NotNull @Pattern(regexp = "\\d{13,19}") String cardNumber,
        @NotNull @Pattern(regexp = "(0[1-9]|1[0-2])/\\d{2}") String expiry,
        @NotBlank @Email String email) {

    /** By default a record would print all its fields. */
    @Override
    public String toString() {
        return "RegisterCustomer[***]";
    }
}
