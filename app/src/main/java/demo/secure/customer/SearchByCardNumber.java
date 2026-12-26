package demo.secure.customer;

import io.micronaut.serde.annotation.Serdeable;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;

@Serdeable
public record SearchByCardNumber(@NotNull @Pattern(regexp = "\\d{13,19}") String cardNumber) {

    @Override
    public String toString() {
        return "SearchByCardNumber[***]";
    }
}
