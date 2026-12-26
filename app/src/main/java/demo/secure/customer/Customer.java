package demo.secure.customer;

import demo.secure.crypto.EmailConverter;
import demo.secure.crypto.ExpiryConverter;
import demo.secure.crypto.FullNameConverter;
import demo.secure.crypto.CardNumberConverter;
import io.micronaut.data.annotation.GeneratedValue;
import io.micronaut.data.annotation.Id;
import io.micronaut.data.annotation.MappedEntity;
import io.micronaut.data.annotation.TypeDef;
import io.micronaut.data.model.DataType;
import org.jspecify.annotations.Nullable;

/** {@code created_at} stays out of the entity: the database sets the value. */
@MappedEntity("customer")
public record Customer(
        @Id @GeneratedValue(GeneratedValue.Type.IDENTITY) @Nullable Long id,
        @TypeDef(type = DataType.BYTE_ARRAY, converter = FullNameConverter.class) String fullName,
        @TypeDef(type = DataType.BYTE_ARRAY, converter = CardNumberConverter.class) String cardNumber,
        @TypeDef(type = DataType.BYTE_ARRAY, converter = ExpiryConverter.class) String expiry,
        @TypeDef(type = DataType.BYTE_ARRAY, converter = EmailConverter.class) String email,
        byte[] cardNumberBidx,
        byte[] emailBidx,
        int keyId) {

    /** For re-encryption: on save the converter uses the current primary key anyway. */
    public Customer withKeyId(int newKeyId) {
        return new Customer(id, fullName, cardNumber, expiry, email, cardNumberBidx, emailBidx, newKeyId);
    }

    /** No personal data: an entity can end up in a log by accident. */
    @Override
    public String toString() {
        return "Customer[id=" + id + ", keyId=" + keyId + "]";
    }
}
