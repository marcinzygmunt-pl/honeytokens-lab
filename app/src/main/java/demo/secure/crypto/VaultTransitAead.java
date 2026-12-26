package demo.secure.crypto;

import com.google.crypto.tink.Aead;
import io.micronaut.core.type.Argument;
import io.micronaut.json.JsonMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;

import static java.nio.charset.StandardCharsets.UTF_8;

public final class VaultTransitAead implements Aead {
    public static final String DEFAULT_ADDRESS = "http://127.0.0.1:8210";
    public static final String DEFAULT_KEY_NAME = "honeytokens-lab";

    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
    private final JsonMapper json = JsonMapper.createDefault();
    private final String address;
    private final String token;
    private final String keyName;

    public VaultTransitAead(String address, String token, String keyName) {
        if (token == null || token.isBlank()) {
            throw new CryptoException("Tryb Vault wymaga zmiennej VAULT_TOKEN");
        }
        this.address = address.endsWith("/") ? address.substring(0, address.length() - 1) : address;
        this.token = token;
        this.keyName = keyName;
    }

    @Override
    public byte[] encrypt(byte[] plaintext, byte[] associatedData) throws VaultException {
        return call("encrypt", "ciphertext", Map.of(
                "plaintext", base64(plaintext),
                "associated_data", base64(associatedData))).getBytes(UTF_8);
    }

    @Override
    public byte[] decrypt(byte[] ciphertext, byte[] associatedData) throws VaultException {
        return Base64.getDecoder().decode(call("decrypt", "plaintext", Map.of(
                "ciphertext", new String(ciphertext, UTF_8),
                "associated_data", base64(associatedData))));
    }

    private String call(String operation, String resultField, Map<String, String> body) throws VaultException {
        URI uri = URI.create(address + "/v1/transit/" + operation + "/" + keyName);
        try {
            HttpRequest request = HttpRequest.newBuilder(uri)
                    .timeout(TIMEOUT)
                    .header("X-Vault-Token", token)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(body)))
                    .build();
            HttpResponse<byte[]> response = http.send(request, HttpResponse.BodyHandlers.ofByteArray());
            Map<String, Object> answer = json.readValue(response.body(), Argument.mapOf(String.class, Object.class));
            if (response.statusCode() != 200) {
                throw new VaultException("Vault responded " + response.statusCode() + " to " + operation
                        + ": " + answer.get("errors"));
            }
            if (answer.get("data") instanceof Map<?, ?> data && data.get(resultField) instanceof String result) {
                return result;
            }
            throw new VaultException("Vault did not return the field " + resultField);
        } catch (IOException e) {
            throw new VaultException("Cannot connect to Vault: " + address, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new VaultException("The connection to Vault was interrupted", e);
        }
    }

    private static String base64(byte[] value) {
        return Base64.getEncoder().encodeToString(value);
    }
}
