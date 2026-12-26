package demo.secure.detect;

import io.micronaut.context.annotation.Value;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Produces;

/**
 * The API description in OpenAPI format. Next to the real addresses it lists one fake
 * ({@link DecoyEndpointController}), and nothing but this document leads there.
 *
 * <p>Fetching the description is not an alarm: every API client does it. The addresses {@code /admin},
 * {@code /verify} and {@code /prometheus} are not listed.
 */
@Controller
public class ApiDocsController {

    private static final String TEMPLATE = """
            {
              "openapi": "3.0.3",
              "info": {"title": "Customer API", "version": "1.4.0"},
              "paths": {%s
                "/customers": {
                  "post": {
                    "summary": "Register a customer",
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/RegisterCustomer"}}}},
                    "responses": {"201": {"description": "Created"}, "409": {"description": "Card number already registered"}}
                  }
                },
                "/customers/search": {
                  "post": {
                    "summary": "Find a customer by card number",
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/SearchByCardNumber"}}}},
                    "responses": {"200": {"description": "Customer"}, "404": {"description": "Not found"}}
                  }
                },
                "%s": {
                  "get": {
                    "summary": "Export all customers with card data (back office)",
                    "parameters": [
                      {"name": "format", "in": "query", "schema": {"type": "string", "enum": ["csv", "ndjson"], "default": "csv"}},
                      {"name": "X-Export-Token", "in": "header", "required": true, "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "Export file"}, "403": {"description": "Export token required"}}
                  }
                }
              },
              "components": {%s
                "schemas": {
                  "RegisterCustomer": {
                    "type": "object",
                    "required": ["fullName", "cardNumber", "expiry", "email"],
                    "properties": {
                      "fullName": {"type": "string"},
                      "cardNumber": {"type": "string"},
                      "expiry": {"type": "string", "example": "12/29"},
                      "email": {"type": "string", "format": "email"}
                    }
                  },
                  "SearchByCardNumber": {
                    "type": "object",
                    "required": ["cardNumber"],
                    "properties": {"cardNumber": {"type": "string"}}
                  }
                }
              }
            }
            """;

    private static final String LOGIN_PATH = """

                "/login": {
                  "post": {
                    "summary": "Sign in; returns a bearer token (JWT) for the other operations",
                    "security": [],
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"type": "object", "required": ["username", "password"], "properties": {"username": {"type": "string"}, "password": {"type": "string"}}}}}},
                    "responses": {"200": {"description": "Token in access_token"}, "401": {"description": "Wrong credentials"}}
                  }
                },""";

    private static final String BEARER_SCHEME = """

                "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}},""";

    private final String document;

    /** With authentication on, the description also covers signing in and the token. */
    public ApiDocsController(@Value("${micronaut.security.enabled:false}") boolean authEnabled) {
        this.document = authEnabled
                ? TEMPLATE.formatted(LOGIN_PATH, DecoyEndpointController.PATH, BEARER_SCHEME)
                        .replace("\"info\":", "\"security\": [{\"bearer\": []}],\n  \"info\":")
                : TEMPLATE.formatted("", DecoyEndpointController.PATH, "");
    }

    /** The two addresses where tools look for an API description first. */
    @Get(uris = {"/openapi.json", "/v3/api-docs"})
    @Produces(MediaType.APPLICATION_JSON)
    public String document() {
        return document;
    }
}
