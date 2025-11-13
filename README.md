# Webhook Receiver

Java Spring Boot application for receiving and validating webhook requests with RSA-PSS signature verification.

## Environment Variables

Set the following environment variable before running:

- `WEBHOOK_PUBLIC_KEY` - Your base64-encoded RSA public key

## Running Locally

```bash
# Set the public key
export WEBHOOK_PUBLIC_KEY="your_base64_public_key_here"

# Run the application
mvn spring-boot:run
```

The server will start on port 8080.

## Endpoint

**POST** `/webhook`

### Required Headers:
- `X-Event-Timestamp` - ISO 8601 timestamp
- `X-Event-Signature` - Base64-encoded RSA-PSS signature

### Signature Verification:
- Algorithm: RSA-PSS
- Hash: SHA-256
- Salt length: 32 bytes
- Timestamp grace period: 5 minutes
