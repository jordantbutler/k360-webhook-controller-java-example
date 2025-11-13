package com.example.webhook;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Base64;

@SpringBootApplication
@RestController
public class WebhookController {

    private static final Logger logger = LoggerFactory.getLogger(WebhookController.class);

    // Public key in base64 format (same as TypeScript/Go examples)
    private static final String PUBLIC_KEY_BASE64 = "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA8qeBXA2NacjHDZpuVNDjeAdkkVKjAHKAa3ES8GFVfo41Ao0HQGMxYCh80uZV8lReOzXCpblctaCC1zKlX1NWkWkWAKyq8cER7IOVSC9H6O6bj8XaDOSARSu4r9YS4gQ0ZC6UTvLfDr4U1HuSGLnmv3xjRJJV0zb8pB3yUzptRNhVTf6NUStH+tlxdD4HFVkdywxby3HLsJSlRFR1U8JuoYCw1nm6PF6RaUMA36WFVGcuUFlmhVNJl9xJPbZiRWh+DhO1XGwzcEsiv5VZ+qnllTnb5PUIXO/NxJxk5AakYyGlwT4+FZggnOegf3UXGT8qwpvgYPVf3TiuTWzMVG60C0ceo9pALDfWVGS3P0y02+V/Hk3pSAyPoeQzURzEhfXzmmND0imf9aS1CN+GvXiiye4dkzue6B0kUb4wcgdncK7bRmDt40rvVMljoFh+MGDaRsG3va+h/dmayXXc7YzrxNklnd/K+ZMDpVY3P+1gm9Vy9G8rYnhdCBZx6yKrLgYTjNpKgFsCAAIM9EG8xwHx5izCmXrn76l3aimJA+gfnxaXz2zazOKZNd5Yd9tLGcW9fWupV6mZ0UyfQYEDqUJUHjrfiFeNNIKvoc1Qxg2bFgH+Re+KbdBEcTZ3xio4wH8CYma6mgfnU9Lw1BeiUoVn6sUJajs3Chec+IQGzoOznqkCAwEAAQ==";
    
    // 5 minute grace period for timestamp validation (in seconds)
    private static final long TIMESTAMP_GRACE_SECONDS = 5 * 60;
    
    private static final PublicKey publicKey = loadPublicKey();

    public static void main(String[] args) {
        SpringApplication.run(WebhookController.class, args);
    }

    /**
     * Loads the RSA public key from base64 encoded string
     */
    private static PublicKey loadPublicKey() {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(PUBLIC_KEY_BASE64);
            X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            return keyFactory.generatePublic(spec);
        } catch (Exception e) {
            throw new RuntimeException("Failed to load public key", e);
        }
    }

    @PostMapping("/webhook")
    public ResponseEntity<String> handleWebhook(
            @RequestHeader(value = "X-Event-Timestamp", required = false) String timestampHeader,
            @RequestHeader(value = "X-Event-Signature", required = false) String signatureBase64,
            @RequestBody String body) {

        logger.info("=== Webhook request received ===");
        logger.info("Timestamp header: {}", timestampHeader);
        logger.info("Signature header: {}", signatureBase64 != null ? signatureBase64.substring(0, Math.min(20, signatureBase64.length())) + "..." : "null");
        logger.info("Body length: {} bytes", body != null ? body.length() : 0);

        // Validate required headers are present
        if (timestampHeader == null || timestampHeader.isEmpty() || 
            signatureBase64 == null || signatureBase64.isEmpty()) {
            logger.warn("Missing required headers");
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("Missing headers");
        }

        // Parse and validate timestamp
        Instant timestamp;
        try {
            timestamp = Instant.parse(timestampHeader);
            logger.info("Parsed timestamp: {}", timestamp);
        } catch (DateTimeParseException e) {
            logger.warn("Invalid timestamp format: {}", timestampHeader);
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("Invalid timestamp");
        }

        Instant now = Instant.now();
        long timeDifference = Math.abs(now.getEpochSecond() - timestamp.getEpochSecond());
        logger.info("Time difference: {} seconds (grace period: {} seconds)", timeDifference, TIMESTAMP_GRACE_SECONDS);
        
        // Check if timestamp is within acceptable grace period (not too old or too new)
        if (timeDifference > TIMESTAMP_GRACE_SECONDS) {
            logger.warn("Timestamp outside grace period. Difference: {} seconds", timeDifference);
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("Invalid timestamp");
        }

        // Verify the signature using RSA-PSS
        try {
            logger.info("Verifying signature with PSS padding...");
            
            // Decode the signature from base64
            byte[] signatureBytes = Base64.getDecoder().decode(signatureBase64);
            
            // Prepare the message to verify (timestamp + body)
            byte[] message = (timestampHeader + body).getBytes();
            
            // Create signature verifier using RSASSA-PSS
            Signature signature = Signature.getInstance("RSASSA-PSS");
            
            // Configure PSS parameters: SHA-256 hash, MGF1 with SHA-256, salt length 32 bytes
            PSSParameterSpec pssSpec = new PSSParameterSpec("SHA-256", "MGF1", 
                new MGF1ParameterSpec("SHA-256"), 32, 1);
            signature.setParameter(pssSpec);
            
            signature.initVerify(publicKey);
            signature.update(message);
            
            // Verify the signature
            if (!signature.verify(signatureBytes)) {
                logger.warn("Signature verification failed");
                return ResponseEntity.status(HttpStatus.FORBIDDEN).body("Could not verify signature");
            }
            
            logger.info("✓ Signature verified successfully!");
        } catch (Exception e) {
            logger.error("Error during signature verification: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body("Could not verify signature");
        }

        // Process the valid webhook payload
        logger.info("✓ Webhook validated successfully");
        logger.info("Body content: {}", body);
        // ... your business logic here ...

        return ResponseEntity.ok().build();
    }
}