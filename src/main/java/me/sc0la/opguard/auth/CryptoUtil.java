package me.sc0la.opguard.auth;

import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/**
 * Zero-dependency cryptographic utilities:
 * - PBKDF2WithHmacSHA256 (120,000 iterations + 128-bit random salt, constant-time verify)
 * - RFC 6238 TOTP (Google Authenticator / Authy / 1Password) with anti-replay timeStep return
 * - Cryptographic One-Time Backup Recovery Codes
 */
public final class CryptoUtil {
    private static final SecureRandom RNG = new SecureRandom();
    private static final int PBKDF2_ITERATIONS = 120_000;
    private static final int PBKDF2_KEY_BITS = 256;
    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final String BACKUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // avoids ambiguous 0/O/1/I

    private CryptoUtil() {}

    public static String generateSalt() {
        byte[] salt = new byte[16];
        RNG.nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }

    public static String hashPin(String pin, String saltBase64) {
        try {
            byte[] salt = Base64.getDecoder().decode(saltBase64);
            PBEKeySpec spec = new PBEKeySpec(pin.toCharArray(), salt, PBKDF2_ITERATIONS, PBKDF2_KEY_BITS);
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] hash = skf.generateSecret(spec).getEncoded();
            return Base64.getEncoder().encodeToString(hash);
        } catch (Exception e) {
            throw new IllegalStateException("PBKDF2 hashing failed", e);
        }
    }

    public static boolean verifyPin(String candidatePin, String saltBase64, String expectedHashBase64) {
        if (candidatePin == null || saltBase64 == null || expectedHashBase64 == null
                || saltBase64.isEmpty() || expectedHashBase64.isEmpty()) {
            return false;
        }
        try {
            byte[] actual = Base64.getDecoder().decode(hashPin(candidatePin, saltBase64));
            byte[] expected = Base64.getDecoder().decode(expectedHashBase64);
            return MessageDigest.isEqual(actual, expected);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    public static List<String> generateBackupCodes(int count) {
        List<String> codes = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            StringBuilder sb = new StringBuilder(9);
            for (int c = 0; c < 8; c++) {
                if (c == 4) sb.append('-');
                sb.append(BACKUP_ALPHABET.charAt(RNG.nextInt(BACKUP_ALPHABET.length())));
            }
            codes.add(sb.toString());
        }
        return codes;
    }

    public static String hashBackupCode(String code) {
        String normalized = code.toUpperCase(Locale.ROOT).replace("-", "").trim();
        String salt = generateSalt();
        return salt + ":" + hashPin(normalized, salt);
    }

    public static boolean verifyBackupCode(String candidate, String storedSaltAndHash) {
        if (candidate == null || storedSaltAndHash == null) return false;
        int sep = storedSaltAndHash.indexOf(':');
        if (sep <= 0) return false;
        String normalized = candidate.toUpperCase(Locale.ROOT).replace("-", "").trim();
        return verifyPin(normalized, storedSaltAndHash.substring(0, sep), storedSaltAndHash.substring(sep + 1));
    }

    // --- RFC 6238 TOTP (30-second step, 6 digits, HMAC-SHA1) ---

    public static String generateTotpSecret() {
        byte[] bytes = new byte[20]; // 160-bit secret
        RNG.nextBytes(bytes);
        return base32Encode(bytes);
    }

    public static String buildOtpAuthUri(String issuer, String playerName, String base32Secret) {
        String encIssuer = URLEncoder.encode(issuer, StandardCharsets.UTF_8).replace("+", "%20");
        String encAccount = URLEncoder.encode(playerName, StandardCharsets.UTF_8).replace("+", "%20");
        return "otpauth://totp/" + encIssuer + ":" + encAccount + "?secret=" + base32Secret + "&issuer=" + encIssuer;
    }

    /**
     * Returns matched timeStep (> 0) if valid and strictly greater than lastUsedStep (Anti-Replay!), else -1.
     */
    public static long verifyTotpAntiReplay(String base32Secret, String codeInput, long lastUsedStep) {
        if (base32Secret == null || base32Secret.isBlank() || codeInput == null) return -1L;
        String clean = codeInput.replaceAll("\\s+", "");
        if (!clean.matches("\\d{6}")) return -1L;
        int candidate = Integer.parseInt(clean);
        long currentStep = System.currentTimeMillis() / 1000L / 30L;
        byte[] key = base32Decode(base32Secret);
        for (long offset = -1; offset <= 1; offset++) {
            long step = currentStep + offset;
            if (step <= lastUsedStep) continue; // Anti-replay protection!
            if (generateTotpCode(key, step) == candidate) {
                return step;
            }
        }
        return -1L;
    }

    public static boolean verifyTotp(String base32Secret, String codeInput) {
        return verifyTotpAntiReplay(base32Secret, codeInput, -1L) > 0;
    }

    private static int generateTotpCode(byte[] key, long timeStep) {
        try {
            byte[] data = ByteBuffer.allocate(8).putLong(timeStep).array();
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] hash = mac.doFinal(data);
            int offset = hash[hash.length - 1] & 0x0F;
            int binary = ((hash[offset] & 0x7F) << 24)
                    | ((hash[offset + 1] & 0xFF) << 16)
                    | ((hash[offset + 2] & 0xFF) << 8)
                    | (hash[offset + 3] & 0xFF);
            return binary % 1_000_000;
        } catch (Exception e) {
            throw new IllegalStateException("TOTP calculation failed", e);
        }
    }

    private static String base32Encode(byte[] data) {
        StringBuilder out = new StringBuilder((data.length * 8 + 4) / 5);
        int buffer = 0, bitsLeft = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                int index = (buffer >> (bitsLeft - 5)) & 0x1F;
                bitsLeft -= 5;
                out.append(BASE32_ALPHABET.charAt(index));
            }
        }
        if (bitsLeft > 0) {
            int index = (buffer << (5 - bitsLeft)) & 0x1F;
            out.append(BASE32_ALPHABET.charAt(index));
        }
        return out.toString();
    }

    private static byte[] base32Decode(String input) {
        String s = input.toUpperCase(Locale.ROOT).replaceAll("[^A-Z2-7]", "");
        byte[] out = new byte[s.length() * 5 / 8];
        int buffer = 0, bitsLeft = 0, idx = 0;
        for (int i = 0; i < s.length(); i++) {
            int val = BASE32_ALPHABET.indexOf(s.charAt(i));
            if (val < 0) continue;
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                out[idx++] = (byte) ((buffer >> (bitsLeft - 8)) & 0xFF);
                bitsLeft -= 8;
            }
        }
        return out;
    }
}
