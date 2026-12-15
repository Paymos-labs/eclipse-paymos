package io.paymos.eclipse.ui;

import io.paymos.eclipse.core.SecretRedactor;
import io.paymos.eclipse.core.WebhookVerifier;
import java.io.IOException;
import org.eclipse.equinox.security.storage.ISecurePreferences;
import org.eclipse.equinox.security.storage.SecurePreferencesFactory;
import org.eclipse.equinox.security.storage.StorageException;
import org.eclipse.jface.preference.IPreferenceStore;

/**
 * Credential and settings facade backed by Eclipse Equinox Secure Storage ({@link ISecurePreferences}).
 *
 * <p>All sensitive values ({@code api_secret}, {@code webhook_secret}, {@code webhook_secondary_secret},
 * and {@code api_key}) are stored exclusively in encrypted Equinox Secure Storage and are NEVER written
 * to plaintext Eclipse {@code .prefs} files.
 */
public final class PaymosCredentialStore {

    private static final String SECURE_NODE = "io.paymos.eclipse.ui";
    private static final String KEY_API_KEY = "api_key";
    private static final String KEY_API_SECRET = "api_secret";
    private static final String KEY_WEBHOOK_SECRET = "webhook_secret";
    private static final String KEY_WEBHOOK_SECONDARY_SECRET = "webhook_secondary_secret";

    private static final String PREF_DEFAULT_PROJECT_ID = "paymos.defaultProjectId";
    private static final String PREF_WEBHOOK_TOLERANCE = "paymos.webhookToleranceSeconds";

    /** Immutable snapshot of stored Paymos Eclipse configuration. */
    public record StoredConfig(
            String apiKey,
            String apiSecret,
            String webhookSecret,
            String webhookSecondarySecret,
            String defaultProjectId,
            long webhookToleranceSeconds
    ) {
        public boolean hasApiCredentials() {
            return apiKey != null && !apiKey.isBlank() && apiSecret != null && !apiSecret.isBlank();
        }
    }

    private PaymosCredentialStore() {
    }

    /** Loads all stored credentials and non-sensitive workspace preferences. */
    public static StoredConfig load() throws StorageException {
        ISecurePreferences node = secureNode();
        String apiKey = node.get(KEY_API_KEY, "");
        String apiSecret = node.get(KEY_API_SECRET, "");
        String webhookSecret = node.get(KEY_WEBHOOK_SECRET, "");
        String webhookSecondary = node.get(KEY_WEBHOOK_SECONDARY_SECRET, "");

        String defaultProject = "";
        long tolerance = WebhookVerifier.DEFAULT_TOLERANCE_SECONDS;
        IPreferenceStore store = preferenceStore();
        if (store != null) {
            defaultProject = store.getString(PREF_DEFAULT_PROJECT_ID);
            long storedTol = store.getLong(PREF_WEBHOOK_TOLERANCE);
            tolerance = Math.max(0L, Math.min(86_400L, storedTol));
        }
        return new StoredConfig(apiKey, apiSecret, webhookSecret, webhookSecondary, defaultProject, tolerance);
    }

    /**
     * Validates and persists credentials into encrypted Eclipse Secure Storage and non-sensitive
     * preferences into {@link IPreferenceStore}.
     */
    public static void save(StoredConfig config) throws StorageException, IOException {
        String apiKey = trimToEmpty(config.apiKey());
        String apiSecret = trimToEmpty(config.apiSecret());
        String webhookSecret = trimToEmpty(config.webhookSecret());
        String webhookSecondary = trimToEmpty(config.webhookSecondarySecret());
        String defaultProject = trimToEmpty(config.defaultProjectId());
        long tolerance = config.webhookToleranceSeconds();

        if (!apiKey.isEmpty()) {
            SecretRedactor.classifyApiKey(apiKey);
        }
        if (!apiSecret.isEmpty()) {
            SecretRedactor.validateApiSecret(apiSecret);
        }
        if (tolerance < 0 || tolerance > 86_400) {
            throw new IllegalArgumentException("Webhook replay tolerance must be between 0 and 86400 seconds.");
        }

        ISecurePreferences node = secureNode();
        putOrRemoveEncrypted(node, KEY_API_KEY, apiKey);
        putOrRemoveEncrypted(node, KEY_API_SECRET, apiSecret);
        putOrRemoveEncrypted(node, KEY_WEBHOOK_SECRET, webhookSecret);
        putOrRemoveEncrypted(node, KEY_WEBHOOK_SECONDARY_SECRET, webhookSecondary);
        node.flush();

        IPreferenceStore store = preferenceStore();
        if (store != null) {
            store.setValue(PREF_DEFAULT_PROJECT_ID, defaultProject);
            store.setValue(PREF_WEBHOOK_TOLERANCE, tolerance);
        }
    }

    /** Removes all Paymos keys and secrets from Eclipse Secure Storage. */
    public static void clearSecrets() throws StorageException, IOException {
        ISecurePreferences node = secureNode();
        node.remove(KEY_API_KEY);
        node.remove(KEY_API_SECRET);
        node.remove(KEY_WEBHOOK_SECRET);
        node.remove(KEY_WEBHOOK_SECONDARY_SECRET);
        node.flush();
    }

    private static IPreferenceStore preferenceStore() {
        Activator activator = Activator.getDefault();
        if (activator == null) {
            return null;
        }
        IPreferenceStore store = activator.getPreferenceStore();
        store.setDefault(PREF_DEFAULT_PROJECT_ID, "");
        store.setDefault(PREF_WEBHOOK_TOLERANCE, WebhookVerifier.DEFAULT_TOLERANCE_SECONDS);
        return store;
    }

    private static ISecurePreferences secureNode() throws StorageException {
        ISecurePreferences root = SecurePreferencesFactory.getDefault();
        if (root == null) {
            throw new StorageException(StorageException.INTERNAL_ERROR, "Eclipse Secure Storage is unavailable.");
        }
        return root.node(SECURE_NODE);
    }

    private static void putOrRemoveEncrypted(ISecurePreferences node, String key, String value)
            throws StorageException {
        if (value.isEmpty()) {
            node.remove(key);
        } else {
            node.put(key, value, true);
        }
    }

    private static String trimToEmpty(String value) {
        return value == null ? "" : value.trim();
    }
}
