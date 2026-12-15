package io.paymos.eclipse.ui.preferences;

import io.paymos.eclipse.core.PaymosClient;
import io.paymos.eclipse.core.PaymosConstants;
import io.paymos.eclipse.core.SecretRedactor;
import io.paymos.eclipse.core.WebhookVerifier;
import io.paymos.eclipse.ui.Activator;
import io.paymos.eclipse.ui.PaymosCredentialStore;
import java.io.IOException;
import org.eclipse.core.runtime.IProgressMonitor;
import org.eclipse.core.runtime.IStatus;
import org.eclipse.core.runtime.Status;
import org.eclipse.core.runtime.jobs.Job;
import org.eclipse.equinox.security.storage.StorageException;
import org.eclipse.jface.preference.PreferencePage;
import org.eclipse.swt.SWT;
import org.eclipse.swt.events.SelectionListener;
import org.eclipse.swt.layout.GridData;
import org.eclipse.swt.layout.GridLayout;
import org.eclipse.swt.widgets.Button;
import org.eclipse.swt.widgets.Composite;
import org.eclipse.swt.widgets.Control;
import org.eclipse.swt.widgets.Display;
import org.eclipse.swt.widgets.Group;
import org.eclipse.swt.widgets.Label;
import org.eclipse.swt.widgets.Text;
import org.eclipse.ui.IWorkbench;
import org.eclipse.ui.IWorkbenchPreferencePage;

/**
 * Eclipse Preference Page for configuring Paymos Merchant API credentials (encrypted in
 * Equinox Secure Storage) and default workspace settings.
 */
public final class PaymosPreferencePage extends PreferencePage implements IWorkbenchPreferencePage {

    /** Preference page ID registered in {@code plugin.xml}. */
    public static final String ID = "io.paymos.eclipse.ui.preferences.PaymosPreferencePage";

    private Text apiKeyText;
    private Label keyClassificationLabel;
    private Text apiSecretText;
    private Text webhookSecretText;
    private Text webhookSecondarySecretText;
    private Text defaultProjectIdText;
    private Text toleranceSecondsText;
    private Label testStatusLabel;

    @Override
    public void init(IWorkbench workbench) {
        setDescription("Configure Paymos Merchant API and webhook credentials. "
                + "All requests target " + PaymosConstants.DEFAULT_API_BASE_URL
                + " (Live vs Sandbox selected automatically by key prefix). "
                + "Secrets are stored encrypted in Eclipse Secure Storage and never written to plaintext .prefs.");
    }

    @Override
    protected Control createContents(Composite parent) {
        Composite root = new Composite(parent, SWT.NONE);
        root.setLayout(new GridLayout(1, false));
        root.setLayoutData(new GridData(SWT.FILL, SWT.FILL, true, true));

        Group apiGroup = new Group(root, SWT.NONE);
        apiGroup.setText("Merchant API Credentials (Encrypted in Eclipse Secure Storage)");
        apiGroup.setLayout(new GridLayout(2, false));
        apiGroup.setLayoutData(new GridData(SWT.FILL, SWT.TOP, true, false));

        new Label(apiGroup, SWT.NONE).setText("API Host:");
        Label hostValue = new Label(apiGroup, SWT.NONE);
        hostValue.setText(PaymosConstants.DEFAULT_API_BASE_URL + " (shared for Production & Sandbox)");
        hostValue.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        new Label(apiGroup, SWT.NONE).setText("API Key:");
        apiKeyText = new Text(apiGroup, SWT.BORDER | SWT.SINGLE);
        apiKeyText.setMessage("pk_test_... / pk_live_... / rk_test_... / rk_live_...");
        apiKeyText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));
        apiKeyText.addModifyListener(e -> validateInputs());

        new Label(apiGroup, SWT.NONE).setText("Detected Key:");
        keyClassificationLabel = new Label(apiGroup, SWT.NONE);
        keyClassificationLabel.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        new Label(apiGroup, SWT.NONE).setText("API Secret:");
        apiSecretText = new Text(apiGroup, SWT.BORDER | SWT.SINGLE | SWT.PASSWORD);
        apiSecretText.setMessage("sk_test_... / sk_live_...");
        apiSecretText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));
        apiSecretText.addModifyListener(e -> validateInputs());

        new Label(apiGroup, SWT.NONE).setText("Default Project ID:");
        defaultProjectIdText = new Text(apiGroup, SWT.BORDER | SWT.SINGLE);
        defaultProjectIdText.setMessage("prj_...");
        defaultProjectIdText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        Group webhookGroup = new Group(root, SWT.NONE);
        webhookGroup.setText("Webhook Verification Secrets (Encrypted in Eclipse Secure Storage)");
        webhookGroup.setLayout(new GridLayout(2, false));
        webhookGroup.setLayoutData(new GridData(SWT.FILL, SWT.TOP, true, false));

        new Label(webhookGroup, SWT.NONE).setText("Primary Webhook Secret:");
        webhookSecretText = new Text(webhookGroup, SWT.BORDER | SWT.SINGLE | SWT.PASSWORD);
        webhookSecretText.setMessage("whsec_...");
        webhookSecretText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        new Label(webhookGroup, SWT.NONE).setText("Secondary Secret (Rotation):");
        webhookSecondarySecretText = new Text(webhookGroup, SWT.BORDER | SWT.SINGLE | SWT.PASSWORD);
        webhookSecondarySecretText.setMessage("Optional whsec_... during zero-downtime secret rotation");
        webhookSecondarySecretText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        new Label(webhookGroup, SWT.NONE).setText("Replay Tolerance (seconds):");
        toleranceSecondsText = new Text(webhookGroup, SWT.BORDER | SWT.SINGLE);
        toleranceSecondsText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));
        toleranceSecondsText.addModifyListener(e -> validateInputs());

        Composite actions = new Composite(root, SWT.NONE);
        actions.setLayout(new GridLayout(2, false));
        actions.setLayoutData(new GridData(SWT.FILL, SWT.TOP, true, false));

        Button testBtn = new Button(actions, SWT.PUSH);
        testBtn.setText("Test Connection (Authenticated)");
        testBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> runConnectionTest()));

        Button clearBtn = new Button(actions, SWT.PUSH);
        clearBtn.setText("Clear Stored Secrets");
        clearBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> handleClearSecrets()));

        testStatusLabel = new Label(root, SWT.WRAP);
        GridData statusGd = new GridData(SWT.FILL, SWT.TOP, true, false);
        statusGd.widthHint = 500;
        testStatusLabel.setLayoutData(statusGd);
        testStatusLabel.setText("Status: Ready.");

        loadStoredValues();
        return root;
    }

    @Override
    protected void performDefaults() {
        defaultProjectIdText.setText("");
        toleranceSecondsText.setText(Long.toString(WebhookVerifier.DEFAULT_TOLERANCE_SECONDS));
        validateInputs();
        super.performDefaults();
    }

    @Override
    public boolean performOk() {
        try {
            long tolerance = parseTolerance(toleranceSecondsText.getText());
            PaymosCredentialStore.StoredConfig config = new PaymosCredentialStore.StoredConfig(
                    apiKeyText.getText(),
                    apiSecretText.getText(),
                    webhookSecretText.getText(),
                    webhookSecondarySecretText.getText(),
                    defaultProjectIdText.getText(),
                    tolerance
            );
            PaymosCredentialStore.save(config);
            setErrorMessage(null);
            setValid(true);
            return true;
        } catch (IllegalArgumentException ex) {
            setErrorMessage(ex.getMessage());
            setValid(false);
            return false;
        } catch (StorageException | IOException ex) {
            Activator.logError("Failed to persist Paymos credentials in Eclipse Secure Storage.", ex);
            setErrorMessage("Could not save credentials to Eclipse Secure Storage.");
            setValid(false);
            return false;
        }
    }

    private void loadStoredValues() {
        try {
            PaymosCredentialStore.StoredConfig cfg = PaymosCredentialStore.load();
            apiKeyText.setText(cfg.apiKey());
            apiSecretText.setText(cfg.apiSecret());
            webhookSecretText.setText(cfg.webhookSecret());
            webhookSecondarySecretText.setText(cfg.webhookSecondarySecret());
            defaultProjectIdText.setText(cfg.defaultProjectId());
            toleranceSecondsText.setText(Long.toString(cfg.webhookToleranceSeconds()));
            validateInputs();
        } catch (StorageException ex) {
            Activator.logError("Failed to read Paymos credentials from Eclipse Secure Storage.", ex);
            setErrorMessage("Unable to unlock Eclipse Secure Storage.");
        }
    }

    private void validateInputs() {
        if (apiKeyText == null || apiKeyText.isDisposed()
                || apiSecretText == null || apiSecretText.isDisposed()
                || toleranceSecondsText == null || toleranceSecondsText.isDisposed()
                || keyClassificationLabel == null || keyClassificationLabel.isDisposed()) {
            return;
        }
        String key = apiKeyText.getText().trim();
        String keyError = null;
        if (key.isEmpty()) {
            keyClassificationLabel.setText("Not configured");
        } else {
            try {
                SecretRedactor.KeyMetadata meta = SecretRedactor.classifyApiKey(key);
                keyClassificationLabel.setText(meta.environment().displayName()
                        + " " + meta.role().displayName() + " key (" + meta.maskedKey() + ")");
            } catch (IllegalArgumentException ex) {
                keyClassificationLabel.setText("Invalid key prefix");
                keyError = ex.getMessage();
            }
        }
        if (keyError != null) {
            setErrorMessage(keyError);
            setValid(false);
            return;
        }
        String secret = apiSecretText.getText().trim();
        if (!secret.isEmpty()) {
            try {
                SecretRedactor.validateApiSecret(secret);
            } catch (IllegalArgumentException ex) {
                setErrorMessage(ex.getMessage());
                setValid(false);
                return;
            }
        }
        try {
            parseTolerance(toleranceSecondsText.getText());
        } catch (IllegalArgumentException ex) {
            setErrorMessage(ex.getMessage());
            setValid(false);
            return;
        }
        setErrorMessage(null);
        setValid(true);
    }

    private void handleClearSecrets() {
        try {
            PaymosCredentialStore.clearSecrets();
            apiKeyText.setText("");
            apiSecretText.setText("");
            webhookSecretText.setText("");
            webhookSecondarySecretText.setText("");
            validateInputs();
            testStatusLabel.setText("Status: Stored credentials cleared from Eclipse Secure Storage.");
        } catch (StorageException | IOException ex) {
            Activator.logError("Failed to clear Paymos secrets from Eclipse Secure Storage.", ex);
            setErrorMessage("Could not clear credentials from Eclipse Secure Storage.");
        }
    }

    private void runConnectionTest() {
        String apiKey = apiKeyText.getText().trim();
        String apiSecret = apiSecretText.getText().trim();
        final PaymosClient client;
        try {
            client = new PaymosClient(apiKey, apiSecret);
        } catch (IllegalArgumentException ex) {
            testStatusLabel.setText("Status: " + ex.getMessage());
            return;
        }
        validateInputs();
        testStatusLabel.setText("Status: Verifying HMAC authentication against " + PaymosConstants.DEFAULT_API_BASE_URL + "...");
        Display display = getShell().getDisplay();

        Job job = new Job("Paymos Authenticated Connectivity Test") {
            @Override
            protected IStatus run(IProgressMonitor monitor) {
                try {
                    PaymosClient.ConnectivityResult result = client.verifyConnectivity();
                    PaymosClient.ServerTimeResult time = result.serverTime();
                    String msg = "Status: Authenticated (" + client.keyMetadata().environment().displayName()
                            + " " + client.keyMetadata().role().displayName()
                            + ", probe " + result.authProbe().requestPathAndQuery()
                            + " HTTP " + result.authProbe().statusCode()
                            + ") — server_time=" + time.serverTime()
                            + ", clock skew=" + time.skewSeconds() + "s ("
                            + (time.raw().elapsedMillis() + result.authProbe().elapsedMillis()) + " ms).";
                    asyncUpdateStatus(display, msg);
                } catch (RuntimeException ex) {
                    String safeMsg = SecretRedactor.redact(ex.getMessage(), apiSecret);
                    asyncUpdateStatus(display, "Status: Authentication test failed — "
                            + (safeMsg.isEmpty() ? ex.getClass().getSimpleName() : safeMsg));
                }
                return Status.OK_STATUS;
            }
        };
        job.setUser(false);
        job.schedule();
    }

    private void asyncUpdateStatus(Display display, String message) {
        if (display == null || display.isDisposed()) {
            return;
        }
        display.asyncExec(() -> {
            if (testStatusLabel != null && !testStatusLabel.isDisposed()) {
                testStatusLabel.setText(message);
                testStatusLabel.getParent().layout(true, true);
            }
        });
    }

    private static long parseTolerance(String text) {
        try {
            long value = Long.parseLong(text == null ? "" : text.trim());
            if (value < 0 || value > 86_400) {
                throw new IllegalArgumentException("Replay tolerance must be between 0 and 86400 seconds.");
            }
            return value;
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("Replay tolerance must be a non-negative integer in seconds.");
        }
    }
}
