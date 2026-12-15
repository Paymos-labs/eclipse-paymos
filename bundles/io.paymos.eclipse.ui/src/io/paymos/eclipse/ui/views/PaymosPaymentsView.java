package io.paymos.eclipse.ui.views;

import io.paymos.eclipse.core.MiniJson;
import io.paymos.eclipse.core.PaymosClient;
import io.paymos.eclipse.core.PaymosConstants;
import io.paymos.eclipse.core.SecretRedactor;
import io.paymos.eclipse.core.WebhookVerifier;
import io.paymos.eclipse.ui.Activator;
import io.paymos.eclipse.ui.PaymosCredentialStore;
import io.paymos.eclipse.ui.preferences.PaymosPreferencePage;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Supplier;
import org.eclipse.core.runtime.IProgressMonitor;
import org.eclipse.core.runtime.IStatus;
import org.eclipse.core.runtime.Status;
import org.eclipse.core.runtime.jobs.Job;
import org.eclipse.equinox.security.storage.StorageException;
import org.eclipse.swt.SWT;
import org.eclipse.swt.dnd.Clipboard;
import org.eclipse.swt.dnd.TextTransfer;
import org.eclipse.swt.dnd.Transfer;
import org.eclipse.swt.events.SelectionListener;
import org.eclipse.swt.layout.GridData;
import org.eclipse.swt.layout.GridLayout;
import org.eclipse.swt.widgets.Button;
import org.eclipse.swt.widgets.Combo;
import org.eclipse.swt.widgets.Composite;
import org.eclipse.swt.widgets.Display;
import org.eclipse.swt.widgets.Group;
import org.eclipse.swt.widgets.Label;
import org.eclipse.swt.widgets.TabFolder;
import org.eclipse.swt.widgets.TabItem;
import org.eclipse.swt.widgets.Text;
import org.eclipse.ui.PlatformUI;
import org.eclipse.ui.dialogs.PreferencesUtil;
import org.eclipse.ui.part.ViewPart;

/**
 * Eclipse {@link ViewPart} for Paymos Crypto Payments.
 *
 * <p>Provides four integrated developer surfaces:
 * <ol>
 *   <li>Connectivity &amp; Balances ({@code GET /v1/time}, authenticated probe, {@code GET /v1/balances})</li>
 *   <li>Invoices ({@code POST /v1/invoices}, {@code GET /v1/invoices}, {@code GET /v1/invoices/{id}},
 *       {@code POST /v1/invoices/{id}/cancel}, validated checkout URL launch)</li>
 *   <li>Offline Webhook Verifier ({@code X-Webhook-Signature} with dual-{@code v1=} and dual-secret rotation)</li>
 *   <li>Canonical Reference (5 settlement assets, 13 deposit / 11 withdrawal networks, 45 fiat currencies,
 *       18 webhook event types, Remote MCP snippet, and official Paymos documentation links)</li>
 * </ol>
 *
 * <p>All network operations run off the SWT UI thread inside {@link Job} instances and update widgets
 * via {@link Display#asyncExec(Runnable)} with {@code !widget.isDisposed()} guards.
 */
public final class PaymosPaymentsView extends ViewPart {

    /** View ID registered in {@code plugin.xml}. */
    public static final String ID = "io.paymos.eclipse.ui.views.PaymosPaymentsView";

    private Label activeCredentialLabel;
    private Text connectivityOutput;

    private Text invoiceProjectIdText;
    private Text invoiceAmountText;
    private Combo invoiceCurrencyCombo;
    private Label invoiceCurrencyHintLabel;
    private Text invoiceExternalOrderIdText;
    private Text invoiceCheckoutUrlText;
    private Button openCheckoutUrlButton;
    private URI lastValidatedCheckoutUrl;

    private Text invoiceListLimitText;
    private Text invoiceListProjectFilterText;
    private Text invoiceListStatusText;
    private Text invoiceLookupIdText;
    private Text invoiceCancelReasonText;
    private Text invoiceOutput;

    private Text webhookHeaderText;
    private Text webhookPrimarySecretText;
    private Text webhookSecondarySecretText;
    private Text webhookToleranceText;
    private Text webhookNowOverrideText;
    private Text webhookPayloadText;
    private Text webhookResultOutput;

    private TabFolder tabFolder;

    @Override
    public void createPartControl(Composite parent) {
        parent.setLayout(new GridLayout(1, false));

        Composite headerBar = new Composite(parent, SWT.NONE);
        headerBar.setLayout(new GridLayout(3, false));
        headerBar.setLayoutData(new GridData(SWT.FILL, SWT.TOP, true, false));

        activeCredentialLabel = new Label(headerBar, SWT.NONE);
        activeCredentialLabel.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        Button refreshCredsBtn = new Button(headerBar, SWT.PUSH);
        refreshCredsBtn.setText("Reload Credentials");
        refreshCredsBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> refreshCredentialSummary()));

        Button openPrefsBtn = new Button(headerBar, SWT.PUSH);
        openPrefsBtn.setText("Preferences...");
        openPrefsBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> {
            PreferencesUtil.createPreferenceDialogOn(
                    parent.getShell(), PaymosPreferencePage.ID, new String[]{PaymosPreferencePage.ID}, null).open();
            refreshCredentialSummary();
        }));

        tabFolder = new TabFolder(parent, SWT.NONE);
        tabFolder.setLayoutData(new GridData(SWT.FILL, SWT.FILL, true, true));

        TabItem connectivityTab = new TabItem(tabFolder, SWT.NONE);
        connectivityTab.setText("Connectivity & Balances");
        connectivityTab.setControl(buildConnectivityTab(tabFolder));

        TabItem invoicesTab = new TabItem(tabFolder, SWT.NONE);
        invoicesTab.setText("Invoices");
        invoicesTab.setControl(buildInvoicesTab(tabFolder));

        TabItem webhookTab = new TabItem(tabFolder, SWT.NONE);
        webhookTab.setText("Webhook Verifier (Offline)");
        webhookTab.setControl(buildWebhookTab(tabFolder));

        TabItem referenceTab = new TabItem(tabFolder, SWT.NONE);
        referenceTab.setText("Canonical Reference");
        referenceTab.setControl(buildReferenceTab(tabFolder));

        refreshCredentialSummary();
    }

    @Override
    public void setFocus() {
        if (tabFolder != null && !tabFolder.isDisposed()) {
            tabFolder.setFocus();
        }
    }

    private Composite buildConnectivityTab(Composite parent) {
        Composite container = new Composite(parent, SWT.NONE);
        container.setLayout(new GridLayout(1, false));

        Composite actions = new Composite(container, SWT.NONE);
        actions.setLayout(new GridLayout(3, false));
        actions.setLayoutData(new GridData(SWT.FILL, SWT.TOP, true, false));

        Button timeProbeBtn = new Button(actions, SWT.PUSH);
        timeProbeBtn.setText("Connectivity & Auth Probe");
        timeProbeBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> runConnectivityProbe()));

        Button balancesBtn = new Button(actions, SWT.PUSH);
        balancesBtn.setText("Check Balances (GET /v1/balances)");
        balancesBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> runGetBalances()));

        Button clearBtn = new Button(actions, SWT.PUSH);
        clearBtn.setText("Clear Output");
        clearBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> connectivityOutput.setText("")));

        connectivityOutput = createOutputArea(container);
        return container;
    }

    private Composite buildInvoicesTab(Composite parent) {
        Composite container = new Composite(parent, SWT.NONE);
        container.setLayout(new GridLayout(1, false));

        Group createGroup = new Group(container, SWT.NONE);
        createGroup.setText("Create Invoice (POST /v1/invoices)");
        createGroup.setLayout(new GridLayout(4, false));
        createGroup.setLayoutData(new GridData(SWT.FILL, SWT.TOP, true, false));

        new Label(createGroup, SWT.NONE).setText("Project ID:");
        invoiceProjectIdText = new Text(createGroup, SWT.BORDER | SWT.SINGLE);
        invoiceProjectIdText.setMessage("prj_...");
        invoiceProjectIdText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        new Label(createGroup, SWT.NONE).setText("External Order ID:");
        invoiceExternalOrderIdText = new Text(createGroup, SWT.BORDER | SWT.SINGLE);
        invoiceExternalOrderIdText.setText("order-" + Instant.now().getEpochSecond());
        invoiceExternalOrderIdText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        new Label(createGroup, SWT.NONE).setText("Amount:");
        invoiceAmountText = new Text(createGroup, SWT.BORDER | SWT.SINGLE);
        invoiceAmountText.setText("25.00");
        invoiceAmountText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        new Label(createGroup, SWT.NONE).setText("Currency:");
        invoiceCurrencyCombo = new Combo(createGroup, SWT.DROP_DOWN | SWT.READ_ONLY);
        List<String> currencies = new ArrayList<>();
        for (PaymosConstants.SupportedAsset asset : PaymosConstants.SUPPORTED_ASSETS) {
            currencies.add(asset.symbol());
        }
        currencies.addAll(PaymosConstants.FIAT_CURRENCIES.keySet());
        invoiceCurrencyCombo.setItems(currencies.toArray(String[]::new));
        int usdIndex = currencies.indexOf("USD");
        invoiceCurrencyCombo.select(usdIndex >= 0 ? usdIndex : 0);
        invoiceCurrencyCombo.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));
        invoiceCurrencyCombo.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> updateCurrencyHint()));

        invoiceCurrencyHintLabel = new Label(createGroup, SWT.NONE);
        GridData hintGd = new GridData(SWT.FILL, SWT.CENTER, true, false);
        hintGd.horizontalSpan = 3;
        invoiceCurrencyHintLabel.setLayoutData(hintGd);

        Button createBtn = new Button(createGroup, SWT.PUSH);
        createBtn.setText("Create Invoice");
        createBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> runCreateInvoice()));

        new Label(createGroup, SWT.NONE).setText("Checkout URL:");
        invoiceCheckoutUrlText = new Text(createGroup, SWT.BORDER | SWT.SINGLE | SWT.READ_ONLY);
        GridData urlGd = new GridData(SWT.FILL, SWT.CENTER, true, false);
        urlGd.horizontalSpan = 2;
        invoiceCheckoutUrlText.setLayoutData(urlGd);

        openCheckoutUrlButton = new Button(createGroup, SWT.PUSH);
        openCheckoutUrlButton.setText("Open Checkout");
        openCheckoutUrlButton.setEnabled(false);
        openCheckoutUrlButton.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> {
            if (lastValidatedCheckoutUrl != null) {
                openValidatedExternalUrl(lastValidatedCheckoutUrl.toString(), true);
            }
        }));

        Group manageGroup = new Group(container, SWT.NONE);
        manageGroup.setText("List, Inspect, and Cancel Invoices");
        manageGroup.setLayout(new GridLayout(6, false));
        manageGroup.setLayoutData(new GridData(SWT.FILL, SWT.TOP, true, false));

        new Label(manageGroup, SWT.NONE).setText("Limit:");
        invoiceListLimitText = new Text(manageGroup, SWT.BORDER | SWT.SINGLE);
        invoiceListLimitText.setText("20");
        invoiceListLimitText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        new Label(manageGroup, SWT.NONE).setText("Project:");
        invoiceListProjectFilterText = new Text(manageGroup, SWT.BORDER | SWT.SINGLE);
        invoiceListProjectFilterText.setMessage("optional prj_...");
        invoiceListProjectFilterText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        new Label(manageGroup, SWT.NONE).setText("Status:");
        invoiceListStatusText = new Text(manageGroup, SWT.BORDER | SWT.SINGLE);
        invoiceListStatusText.setMessage("e.g. paid,paid_over");
        invoiceListStatusText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        new Label(manageGroup, SWT.NONE).setText("Invoice ID:");
        invoiceLookupIdText = new Text(manageGroup, SWT.BORDER | SWT.SINGLE);
        invoiceLookupIdText.setMessage("inv_...");
        GridData idGd = new GridData(SWT.FILL, SWT.CENTER, true, false);
        idGd.horizontalSpan = 2;
        invoiceLookupIdText.setLayoutData(idGd);

        new Label(manageGroup, SWT.NONE).setText("Cancel Reason:");
        invoiceCancelReasonText = new Text(manageGroup, SWT.BORDER | SWT.SINGLE);
        invoiceCancelReasonText.setText("Cancelled from Eclipse IDE");
        GridData reasonGd = new GridData(SWT.FILL, SWT.CENTER, true, false);
        reasonGd.horizontalSpan = 2;
        invoiceCancelReasonText.setLayoutData(reasonGd);

        Composite btnRow = new Composite(manageGroup, SWT.NONE);
        btnRow.setLayout(new GridLayout(3, false));
        GridData rowGd = new GridData(SWT.FILL, SWT.CENTER, true, false);
        rowGd.horizontalSpan = 6;
        btnRow.setLayoutData(rowGd);

        Button listBtn = new Button(btnRow, SWT.PUSH);
        listBtn.setText("List Invoices");
        listBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> runListInvoices()));

        Button getBtn = new Button(btnRow, SWT.PUSH);
        getBtn.setText("Get Invoice");
        getBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> runGetInvoice()));

        Button cancelBtn = new Button(btnRow, SWT.PUSH);
        cancelBtn.setText("Cancel Invoice");
        cancelBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> runCancelInvoice()));

        invoiceOutput = createOutputArea(container);
        updateCurrencyHint();
        return container;
    }

    private Composite buildWebhookTab(Composite parent) {
        Composite container = new Composite(parent, SWT.NONE);
        container.setLayout(new GridLayout(2, false));

        new Label(container, SWT.NONE).setText(PaymosConstants.WEBHOOK_SIGNATURE_HEADER + ":");
        webhookHeaderText = new Text(container, SWT.BORDER | SWT.SINGLE);
        webhookHeaderText.setMessage("t=1700000000,v1=<64-lower-hex>[,v1=<64-lower-hex>]");
        webhookHeaderText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        new Label(container, SWT.NONE).setText("Primary Secret:");
        webhookPrimarySecretText = new Text(container, SWT.BORDER | SWT.SINGLE | SWT.PASSWORD);
        webhookPrimarySecretText.setMessage("Leave blank to use Secure Storage primary webhook secret");
        webhookPrimarySecretText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        new Label(container, SWT.NONE).setText("Secondary Secret (Rotation):");
        webhookSecondarySecretText = new Text(container, SWT.BORDER | SWT.SINGLE | SWT.PASSWORD);
        webhookSecondarySecretText.setMessage("Optional second whsec_... for dual-secret rotation");
        webhookSecondarySecretText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        new Label(container, SWT.NONE).setText("Replay Tolerance (s):");
        webhookToleranceText = new Text(container, SWT.BORDER | SWT.SINGLE);
        webhookToleranceText.setText(Long.toString(WebhookVerifier.DEFAULT_TOLERANCE_SECONDS));
        webhookToleranceText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        new Label(container, SWT.NONE).setText("Now Timestamp Override (optional):");
        webhookNowOverrideText = new Text(container, SWT.BORDER | SWT.SINGLE);
        webhookNowOverrideText.setMessage("Blank = current UTC Unix seconds");
        webhookNowOverrideText.setLayoutData(new GridData(SWT.FILL, SWT.CENTER, true, false));

        Label payloadLabel = new Label(container, SWT.NONE);
        payloadLabel.setText("Exact Raw UTF-8 Payload:");
        GridData plGd = new GridData(SWT.FILL, SWT.TOP, true, false);
        plGd.horizontalSpan = 2;
        payloadLabel.setLayoutData(plGd);

        webhookPayloadText = new Text(container, SWT.BORDER | SWT.MULTI | SWT.V_SCROLL | SWT.H_SCROLL);
        GridData bodyGd = new GridData(SWT.FILL, SWT.FILL, true, false);
        bodyGd.horizontalSpan = 2;
        bodyGd.heightHint = 110;
        webhookPayloadText.setLayoutData(bodyGd);

        Composite actions = new Composite(container, SWT.NONE);
        actions.setLayout(new GridLayout(3, false));
        GridData actGd = new GridData(SWT.FILL, SWT.TOP, true, false);
        actGd.horizontalSpan = 2;
        actions.setLayoutData(actGd);

        Button verifyBtn = new Button(actions, SWT.PUSH);
        verifyBtn.setText("Verify Signature Offline");
        verifyBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> runOfflineWebhookVerify()));

        Button generateBtn = new Button(actions, SWT.PUSH);
        generateBtn.setText("Generate Test Header");
        generateBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> runGenerateWebhookHeader()));

        Button sampleBtn = new Button(actions, SWT.PUSH);
        sampleBtn.setText("Load Sample Event");
        sampleBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> loadSampleWebhookEvent()));

        webhookResultOutput = createOutputArea(container);
        ((GridData) webhookResultOutput.getLayoutData()).horizontalSpan = 2;
        return container;
    }

    private Composite buildReferenceTab(Composite parent) {
        Composite container = new Composite(parent, SWT.NONE);
        container.setLayout(new GridLayout(1, false));

        Composite topButtons = new Composite(container, SWT.NONE);
        topButtons.setLayout(new GridLayout(4, false));
        topButtons.setLayoutData(new GridData(SWT.FILL, SWT.TOP, true, false));

        Button copyMcpBtn = new Button(topButtons, SWT.PUSH);
        copyMcpBtn.setText("Copy Remote MCP JSON");
        copyMcpBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(e -> copyToClipboard(
                PaymosConstants.remoteMcpConfigJson())));

        Button openDocsBtn = new Button(topButtons, SWT.PUSH);
        openDocsBtn.setText("Open API Docs");
        openDocsBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(
                e -> openValidatedExternalUrl("https://paymos.io/docs/overview", false)));

        Button openWebhooksDocsBtn = new Button(topButtons, SWT.PUSH);
        openWebhooksDocsBtn.setText("Webhook Verify Guide");
        openWebhooksDocsBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(
                e -> openValidatedExternalUrl("https://paymos.io/docs/webhooks/verify", false)));

        Button openDashboardBtn = new Button(topButtons, SWT.PUSH);
        openDashboardBtn.setText("Merchant Dashboard");
        openDashboardBtn.addSelectionListener(SelectionListener.widgetSelectedAdapter(
                e -> openValidatedExternalUrl(PaymosConstants.DASHBOARD_URL, false)));

        Text refText = createOutputArea(container);
        refText.setText(buildCanonicalReferenceText());
        return container;
    }

    private void refreshCredentialSummary() {
        if (activeCredentialLabel == null || activeCredentialLabel.isDisposed()) {
            return;
        }
        try {
            PaymosCredentialStore.StoredConfig cfg = PaymosCredentialStore.load();
            if (cfg.hasApiCredentials()) {
                SecretRedactor.KeyMetadata meta = SecretRedactor.classifyApiKey(cfg.apiKey());
                activeCredentialLabel.setText("Host: " + PaymosConstants.DEFAULT_API_BASE_URL
                        + "  |  " + meta.environment().displayName() + " " + meta.role().displayName()
                        + " (" + meta.maskedKey() + ")");
            } else {
                activeCredentialLabel.setText("Host: " + PaymosConstants.DEFAULT_API_BASE_URL
                        + "  |  Credentials not configured (open Preferences)");
            }
            if (invoiceProjectIdText != null && !invoiceProjectIdText.isDisposed()
                    && invoiceProjectIdText.getText().isBlank()
                    && !cfg.defaultProjectId().isBlank()) {
                invoiceProjectIdText.setText(cfg.defaultProjectId());
            }
            if (webhookToleranceText != null && !webhookToleranceText.isDisposed()) {
                webhookToleranceText.setText(Long.toString(cfg.webhookToleranceSeconds()));
            }
        } catch (IllegalArgumentException | StorageException ex) {
            activeCredentialLabel.setText("Host: " + PaymosConstants.DEFAULT_API_BASE_URL
                    + "  |  Invalid or locked credentials (check Preferences)");
        }
    }

    private void updateCurrencyHint() {
        String code = invoiceCurrencyCombo.getText();
        int decimals = PaymosConstants.expectedInvoiceDecimals(code);
        String kind = PaymosConstants.CRYPTO_DECIMALS.containsKey(code)
                ? ("XAUT".equals(code) ? "Gold-backed crypto asset" : "Stablecoin")
                : "ISO 4217 fiat pricing currency";
        invoiceCurrencyHintLabel.setText(kind + " — allowed decimal precision: " + decimals + " decimal place(s).");
    }

    private void runConnectivityProbe() {
        PaymosClient client = buildClientOrReport(connectivityOutput);
        if (client == null) {
            return;
        }
        connectivityOutput.setText("Running GET /v1/time + authenticated HMAC probe against "
                + PaymosConstants.DEFAULT_API_BASE_URL + "...");
        runBackgroundJob("Paymos Connectivity & Auth Probe", connectivityOutput, () -> {
            PaymosClient.ConnectivityResult result = client.verifyConnectivity();
            PaymosClient.ServerTimeResult time = result.serverTime();
            PaymosClient.ApiCallResult probe = result.authProbe();
            StringBuilder sb = new StringBuilder();
            sb.append("Connectivity & HMAC Auth Probe: SUCCESS\n");
            sb.append("Host:        ").append(client.baseUrl()).append("\n");
            sb.append("Key:         ").append(client.keyMetadata().environment().displayName())
                    .append(" ").append(client.keyMetadata().role().displayName())
                    .append(" (").append(client.keyMetadata().maskedKey()).append(")\n");
            sb.append("Time Probe:  GET /v1/time -> HTTP ").append(time.raw().statusCode())
                    .append(" (").append(time.raw().elapsedMillis()).append(" ms)\n");
            sb.append("Auth Probe:  ").append(probe.method()).append(" ").append(probe.requestPathAndQuery())
                    .append(" -> HTTP ").append(probe.statusCode())
                    .append(" (").append(probe.elapsedMillis()).append(" ms)\n");
            sb.append("Server Time: ").append(time.serverTime()).append("\n");
            sb.append("Local Time:  ").append(time.localTime()).append("\n");
            sb.append("Clock Skew:  ").append(time.skewSeconds()).append("s\n");
            if (Math.abs(time.skewSeconds()) > 60) {
                sb.append("WARNING: Local clock skew exceeds 60s; check NTP synchronization.\n");
            }
            sb.append("\nAuthenticated Probe Response:\n").append(formatJsonOrRaw(probe));
            return sb.toString();
        });
    }

    private void runGetBalances() {
        PaymosClient client = buildClientOrReport(connectivityOutput);
        if (client == null) {
            return;
        }
        connectivityOutput.setText("Running GET /v1/balances...");
        runBackgroundJob("Paymos Get Balances", connectivityOutput, () -> {
            PaymosClient.ApiCallResult res = client.getBalances();
            return formatApiCallSummary("GET /v1/balances", res);
        });
    }

    private void runCreateInvoice() {
        PaymosClient client = buildClientOrReport(invoiceOutput);
        if (client == null) {
            return;
        }
        String projectId = invoiceProjectIdText.getText().trim();
        String amount = invoiceAmountText.getText().trim();
        String currency = invoiceCurrencyCombo.getText().trim().toUpperCase(Locale.ROOT);
        String externalOrderId = invoiceExternalOrderIdText.getText().trim();

        try {
            PaymosConstants.validateInvoiceAmount(amount, currency);
        } catch (IllegalArgumentException ex) {
            invoiceOutput.setText("Validation error: " + ex.getMessage());
            return;
        }

        PaymosClient.CreateInvoiceInput input =
                new PaymosClient.CreateInvoiceInput(projectId, amount, currency, externalOrderId);
        invoiceOutput.setText("Creating invoice via POST /v1/invoices...");
        Display display = tabFolder.getDisplay();

        Job job = new Job("Paymos Create Invoice") {
            @Override
            protected IStatus run(IProgressMonitor monitor) {
                try {
                    PaymosClient.ApiCallResult res = client.createInvoice(input);
                    String text = formatApiCallSummary("POST /v1/invoices", res);
                    URI checkout = res.validatedCheckoutUrl();
                    String invoiceId = extractInvoiceId(res.parsedJson());
                    asyncUi(display, () -> {
                        if (!invoiceOutput.isDisposed()) {
                            invoiceOutput.setText(text);
                        }
                        lastValidatedCheckoutUrl = checkout;
                        if (!invoiceCheckoutUrlText.isDisposed()) {
                            invoiceCheckoutUrlText.setText(checkout == null ? "" : checkout.toString());
                        }
                        if (!openCheckoutUrlButton.isDisposed()) {
                            openCheckoutUrlButton.setEnabled(checkout != null);
                        }
                        if (invoiceId != null && !invoiceLookupIdText.isDisposed()) {
                            invoiceLookupIdText.setText(invoiceId);
                        }
                    });
                } catch (RuntimeException ex) {
                    String msg = "Error: " + SecretRedactor.redact(ex.getMessage());
                    asyncUi(display, () -> {
                        if (!invoiceOutput.isDisposed()) {
                            invoiceOutput.setText(msg);
                        }
                    });
                }
                return Status.OK_STATUS;
            }
        };
        job.setUser(false);
        job.schedule();
    }

    private void runListInvoices() {
        PaymosClient client = buildClientOrReport(invoiceOutput);
        if (client == null) {
            return;
        }
        Integer limit = null;
        String limitRaw = invoiceListLimitText.getText().trim();
        if (!limitRaw.isEmpty()) {
            try {
                limit = Integer.valueOf(limitRaw);
            } catch (NumberFormatException ex) {
                invoiceOutput.setText("Validation error: Limit must be an integer between 1 and 100.");
                return;
            }
        }
        String projectFilter = invoiceListProjectFilterText.getText().trim();
        List<String> statuses = new ArrayList<>();
        String statusRaw = invoiceListStatusText.getText().trim();
        if (!statusRaw.isEmpty()) {
            for (String token : statusRaw.split(",")) {
                String trimmed = token.trim();
                if (!trimmed.isEmpty()) {
                    statuses.add(trimmed);
                }
            }
        }
        PaymosClient.InvoiceListFilter filter = new PaymosClient.InvoiceListFilter(limit, null, projectFilter, statuses);
        invoiceOutput.setText("Listing invoices via GET /v1/invoices...");
        runBackgroundJob("Paymos List Invoices", invoiceOutput, () -> {
            PaymosClient.ApiCallResult res = client.listInvoices(filter);
            return formatApiCallSummary("GET /v1/invoices", res);
        });
    }

    private void runGetInvoice() {
        PaymosClient client = buildClientOrReport(invoiceOutput);
        if (client == null) {
            return;
        }
        String invoiceId = invoiceLookupIdText.getText().trim();
        if (invoiceId.isEmpty()) {
            invoiceOutput.setText("Validation error: Invoice ID (inv_...) is required.");
            return;
        }
        invoiceOutput.setText("Fetching invoice " + invoiceId + "...");
        Display display = tabFolder.getDisplay();

        Job job = new Job("Paymos Get Invoice") {
            @Override
            protected IStatus run(IProgressMonitor monitor) {
                try {
                    PaymosClient.ApiCallResult res = client.getInvoice(invoiceId);
                    String text = formatApiCallSummary("GET /v1/invoices/" + invoiceId, res);
                    URI checkout = res.validatedCheckoutUrl();
                    asyncUi(display, () -> {
                        if (!invoiceOutput.isDisposed()) {
                            invoiceOutput.setText(text);
                        }
                        lastValidatedCheckoutUrl = checkout;
                        if (!invoiceCheckoutUrlText.isDisposed()) {
                            invoiceCheckoutUrlText.setText(checkout == null ? "" : checkout.toString());
                        }
                        if (!openCheckoutUrlButton.isDisposed()) {
                            openCheckoutUrlButton.setEnabled(checkout != null);
                        }
                    });
                } catch (RuntimeException ex) {
                    String msg = "Error: " + SecretRedactor.redact(ex.getMessage());
                    asyncUi(display, () -> {
                        if (!invoiceOutput.isDisposed()) {
                            invoiceOutput.setText(msg);
                        }
                    });
                }
                return Status.OK_STATUS;
            }
        };
        job.setUser(false);
        job.schedule();
    }

    private void runCancelInvoice() {
        PaymosClient client = buildClientOrReport(invoiceOutput);
        if (client == null) {
            return;
        }
        String invoiceId = invoiceLookupIdText.getText().trim();
        String reason = invoiceCancelReasonText.getText().trim();
        if (invoiceId.isEmpty()) {
            invoiceOutput.setText("Validation error: Invoice ID (inv_...) is required.");
            return;
        }
        if (reason.isEmpty()) {
            invoiceOutput.setText("Validation error: Cancellation reason is required (1-500 characters).");
            return;
        }
        invoiceOutput.setText("Cancelling invoice " + invoiceId + "...");
        runBackgroundJob("Paymos Cancel Invoice", invoiceOutput, () -> {
            PaymosClient.ApiCallResult res = client.cancelInvoice(invoiceId, reason);
            return formatApiCallSummary("POST /v1/invoices/" + invoiceId + "/cancel", res);
        });
    }

    private void runOfflineWebhookVerify() {
        List<String> secrets = collectWebhookSecrets();
        if (secrets.isEmpty()) {
            webhookResultOutput.setText("FAILED [EMPTY_SECRET]: Enter a webhook signing secret or configure one in Preferences.");
            return;
        }
        long tolerance;
        try {
            tolerance = Long.parseLong(webhookToleranceText.getText().trim());
        } catch (NumberFormatException ex) {
            webhookResultOutput.setText("FAILED: Replay tolerance must be a non-negative integer.");
            return;
        }
        long now;
        String nowRaw = webhookNowOverrideText.getText().trim();
        if (nowRaw.isEmpty()) {
            now = Instant.now().getEpochSecond();
        } else {
            try {
                now = Long.parseLong(nowRaw);
            } catch (NumberFormatException ex) {
                webhookResultOutput.setText("FAILED: Now timestamp override must be Unix epoch seconds.");
                return;
            }
        }

        byte[] rawBody = webhookPayloadText.getText().getBytes(StandardCharsets.UTF_8);
        WebhookVerifier.VerificationResult result = WebhookVerifier.verify(
                secrets, webhookHeaderText.getText(), rawBody, now, tolerance);

        StringBuilder sb = new StringBuilder();
        if (result.valid()) {
            sb.append("VERIFIED: ").append(result.message()).append("\n");
            WebhookVerifier.ParsedEvent ev = result.event();
            if (ev != null) {
                sb.append("Event ID:     ").append(ev.eventId()).append("\n");
                sb.append("Event Type:   ").append(ev.eventType())
                        .append(PaymosConstants.isKnownWebhookEventType(ev.eventType())
                                ? " (canonical)"
                                : " (unknown future type — ignore safely and alert for review)")
                        .append("\n");
                sb.append("Version:      ").append(ev.version()).append("\n");
                sb.append("Occurred At:  ").append(ev.occurredAt()).append("\n\n");
                sb.append("Parsed data:\n").append(MiniJson.prettyPrint(ev.data()));
            } else {
                sb.append("Note: Signature is valid, but raw body is not a standard Paymos JSON event envelope.");
            }
        } else {
            sb.append("FAILED [").append(result.reason()).append("]: ").append(result.message());
        }
        webhookResultOutput.setText(sb.toString());
    }

    private void runGenerateWebhookHeader() {
        List<String> secrets = collectWebhookSecrets();
        if (secrets.isEmpty()) {
            webhookResultOutput.setText("Enter at least one webhook signing secret to generate a test header.");
            return;
        }
        long timestamp = Instant.now().getEpochSecond();
        String nowRaw = webhookNowOverrideText.getText().trim();
        if (!nowRaw.isEmpty()) {
            try {
                timestamp = Long.parseLong(nowRaw);
            } catch (NumberFormatException ex) {
                webhookResultOutput.setText("Now timestamp override must be Unix epoch seconds.");
                return;
            }
        }
        byte[] rawBody = webhookPayloadText.getText().getBytes(StandardCharsets.UTF_8);
        try {
            String header = secrets.size() >= 2
                    ? WebhookVerifier.generateRotatedHeader(secrets.get(0), secrets.get(1), rawBody, timestamp)
                    : WebhookVerifier.generateHeader(secrets.get(0), rawBody, timestamp);
            webhookHeaderText.setText(header);
            webhookResultOutput.setText("Generated offline " + PaymosConstants.WEBHOOK_SIGNATURE_HEADER
                    + " header for timestamp t=" + timestamp + ".");
        } catch (IllegalArgumentException ex) {
            webhookResultOutput.setText("Error: " + SecretRedactor.redact(ex.getMessage()));
        }
    }

    private void loadSampleWebhookEvent() {
        long now = Instant.now().getEpochSecond();
        String sampleBody = "{\"event_id\":\"evt_sample_eclipse\",\"event_type\":\"invoice.paid\","
                + "\"version\":1,\"occurred_at\":" + now
                + ",\"data\":{\"invoice_id\":\"inv_sample_1\",\"status\":\"paid\",\"is_final\":true,\"is_test\":true}}";
        webhookPayloadText.setText(sampleBody);
        webhookNowOverrideText.setText("");
        List<String> secrets = collectWebhookSecrets();
        if (!secrets.isEmpty()) {
            webhookHeaderText.setText(
                    WebhookVerifier.generateHeader(secrets.get(0), sampleBody.getBytes(StandardCharsets.UTF_8), now));
        }
        webhookResultOutput.setText("Loaded sample invoice.paid event envelope.");
    }

    private List<String> collectWebhookSecrets() {
        List<String> secrets = new ArrayList<>();
        String primary = webhookPrimarySecretText.getText().trim();
        String secondary = webhookSecondarySecretText.getText().trim();
        if (!primary.isEmpty()) {
            secrets.add(primary);
        }
        if (!secondary.isEmpty()) {
            secrets.add(secondary);
        }
        if (secrets.isEmpty()) {
            try {
                PaymosCredentialStore.StoredConfig cfg = PaymosCredentialStore.load();
                if (!cfg.webhookSecret().isBlank()) {
                    secrets.add(cfg.webhookSecret());
                }
                if (!cfg.webhookSecondarySecret().isBlank()) {
                    secrets.add(cfg.webhookSecondarySecret());
                }
            } catch (StorageException ex) {
                Activator.logError("Unable to read webhook secrets from Eclipse Secure Storage.", ex);
            }
        }
        return secrets;
    }

    private PaymosClient buildClientOrReport(Text targetOutput) {
        try {
            PaymosCredentialStore.StoredConfig cfg = PaymosCredentialStore.load();
            if (!cfg.hasApiCredentials()) {
                targetOutput.setText("Configure your Paymos API Key and API Secret in Preferences -> Paymos Crypto Payments.");
                return null;
            }
            return new PaymosClient(cfg.apiKey(), cfg.apiSecret());
        } catch (IllegalArgumentException ex) {
            targetOutput.setText("Credential validation error: " + ex.getMessage());
            return null;
        } catch (StorageException ex) {
            Activator.logError("Failed to unlock Eclipse Secure Storage.", ex);
            targetOutput.setText("Could not unlock Eclipse Secure Storage.");
            return null;
        }
    }

    private void runBackgroundJob(String jobName, Text targetOutput, Supplier<String> task) {
        Display display = tabFolder.getDisplay();
        Job job = new Job(jobName) {
            @Override
            protected IStatus run(IProgressMonitor monitor) {
                String resultText;
                try {
                    resultText = task.get();
                } catch (RuntimeException ex) {
                    resultText = "Error: " + SecretRedactor.redact(ex.getMessage());
                }
                final String finalOutput = resultText;
                asyncUi(display, () -> {
                    if (targetOutput != null && !targetOutput.isDisposed()) {
                        targetOutput.setText(finalOutput);
                    }
                });
                return Status.OK_STATUS;
            }
        };
        job.setUser(false);
        job.schedule();
    }

    private void openValidatedExternalUrl(String url, boolean checkoutUrl) {
        try {
            URI validated = checkoutUrl
                    ? SecretRedactor.validateCheckoutUrl(url)
                    : SecretRedactor.validatePaymosHttpsUrl(url);
            PlatformUI.getWorkbench().getBrowserSupport().getExternalBrowser().openURL(validated.toURL());
        } catch (Exception ex) {
            Activator.logError("Failed to open validated Paymos URL.", ex);
        }
    }

    private void copyToClipboard(String content) {
        Clipboard clipboard = new Clipboard(tabFolder.getDisplay());
        try {
            clipboard.setContents(new Object[]{content}, new Transfer[]{TextTransfer.getInstance()});
        } finally {
            clipboard.dispose();
        }
    }

    private static Text createOutputArea(Composite parent) {
        Text text = new Text(parent, SWT.BORDER | SWT.MULTI | SWT.READ_ONLY | SWT.V_SCROLL | SWT.H_SCROLL);
        text.setLayoutData(new GridData(SWT.FILL, SWT.FILL, true, true));
        return text;
    }

    private static void asyncUi(Display display, Runnable task) {
        if (display == null || display.isDisposed()) {
            return;
        }
        display.asyncExec(task);
    }

    private static String formatApiCallSummary(String label, PaymosClient.ApiCallResult res) {
        StringBuilder sb = new StringBuilder();
        sb.append(label).append(" — HTTP ").append(res.statusCode())
                .append(" (").append(res.elapsedMillis()).append(" ms)\n");
        if (res.validatedCheckoutUrl() != null) {
            sb.append("Checkout URL: ").append(res.validatedCheckoutUrl()).append("\n");
        }
        sb.append("\n").append(formatJsonOrRaw(res));
        return sb.toString();
    }

    private static String formatJsonOrRaw(PaymosClient.ApiCallResult res) {
        if (res.parsedJson() != null) {
            return MiniJson.prettyPrint(res.parsedJson());
        }
        return res.rawBody();
    }

    private static String extractInvoiceId(Object parsed) {
        if (!(parsed instanceof Map<?, ?>)) {
            return null;
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) parsed;
        return MiniJson.getString(map, "invoice_id");
    }

    private static String buildCanonicalReferenceText() {
        StringBuilder sb = new StringBuilder();
        sb.append("PAYMOS CANONICAL REFERENCE\n");
        sb.append("==========================\n\n");
        sb.append(PaymosConstants.PRODUCT_SUMMARY).append("\n\n");
        sb.append("API Host (Production & Sandbox): ").append(PaymosConstants.DEFAULT_API_BASE_URL).append("\n");
        sb.append("Hosted Checkout URL Format:      ").append(PaymosConstants.HOSTED_CHECKOUT_PREFIX).append("{id}\n");
        sb.append("Merchant Dashboard:              ").append(PaymosConstants.DASHBOARD_URL).append("\n");
        sb.append("Remote Merchant MCP:             ").append(PaymosConstants.REMOTE_MCP_URL).append("\n\n");

        sb.append("5 SETTLEMENT ASSETS (4 STABLECOINS + GOLD-BACKED XAUT)\n");
        for (PaymosConstants.SupportedAsset asset : PaymosConstants.SUPPORTED_ASSETS) {
            sb.append(String.format("  %-5s  %-18s  %d decimals  %s%n",
                    asset.symbol(), asset.category(), asset.invoiceDecimals(), asset.description()));
        }

        sb.append("\n13 MAINNET DEPOSIT NETWORKS (11 WITHDRAWAL; NEAR & SUI DEPOSIT-ONLY)\n");
        for (PaymosConstants.SupportedNetwork net : PaymosConstants.SUPPORTED_NETWORKS) {
            sb.append(String.format("  %-10s  %-16s  Withdrawals: %s%n",
                    net.code(), net.displayName(), net.withdrawalLabel()));
        }

        sb.append("\n45 ISO 4217 FIAT PRICING CURRENCIES\n");
        sb.append("  0 decimals: JPY, KRW, VND, CLP\n");
        sb.append("  3 decimals: BHD, KWD\n");
        sb.append("  2 decimals: ");
        List<String> twoDec = new ArrayList<>();
        for (Map.Entry<String, Integer> entry : PaymosConstants.FIAT_CURRENCIES.entrySet()) {
            if (entry.getValue() == 2) {
                twoDec.add(entry.getKey());
            }
        }
        sb.append(String.join(", ", twoDec)).append("\n");

        sb.append("\n18 CANONICAL WEBHOOK EVENT TYPES\n");
        for (PaymosConstants.WebhookEventType ev : PaymosConstants.WEBHOOK_EVENT_TYPES) {
            sb.append(String.format("  %-36s  [%-15s] %s%n",
                    ev.name(), ev.category(), ev.terminal() ? "terminal" : "non-terminal"));
        }

        sb.append("\nREMOTE MCP CLIENT CONFIGURATION\n");
        sb.append(PaymosConstants.remoteMcpConfigJson()).append("\n\n");

        sb.append("OFFICIAL DOCUMENTATION\n");
        for (PaymosConstants.DocLink link : PaymosConstants.DOC_LINKS) {
            sb.append("  ").append(link.title()).append(": ").append(link.url()).append("\n");
        }
        return sb.toString();
    }
}
