package io.paymos.eclipse.ui;

import io.paymos.eclipse.core.SecretRedactor;
import org.eclipse.core.runtime.IStatus;
import org.eclipse.core.runtime.Status;
import org.eclipse.ui.plugin.AbstractUIPlugin;
import org.osgi.framework.BundleContext;

/**
 * OSGi bundle activator for the Paymos Crypto Payments Eclipse UI plugin.
 */
public final class Activator extends AbstractUIPlugin {

    /** Symbolic bundle ID of the UI plugin. */
    public static final String PLUGIN_ID = "io.paymos.eclipse.ui";

    private static volatile Activator plugin;

    @Override
    public void start(BundleContext context) throws Exception {
        super.start(context);
        plugin = this;
    }

    @Override
    public void stop(BundleContext context) throws Exception {
        plugin = null;
        super.stop(context);
    }

    /** Returns the active shared UI plugin instance, or {@code null} when stopped. */
    public static Activator getDefault() {
        return plugin;
    }

    /** Logs a strictly secret-redacted error status without attaching raw exception objects. */
    public static void logError(String message, Throwable cause) {
        Activator active = plugin;
        if (active == null) {
            return;
        }
        String safeMessage = SecretRedactor.redact(message == null ? "Paymos plugin error." : message);
        if (cause != null) {
            String causeType = cause.getClass().getSimpleName();
            String causeDetail = SecretRedactor.redact(cause.getLocalizedMessage());
            safeMessage = causeDetail.isEmpty()
                    ? safeMessage + " (" + causeType + ")"
                    : safeMessage + " (" + causeType + ": " + causeDetail + ")";
        }
        IStatus status = new Status(IStatus.ERROR, PLUGIN_ID, safeMessage);
        active.getLog().log(status);
    }
}
