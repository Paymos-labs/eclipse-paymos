package io.paymos.eclipse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.Manifest;
import java.util.stream.Stream;
import java.util.zip.ZipFile;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * Validates OSGi bundle manifests ({@code MANIFEST.MF}), Eclipse extension registry ({@code plugin.xml}),
 * Eclipse feature descriptor ({@code feature.xml}), p2 update site category descriptor ({@code category.xml}),
 * icon PNG dimensions, and built p2 repository artifacts when present.
 */
class PaymosMetadataTest {

    private static Path projectRoot() {
        String configured = System.getProperty("paymos.project.root");
        if (configured != null && !configured.isBlank()) {
            return Path.of(configured).toAbsolutePath().normalize();
        }
        return Path.of("../..").toAbsolutePath().normalize();
    }

    @Test
    void coreAndUiBundleManifestsAreValidOsgiJava17() throws IOException {
        Path root = projectRoot();
        Manifest core = readManifest(root.resolve("bundles/io.paymos.eclipse.core/META-INF/MANIFEST.MF"));
        Attributes ca = core.getMainAttributes();
        assertEquals("io.paymos.eclipse.core", ca.getValue("Bundle-SymbolicName"));
        assertEquals("1.0.0", ca.getValue("Bundle-Version"));
        assertEquals("io.paymos.eclipse.core", ca.getValue("Automatic-Module-Name"));
        assertEquals("JavaSE-17", ca.getValue("Bundle-RequiredExecutionEnvironment"));
        assertEquals("Paymos Labs", ca.getValue("Bundle-Vendor"));
        assertTrue(ca.getValue("Export-Package").contains("io.paymos.eclipse.core"));
        assertNull(ca.getValue("Require-Bundle"), "Core bundle must have zero runtime Require-Bundle dependencies");

        Manifest ui = readManifest(root.resolve("bundles/io.paymos.eclipse.ui/META-INF/MANIFEST.MF"));
        Attributes ua = ui.getMainAttributes();
        assertEquals("io.paymos.eclipse.ui;singleton:=true", ua.getValue("Bundle-SymbolicName"));
        assertEquals("1.0.0", ua.getValue("Bundle-Version"));
        assertEquals("io.paymos.eclipse.ui", ua.getValue("Automatic-Module-Name"));
        assertEquals("JavaSE-17", ua.getValue("Bundle-RequiredExecutionEnvironment"));
        assertEquals("Paymos Labs", ua.getValue("Bundle-Vendor"));
        String requires = ua.getValue("Require-Bundle");
        assertNotNull(requires);
        assertTrue(requires.contains("io.paymos.eclipse.core"));
        assertTrue(requires.contains("org.eclipse.ui"));
        assertTrue(requires.contains("org.eclipse.swt"));
        assertTrue(requires.contains("org.eclipse.jface"));
        assertTrue(requires.contains("org.eclipse.core.runtime"));
        assertTrue(requires.contains("org.eclipse.equinox.security"));
        String imports = ua.getValue("Import-Package");
        assertNotNull(imports);
        assertTrue(imports.contains("org.osgi.framework"));
    }

    @Test
    void pluginXmlRegistersViewCategoryViewPartAndPreferencePage() throws Exception {
        Document doc = parseXml(projectRoot().resolve("bundles/io.paymos.eclipse.ui/plugin.xml"));
        NodeList categories = doc.getElementsByTagName("category");
        assertEquals(1, categories.getLength());
        Element cat = (Element) categories.item(0);
        assertEquals("io.paymos.eclipse.ui.category", cat.getAttribute("id"));
        assertEquals("Paymos", cat.getAttribute("name"));

        NodeList views = doc.getElementsByTagName("view");
        assertEquals(1, views.getLength());
        Element view = (Element) views.item(0);
        assertEquals("io.paymos.eclipse.ui.views.PaymosPaymentsView", view.getAttribute("id"));
        assertEquals("io.paymos.eclipse.ui.views.PaymosPaymentsView", view.getAttribute("class"));
        assertEquals("io.paymos.eclipse.ui.category", view.getAttribute("category"));
        assertEquals("icons/paymos-16.png", view.getAttribute("icon"));

        NodeList pages = doc.getElementsByTagName("page");
        assertEquals(1, pages.getLength());
        Element page = (Element) pages.item(0);
        assertEquals("io.paymos.eclipse.ui.preferences.PaymosPreferencePage", page.getAttribute("id"));
        assertEquals("io.paymos.eclipse.ui.preferences.PaymosPreferencePage", page.getAttribute("class"));
    }

    @Test
    void featureXmlAndCategoryXmlReferenceBothBundlesAndUpdateSite() throws Exception {
        Path root = projectRoot();
        Document featureDoc = parseXml(root.resolve("features/io.paymos.eclipse.feature/feature.xml"));
        Element feature = featureDoc.getDocumentElement();
        assertEquals("io.paymos.eclipse.feature", feature.getAttribute("id"));
        assertEquals("1.0.0", feature.getAttribute("version"));
        assertEquals("Paymos Labs", feature.getAttribute("provider-name"));

        Set<String> pluginIds = new HashSet<>();
        NodeList plugins = featureDoc.getElementsByTagName("plugin");
        for (int i = 0; i < plugins.getLength(); i++) {
            pluginIds.add(((Element) plugins.item(i)).getAttribute("id"));
        }
        assertEquals(Set.of("io.paymos.eclipse.core", "io.paymos.eclipse.ui"), pluginIds);

        NodeList updates = featureDoc.getElementsByTagName("update");
        assertEquals(1, updates.getLength());
        assertEquals("https://paymos-labs.github.io/eclipse-paymos/",
                ((Element) updates.item(0)).getAttribute("url"));

        Document categoryDoc = parseXml(root.resolve("releng/io.paymos.eclipse.repository/category.xml"));
        NodeList siteFeatures = categoryDoc.getElementsByTagName("feature");
        assertEquals(1, siteFeatures.getLength());
        Element siteFeature = (Element) siteFeatures.item(0);
        assertEquals("io.paymos.eclipse.feature", siteFeature.getAttribute("id"));
        assertEquals("0.0.0", siteFeature.getAttribute("version"));

        NodeList categoryDefs = categoryDoc.getElementsByTagName("category-def");
        assertEquals(1, categoryDefs.getLength());
        assertEquals("Paymos Crypto Payments", ((Element) categoryDefs.item(0)).getAttribute("label"));
    }

    @Test
    void iconPngFilesHaveExactDimensions() throws IOException {
        Path root = projectRoot();
        assertPngDimensions(root.resolve("bundles/io.paymos.eclipse.ui/icons/paymos-16.png"), 16, 16);
        assertPngDimensions(root.resolve("bundles/io.paymos.eclipse.ui/icons/paymos-128.png"), 128, 128);
        assertPngDimensions(root.resolve("marketplace-icon-110x80.png"), 110, 80);
    }

    @Test
    void builtP2RepositoryContainsValidP2IndexContentArtifactsPluginsAndFeatureWhenBuilt() throws IOException {
        Path relengTarget = projectRoot().resolve("releng/io.paymos.eclipse.repository/target");
        boolean requireRepo = Boolean.getBoolean("paymos.require.p2.repo") || Files.isDirectory(relengTarget);
        if (!requireRepo) {
            return;
        }
        Path repoDir = relengTarget.resolve("repository");
        assertTrue(Files.isDirectory(repoDir), () -> "Expected built p2 repository at " + repoDir);

        Path p2Index = repoDir.resolve("p2.index");
        assertTrue(Files.isRegularFile(p2Index) && Files.size(p2Index) > 0, () -> "Missing or empty p2.index: " + p2Index);

        Path contentJar = repoDir.resolve("content.jar");
        Path artifactsJar = repoDir.resolve("artifacts.jar");
        assertValidZip(contentJar);
        assertValidZip(artifactsJar);

        Path pluginsDir = repoDir.resolve("plugins");
        Path featuresDir = repoDir.resolve("features");
        assertTrue(Files.isDirectory(pluginsDir));
        assertTrue(Files.isDirectory(featuresDir));

        List<String> pluginNames;
        try (Stream<Path> s = Files.list(pluginsDir)) {
            pluginNames = s.map(p -> p.getFileName().toString()).toList();
        }
        assertTrue(pluginNames.stream().anyMatch(n -> n.startsWith("io.paymos.eclipse.core_1.0.0") && n.endsWith(".jar")),
                () -> "Missing core bundle jar in " + pluginNames);
        assertTrue(pluginNames.stream().anyMatch(n -> n.startsWith("io.paymos.eclipse.ui_1.0.0") && n.endsWith(".jar")),
                () -> "Missing ui bundle jar in " + pluginNames);

        List<String> featureNames;
        try (Stream<Path> s = Files.list(featuresDir)) {
            featureNames = s.map(p -> p.getFileName().toString()).toList();
        }
        assertTrue(featureNames.stream().anyMatch(n -> n.startsWith("io.paymos.eclipse.feature_1.0.0") && n.endsWith(".jar")),
                () -> "Missing feature jar in " + featureNames);
    }

    private static Manifest readManifest(Path path) throws IOException {
        try (InputStream in = Files.newInputStream(path)) {
            return new Manifest(in);
        }
    }

    private static Document parseXml(Path path) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        try (InputStream in = Files.newInputStream(path)) {
            return factory.newDocumentBuilder().parse(in);
        }
    }

    private static void assertPngDimensions(Path pngPath, int expectedW, int expectedH) throws IOException {
        byte[] bytes = Files.readAllBytes(pngPath);
        assertTrue(bytes.length >= 24, () -> "PNG file too small: " + pngPath);
        assertEquals((byte) 0x89, bytes[0]);
        assertEquals((byte) 'P', bytes[1]);
        assertEquals((byte) 'N', bytes[2]);
        assertEquals((byte) 'G', bytes[3]);
        int w = ByteBuffer.wrap(bytes, 16, 4).getInt();
        int h = ByteBuffer.wrap(bytes, 20, 4).getInt();
        assertEquals(expectedW, w, () -> "Unexpected PNG width for " + pngPath);
        assertEquals(expectedH, h, () -> "Unexpected PNG height for " + pngPath);
    }

    private static void assertValidZip(Path zipPath) throws IOException {
        assertTrue(Files.isRegularFile(zipPath), () -> "Missing archive: " + zipPath);
        try (ZipFile zf = new ZipFile(zipPath.toFile())) {
            assertTrue(zf.size() > 0, () -> "Archive has zero entries: " + zipPath);
        }
    }
}
