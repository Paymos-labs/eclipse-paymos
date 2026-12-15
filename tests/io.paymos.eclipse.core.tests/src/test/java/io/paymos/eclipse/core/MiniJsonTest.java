package io.paymos.eclipse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Unit tests for {@link MiniJson} strict RFC 8259 parsing, escaping, nesting bounds, and serialization.
 */
class MiniJsonTest {

    @Test
    void roundTripsComplexObjectsArraysEscapesAndSurrogatePairs() {
        Map<String, Object> nested = new LinkedHashMap<>();
        nested.put("text", "Line1\nLine2\t\"quoted\"\\slash");
        nested.put("emoji", "\uD83E\uDE99");
        nested.put("intVal", 1700000000L);
        nested.put("decVal", new BigDecimal("10.50"));
        nested.put("flag", Boolean.TRUE);
        nested.put("nothing", null);
        nested.put("items", List.of("a", 2L, Boolean.FALSE));

        String compact = MiniJson.stringify(nested);
        String pretty = MiniJson.prettyPrint(nested);
        assertTrue(pretty.contains("\n  \"text\": "));

        Map<String, Object> parsedCompact = MiniJson.parseObject(compact);
        Map<String, Object> parsedPretty = MiniJson.parseObject(pretty);
        assertEquals(parsedCompact, parsedPretty);
        assertEquals("Line1\nLine2\t\"quoted\"\\slash", MiniJson.getString(parsedCompact, "text"));
        assertEquals("\uD83E\uDE99", MiniJson.getString(parsedCompact, "emoji"));
        assertEquals(1700000000L, MiniJson.getLong(parsedCompact, "intVal"));
        assertEquals(new BigDecimal("10.50"), parsedCompact.get("decVal"));
        assertEquals(Boolean.TRUE, MiniJson.getBoolean(parsedCompact, "flag"));
        assertNull(parsedCompact.get("nothing"));
    }

    @Test
    void parsesEscapedSurrogatePairsAndRejectsMalformedJson() {
        Map<String, Object> obj = MiniJson.parseObject("{\"coin\":\"\\uD83E\\uDE99\"}");
        assertEquals("\uD83E\uDE99", MiniJson.getString(obj, "coin"));

        List<String> invalidInputs = List.of(
                "",
                "   ",
                "{",
                "{\"a\":1,\"a\":2}",
                "{\"a\":01}",
                "{\"a\":1.}",
                "{\"a\":1e}",
                "{\"a\":\"raw\nnewline\"}",
                "{\"a\":\"\\x20\"}",
                "{\"a\":\"\\uD800\"}",
                "{\"a\":\"\\uDC00\"}",
                "{} trailing"
        );
        for (String bad : invalidInputs) {
            assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse(bad),
                    () -> "Expected JsonException for: " + bad);
        }
    }

    @Test
    void enforcesNestingDepthAndNumberLengthBounds() {
        StringBuilder deep = new StringBuilder();
        for (int i = 0; i <= MiniJson.MAX_DEPTH + 1; i++) {
            deep.append('[');
        }
        for (int i = 0; i <= MiniJson.MAX_DEPTH + 1; i++) {
            deep.append(']');
        }
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse(deep.toString()));

        String longNumber = "1" + "0".repeat(MiniJson.MAX_NUMBER_CHARS);
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.parse(longNumber));

        assertThrows(MiniJson.JsonException.class, () -> MiniJson.stringify(Double.NaN));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.stringify(Double.POSITIVE_INFINITY));
        assertThrows(MiniJson.JsonException.class, () -> MiniJson.stringify("\uD800"));
    }
}
